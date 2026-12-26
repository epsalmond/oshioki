#import "embedded_touch.h"
#import "ledger/boundary.h"
#import <CoreGraphics/CoreGraphics.h>
#import <Security/Security.h>
#include <stdatomic.h>
#ifdef OSHIOKI_SIMULATED_TOUCH
#import "simulated_touch.h"
#endif

// Values cross the Rust boundary. A framework error is returned retained.
typedef NS_ENUM(int32_t, HistoryResult) {
    HistoryAuthenticated, HistoryCancelled, HistoryUnavailable, HistoryFailed,
};
typedef NS_ENUM(int32_t, Presentation) { Pending, Presenting, CancelledBeforePresentation };
typedef NS_ENUM(int32_t, Evaluation) { Waiting, Evaluating, TouchReported, Closed };

typedef struct {
    HistoryResult result;
    bool shown;
    bool touched;
    CFErrorRef error;
} HistoryReply;

typedef NS_ENUM(int32_t, SensorCoverage) { SensorCovered, SensorClear, SensorUnderOverlay };

// AppKit occlusion tells us whether any of the window is visible. Check the
// sensor's own rectangle against windows in front of it, off the AppKit thread.
static SensorCoverage SensorCoverageForWindow(CGWindowID window, CGRect sensor, CGRect display) {
    @autoreleasepool {
        @try {
            NSArray<NSDictionary *> *windows = CFBridgingRelease(CGWindowListCopyWindowInfo(
                kCGWindowListOptionOnScreenAboveWindow | kCGWindowListOptionIncludingWindow |
                kCGWindowListExcludeDesktopElements, window));
            SensorCoverage coverage = SensorClear;
            for (NSDictionary *entry in windows) {
                if ([entry[(__bridge NSString *)kCGWindowNumber] unsignedIntValue] == window) return coverage;
                if ([entry[(__bridge NSString *)kCGWindowAlpha] doubleValue] <= 0) continue;
                NSInteger level = [entry[(__bridge NSString *)kCGWindowLayer] integerValue];
                // The mouse pointer is composited above every window.
                if (level == CGWindowLevelForKey(kCGCursorWindowLevelKey)) continue;
                CGRect bounds;
                if (!CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)entry[(__bridge NSString *)kCGWindowBounds],
                                                            &bounds) || !CGRectIntersectsRect(sensor, bounds)) continue;
                // The Dock and brightness or color tools keep see-through
                // surfaces over the whole display. A window declared opaque
                // ends our occlusion state, and AppKit hit-tests one that takes
                // clicks. Solid drawing in a click-through window passes: this
                // touch only opens history and can sign nothing.
                if (!CGRectContainsRect(bounds, display)) return SensorCovered;
                coverage = SensorUnderOverlay;
            }
        } @catch (NSException *exception) {
            (void)exception;
        }
        return SensorCovered;
    }
}

@interface OshiokiHistoryPrompt : NSObject {
@public
    atomic_int presentation;
    atomic_bool cancelled;
    atomic_int evaluation;
}
@property(nonatomic, strong, readonly) dispatch_semaphore_t finished;
@property(nonatomic) BOOL closed;
@property(nonatomic, strong) NSError *error;
@property(nonatomic) HistoryReply reply;
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) NSView *sensor;
@property(nonatomic, strong) NSTimer *timer;
@property(nonatomic, strong) NSNumber *display;
@property(nonatomic) pid_t frontProcess;
@property(nonatomic, strong) LAContext *context;
@property(nonatomic, strong) NSString *reason;
@property(nonatomic, strong) id access;
@property(nonatomic) NSTimeInterval started;
@property(nonatomic) BOOL windowed;
@property(nonatomic) BOOL checkingVisibility;
#ifdef OSHIOKI_SIMULATED_TOUCH
@property(nonatomic, strong) OshiokiSimulatedTouch *simulated;
#endif
- (void)finish:(HistoryResult)result error:(NSError *)error;
@end

static OshiokiHistoryPrompt *activeHistory;

// Each cleanup is independent, as in ledger/safety.m. Always wake the worker.
static void Cleanup(void (^work)(void)) {
    @try { work(); } @catch (NSException *exception) { (void)exception; }
}

static void CancelFromView(void *state) {
    if ((__bridge void *)activeHistory == state) [activeHistory finish:HistoryCancelled error:nil];
}

@implementation OshiokiHistoryPrompt
- (instancetype)init {
    if ((self = [super init])) {
        atomic_init(&presentation, Pending);
        atomic_init(&cancelled, false);
        atomic_init(&evaluation, Waiting);
        _finished = dispatch_semaphore_create(0);
    }
    return self;
}

- (void)finish:(HistoryResult)result error:(NSError *)error {
    if (self.closed) return;
    self.closed = YES;
    int evidence = atomic_exchange(&evaluation, Closed);
    self.reply = (HistoryReply){result, evidence != Waiting, evidence == TouchReported, NULL};
    self.error = error;
    Cleanup(^{ [self.timer invalidate]; });
    self.timer = nil;
    Cleanup(^{ [NSNotificationCenter.defaultCenter removeObserver:self]; });
    Cleanup(^{ [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self]; });
#ifdef OSHIOKI_SIMULATED_TOUCH
    [self.simulated cancel];
    self.simulated = nil;
#endif
    Cleanup(^{ if (self.sensor) oshioki_history_detach((__bridge void *)self.sensor); });
    if (!self.windowed && self.window) {
        Cleanup(^{ [self.window orderOut:nil]; });
        Cleanup(^{ self.window.contentView = nil; });
        Cleanup(^{ [self.window close]; });
    }
    self.window = nil;
    self.sensor = nil;
    self.context = nil;
    self.access = nil;
    if (activeHistory == self) activeHistory = nil;
    dispatch_semaphore_signal(self.finished);
}

- (void)left:(NSNotification *)notice {
    (void)notice;
    [self finish:HistoryCancelled error:nil];
}

- (void)frontApplicationChanged:(NSNotification *)notice {
    @try {
        NSRunningApplication *app = notice.userInfo[NSWorkspaceApplicationKey];
        if (app.processIdentifier != self.frontProcess) [self finish:HistoryCancelled error:nil];
    } @catch (NSException *exception) {
        (void)exception;
        [self finish:HistoryUnavailable error:nil];
    }
}

- (BOOL)sensorRect:(CGRect *)rect windowNumber:(CGWindowID *)number {
    NSWindow *window = self.window;
    NSScreen *screen = window.screen;
    NSScreen *primary = NSScreen.screens.firstObject;
    NSNumber *display = screen.deviceDescription[@"NSScreenNumber"];
    BOOL focused = self.windowed ? (NSApp.active && window.keyWindow) :
        (window.keyWindow && NSWorkspace.sharedWorkspace.frontmostApplication.processIdentifier == self.frontProcess);
    if (!primary || !focused || self.sensor.window != window || self.sensor.hiddenOrHasHiddenAncestor ||
        NSIsEmptyRect(self.sensor.bounds) || !NSContainsRect(self.sensor.visibleRect, self.sensor.bounds) ||
        !window.visible || !window.onActiveSpace || !(window.occlusionState & NSWindowOcclusionStateVisible) ||
        !self.display || ![self.display isEqualToNumber:display] || CGDisplayIsAsleep(display.unsignedIntValue)) return NO;
    NSRect sensor = [window convertRectToScreen:[self.sensor convertRect:self.sensor.bounds toView:nil]];
    if (!NSContainsRect(screen.frame, sensor) || window.windowNumber <= 0) return NO;
    // Quartz measures from the top-left of the primary display.
    *rect = CGRectMake(NSMinX(sensor) - NSMinX(primary.frame), NSMaxY(primary.frame) - NSMaxY(sensor),
                       NSWidth(sensor), NSHeight(sensor));
    *number = (CGWindowID)window.windowNumber;
    return YES;
}

- (void)checkVisibility:(void (^)(BOOL))reply {
    CGRect rect;
    CGWindowID window;
    if (![self sensorRect:&rect windowNumber:&window]) {
        reply(NO);
        return;
    }
    CGRect display = CGDisplayBounds(self.display.unsignedIntValue);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        SensorCoverage coverage = SensorCoverageForWindow(window, rect, display);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self.closed) return;
            @try {
                CGRect currentRect;
                CGWindowID currentWindow;
                BOOL visible = coverage != SensorCovered && [self sensorRect:&currentRect windowNumber:&currentWindow] &&
                    currentWindow == window && CGRectEqualToRect(currentRect, rect);
                if (visible && coverage == SensorUnderOverlay) {
                    NSRect sensor = [self.window convertRectToScreen:[self.sensor convertRect:self.sensor.bounds toView:nil]];
                    NSInteger front = [NSWindow windowNumberAtPoint:NSMakePoint(NSMidX(sensor), NSMidY(sensor))
                               belowWindowWithWindowNumber:0];
                    visible = front == currentWindow;
                }
                reply(visible);
            } @catch (NSException *exception) {
                (void)exception;
                [self finish:HistoryUnavailable error:nil];
            }
        });
    });
}

- (void)evaluate {
    __weak OshiokiHistoryPrompt *weakPrompt = self;
    void (^reply)(BOOL, NSError *) = ^(BOOL success, NSError *error) {
        OshiokiHistoryPrompt *receiving = weakPrompt;
        if (!receiving) return;
        if (success || (error.code == LAErrorAuthenticationFailed && [error.domain isEqualToString:LAErrorDomain])) {
            // Record a reported touch before hopping to AppKit. Even if it
            // loses to cancellation, it still needs the finger-lift interval.
            int evaluating = Evaluating;
            atomic_compare_exchange_strong(&receiving->evaluation, &evaluating, TouchReported);
        }
        if (atomic_load(&receiving->evaluation) == Closed) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            OshiokiHistoryPrompt *prompt = weakPrompt;
            if (!prompt || prompt.closed) return;
            @try {
                [prompt checkVisibility:^(BOOL visible) {
                    if (atomic_load(&prompt->cancelled) || !visible) {
                        [prompt finish:HistoryCancelled error:nil];
                    } else {
                        [prompt finish:success ? HistoryAuthenticated : HistoryFailed error:error];
                    }
                }];
            } @catch (NSException *exception) {
                (void)exception;
                [prompt finish:HistoryUnavailable error:nil];
            }
        });
    };
    atomic_store(&evaluation, Evaluating);
#ifdef OSHIOKI_SIMULATED_TOUCH
    self.simulated = [[OshiokiSimulatedTouch alloc] initForHistory:YES];
    [self.simulated evaluateInWindow:self.window reply:reply];
#else
    // ECIES unwrap uses the Secure Enclave's key exchange operation (ock).
    // UseKeyDecrypt would authorize a different operation.
    [self.context evaluateAccessControl:(__bridge SecAccessControlRef)self.access
                              operation:LAAccessControlOperationUseKeyKeyExchange localizedReason:self.reason reply:reply];
#endif
}

- (void)tick:(NSTimer *)timer {
    (void)timer;
    if (self.closed) return;
    @try {
        NSTimeInterval elapsed = NSProcessInfo.processInfo.systemUptime - self.started;
        if (atomic_load(&cancelled) || elapsed >= 30) {
            [self finish:HistoryCancelled error:nil];
            return;
        }
        if (self.checkingVisibility) return;
        self.checkingVisibility = YES;
        [self checkVisibility:^(BOOL visible) {
            self.checkingVisibility = NO;
            BOOL live = atomic_load(&evaluation) != Waiting;
            if (atomic_load(&cancelled)) {
                [self finish:HistoryCancelled error:nil];
            } else if (visible) {
                if (!live) [self evaluate];
            } else if (live || elapsed >= 2) {
                if (!live) NSLog(@"Oshioki Ledger could not show its Touch ID sensor: another window covers it or Ledger is not in front");
                [self finish:live ? HistoryCancelled : HistoryUnavailable error:nil];
            }
        }];
    } @catch (NSException *exception) {
        (void)exception;
        [self finish:HistoryUnavailable error:nil];
    }
}

- (void)presentWithLogo:(const uint8_t *)logo length:(size_t)length {
    @try {
        if (atomic_load(&cancelled) || activeHistory) {
            [self finish:HistoryCancelled error:nil];
            return;
        }
        activeHistory = self;
#ifdef OSHIOKI_SIMULATED_TOUCH
        self.sensor = [NSImageView imageViewWithImage:
            [NSImage imageWithSystemSymbolName:@"touchid" accessibilityDescription:nil]];
#else
        Class viewClass = OshiokiAuthenticationViewClass();
        if (!viewClass) {
            [self finish:HistoryUnavailable error:nil];
            return;
        }
        self.sensor = (NSView *)[(id<OshiokiAuthenticationView>)[viewClass alloc]
            initWithContext:self.context controlSize:NSControlSizeSmall];
#endif
        NSScreen *screen = self.windowed ? nil : OshiokiActiveScreen();
        if (!self.sensor || (!self.windowed && !screen)) {
            [self finish:HistoryUnavailable error:nil];
            return;
        }
        self.window = (__bridge_transfer NSWindow *)oshioki_history_host((__bridge void *)self.sensor,
            (__bridge void *)screen, logo, length, CancelFromView, (__bridge void *)self);
        if (!self.window) {
            [self finish:HistoryUnavailable error:nil];
            return;
        }
        self.display = (screen ?: self.window.screen).deviceDescription[@"NSScreenNumber"];
        self.started = NSProcessInfo.processInfo.systemUptime;
        NSNotificationCenter *workspace = NSWorkspace.sharedWorkspace.notificationCenter;
        if (!self.windowed) {
            self.frontProcess = NSWorkspace.sharedWorkspace.frontmostApplication.processIdentifier;
            if (!self.frontProcess) {
                [self finish:HistoryUnavailable error:nil];
                return;
            }
            [workspace addObserver:self selector:@selector(frontApplicationChanged:)
                name:NSWorkspaceDidActivateApplicationNotification object:nil];
        }
        for (NSNotificationName name in @[NSWorkspaceScreensDidSleepNotification, NSWorkspaceWillSleepNotification,
              NSWorkspaceActiveSpaceDidChangeNotification, NSWorkspaceSessionDidResignActiveNotification]) {
            [workspace addObserver:self selector:@selector(left:) name:name object:nil];
        }
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(left:)
            name:NSWindowWillCloseNotification object:self.window];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(left:)
            name:NSApplicationWillTerminateNotification object:NSApp];
        if (!self.windowed) {
            // LAAuthenticationView ignores the finger unless its window has the
            // keyboard. As for approvals, take it once without activating the
            // app. Losing it cancels the touch.
            [self.window makeKeyAndOrderFront:nil];
            [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(left:)
                name:NSWindowDidResignKeyNotification object:self.window];
        }
        self.timer = [NSTimer timerWithTimeInterval:0.10 target:self selector:@selector(tick:) userInfo:nil repeats:YES];
        [NSRunLoop.mainRunLoop addTimer:self.timer forMode:NSRunLoopCommonModes];
        // Give the window server a turn to report actual occlusion and Space.
    } @catch (NSException *exception) {
        (void)exception;
        [self finish:HistoryUnavailable error:nil];
    }
}
@end

bool oshioki_history_embedded_available(void) {
    if (@available(macOS 12.0, *)) return true;
    return false;
}

void *oshioki_history_prompt_new(void) {
    return (__bridge_retained void *)[OshiokiHistoryPrompt new];
}

void oshioki_history_prompt_release(void *state) {
    (void)CFBridgingRelease(state);
}

void oshioki_history_prompt_cancel(void *state) {
    OshiokiHistoryPrompt *prompt = (__bridge OshiokiHistoryPrompt *)state;
    atomic_store(&prompt->cancelled, true);
    int pending = Pending;
    if (atomic_compare_exchange_strong(&prompt->presentation, &pending, CancelledBeforePresentation)) {
        dispatch_semaphore_signal(prompt.finished);
        return;
    }
    if (pending == CancelledBeforePresentation) return;
    dispatch_async(dispatch_get_main_queue(), ^{ [prompt finish:HistoryCancelled error:nil]; });
}

void oshioki_history_prompt_close(void) {
    [activeHistory finish:HistoryCancelled error:nil];
}

HistoryReply oshioki_history_prompt_run(void *state, bool windowed, void *context, SecKeyRef key,
                                       const uint8_t *logo, size_t length) {
    @autoreleasepool {
        if (NSThread.isMainThread) return (HistoryReply){HistoryUnavailable, false, false, NULL};
        OshiokiHistoryPrompt *prompt = (__bridge OshiokiHistoryPrompt *)state;
        LAContext *ownedContext = (__bridge LAContext *)context;
        id access = nil;
        @try {
#ifndef OSHIOKI_SIMULATED_TOUCH
            NSDictionary *attributes = CFBridgingRelease(SecKeyCopyAttributes(key));
            access = attributes[(__bridge id)kSecAttrAccessControl];
            if (!access || CFGetTypeID((__bridge CFTypeRef)access) != SecAccessControlGetTypeID()) {
                return (HistoryReply){HistoryUnavailable, false, false, NULL};
            }
            NSError *error = nil;
            if (![ownedContext canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error] ||
                ownedContext.biometryType != LABiometryTypeTouchID) {
                return (HistoryReply){error ? HistoryFailed : HistoryUnavailable, false, false,
                                      error ? (__bridge_retained CFErrorRef)error : NULL};
            }
#else
            (void)key;
#endif
        } @catch (NSException *exception) {
            (void)exception;
            return (HistoryReply){HistoryUnavailable, false, false, NULL};
        }
        // The semaphore is immutable after construction. Retain the context and
        // access in the queued block, even if shutdown beats presentation.
        dispatch_semaphore_t done = prompt.finished;
        dispatch_async(dispatch_get_main_queue(), ^{
            int pending = Pending;
            if (!atomic_compare_exchange_strong(&prompt->presentation, &pending, Presenting)) return;
            @try {
                prompt.windowed = windowed;
                prompt.context = ownedContext;
                prompt.reason = ownedContext.localizedReason;
                prompt.access = access;
                [prompt presentWithLogo:logo length:length];
            } @catch (NSException *exception) {
                (void)exception;
                [prompt finish:HistoryUnavailable error:nil];
            }
        });
        if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 32 * NSEC_PER_SEC))) {
            // The AppKit loop may have stopped before the block could run.
            oshioki_history_prompt_cancel(state);
            int evidence = atomic_load(&prompt->evaluation);
            return (HistoryReply){HistoryCancelled, evidence != Waiting, evidence == TouchReported, NULL};
        }
        if (atomic_load(&prompt->presentation) == CancelledBeforePresentation) {
            return (HistoryReply){HistoryCancelled, false, false, NULL};
        }
        HistoryReply reply = prompt.reply;
        reply.error = prompt.error ? (__bridge_retained CFErrorRef)prompt.error : NULL;
        return reply;
    }
}
