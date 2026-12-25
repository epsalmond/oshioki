#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <stdint.h>

// Keep the EmbeddedUI framework out of the binary's load commands so macOS 11
// can launch. This protocol declares only the initializer on the SDK class.
@protocol OshiokiAuthenticationView
- (instancetype)initWithContext:(LAContext *)context;
@end

typedef int32_t (*AttemptState)(const void *);
typedef NS_ENUM(int32_t, ReviewResult) {
    ReviewAuthenticated, ReviewDenied, ReviewExpired, ReviewUnavailable,
    ReviewFailed, ReviewLocked, ReviewInterrupted
};
typedef struct { ReviewResult result; int64_t code; } ReviewReply;
// Keep this ABI aligned with window.rs.
typedef NS_ENUM(int32_t, VisibilityAction) {
    VisibilityWait, VisibilityVisible, VisibilityUnavailable, VisibilityInterrupt, VisibilityRetry
};
typedef VisibilityAction (*VisibilityDecision)(bool, bool, bool, bool);


@interface OshiokiReviewSurface : NSView
@end
@implementation OshiokiReviewSurface
- (BOOL)isFlipped { return YES; }
- (void)drawRect:(NSRect)rect {
    [NSColor.windowBackgroundColor setFill];
    NSRectFill(rect);
}
@end

static NSTextField *Label(NSView *parent, NSString *value, NSFont *font, NSRect frame) {
    NSTextField *label = [NSTextField labelWithString:value];
    label.font = font;
    label.frame = frame;
    [parent addSubview:label];
    return label;
}

static NSScrollView *TextPane(NSView *parent, NSString *text, NSString *label, NSFont *font,
                              NSRect frame, BOOL bordered) {
    NSScrollView *pane = [[NSScrollView alloc] initWithFrame:frame];
    pane.borderType = bordered ? NSBezelBorder : NSNoBorder;
    pane.hasVerticalScroller = YES;
    pane.autohidesScrollers = YES;
    pane.drawsBackground = bordered;
    pane.accessibilityLabel = label;
    NSTextView *document = [[NSTextView alloc] initWithFrame:(NSRect){NSZeroPoint, pane.contentSize}];
    document.editable = NO;
    document.selectable = YES;
    document.drawsBackground = NO;
    document.accessibilityLabel = label;
    document.textContainerInset = bordered ? NSMakeSize(8, 8) : NSMakeSize(0, 2);
    document.horizontallyResizable = NO;
    document.verticallyResizable = YES;
    document.textContainer.widthTracksTextView = YES;
    document.textContainer.containerSize = NSMakeSize(pane.contentSize.width, CGFLOAT_MAX);
    NSMutableParagraphStyle *style = [NSMutableParagraphStyle new];
    style.baseWritingDirection = NSWritingDirectionLeftToRight;
    [document.textStorage setAttributedString:[[NSAttributedString alloc] initWithString:text
        attributes:@{NSFontAttributeName: font, NSForegroundColorAttributeName: NSColor.labelColor,
                     NSParagraphStyleAttributeName: style}]];
    pane.documentView = document;
    [document.layoutManager ensureLayoutForTextContainer:document.textContainer];
    CGFloat height = NSHeight([document.layoutManager usedRectForTextContainer:document.textContainer])
        + 2 * document.textContainerInset.height;
    [document setFrameSize:NSMakeSize(pane.contentSize.width, ceil(height))];
    [pane.contentView scrollToPoint:NSZeroPoint];
    [pane reflectScrolledClipView:pane.contentView];
    [parent addSubview:pane];
    return pane;
}

@interface OshiokiReview : NSObject <NSWindowDelegate>
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) NSView *surface;
@property(nonatomic, strong) NSScrollView *commandPane;
@property(nonatomic, strong) NSScrollView *detailsPane;
@property(nonatomic, strong) NSScrollView *environmentPane;
@property(nonatomic, copy) NSString *environmentText;
@property(nonatomic, strong) NSTextField *status;
@property(nonatomic, strong) NSTextField *countdown;
@property(nonatomic, strong) LAContext *context;
@property(nonatomic, strong) NSView *authView;
@property(nonatomic, strong) NSTimer *timer;
@property(nonatomic, copy) void (^completion)(ReviewReply);
@property(nonatomic, strong) id access;
@property(nonatomic) uint64_t session;
@property(nonatomic) AttemptState attemptState;
@property(nonatomic) VisibilityDecision visibilityDecision;
@property(nonatomic) BOOL wasVisible;
@property(nonatomic) BOOL interrupted;
@property(nonatomic) BOOL screensAsleep;
@property(nonatomic) BOOL closed;
@property(nonatomic) ReviewReply terminalReply;
@property(nonatomic) const void *attempt;
@property(nonatomic) int64_t expiresAt;
@property(nonatomic) NSTimeInterval visibleSince;
@property(nonatomic) NSTimeInterval presentedAt;
@property(nonatomic) BOOL sawEnd;
@property(nonatomic) BOOL evaluating;
@end

static OshiokiReview *activeReview;

static BOOL ReviewIsVisible(NSWindow *window) {
    NSNumber *display = window.screen.deviceDescription[@"NSScreenNumber"];
    return window.visible && window.onActiveSpace &&
        (window.occlusionState & NSWindowOcclusionStateVisible) &&
        display && !CGDisplayIsAsleep(display.unsignedIntValue);
}

@implementation OshiokiReview
- (void)layout:(NSArray<NSString *> *)copy size:(NSSize)size {
    CGFloat width = size.width;
    CGFloat height = size.height;
    CGFloat contentWidth = width - 48;
    CGFloat detailsTop = height - 204;
    self.surface = [[OshiokiReviewSurface alloc] initWithFrame:(NSRect){NSZeroPoint, size}];
    NSFont *body = [NSFont systemFontOfSize:13];
    NSFont *mono = [NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular];
    TextPane(self.surface, copy[0], @"Request", [NSFont systemFontOfSize:21 weight:NSFontWeightSemibold],
             NSMakeRect(20, 16, contentWidth + 4, 58), NO);
    Label(self.surface, copy[1], body, NSMakeRect(24, 82, contentWidth, 22));
    self.commandPane = TextPane(self.surface, copy[2], copy[1], mono,
                                NSMakeRect(24, 107, contentWidth, detailsTop - 115), YES);
    self.detailsPane = TextPane(self.surface, copy[3], @"Request details", body,
                                NSMakeRect(20, detailsTop, contentWidth + 4, 96), NO);
    if (copy[4].length > 0) {
        NSButton *disclosure = [NSButton buttonWithTitle:copy[4] target:self action:@selector(toggleEnvironment:)];
        disclosure.buttonType = NSButtonTypePushOnPushOff;
        disclosure.bordered = NO;
        disclosure.alignment = NSTextAlignmentLeft;
        disclosure.image = [NSImage imageWithSystemSymbolName:@"chevron.right" accessibilityDescription:nil];
        disclosure.imagePosition = NSImageLeft;
        disclosure.accessibilityLabel = copy[4];
        disclosure.accessibilityExpanded = NO;
        [disclosure sizeToFit];
        disclosure.frame = NSMakeRect(24, height - 107, disclosure.frame.size.width, 23);
        [self.surface addSubview:disclosure];
        // Build the potentially large environment pane only when disclosed.
        self.environmentText = copy[5];
    }
    self.status = Label(self.surface, @"Touch ID waiting", body, NSMakeRect(24, height - 68, contentWidth - 90, 22));
    self.countdown = Label(self.surface, @"", body, NSMakeRect(24, height - 41, 220, 22));
    self.countdown.textColor = NSColor.secondaryLabelColor;
    NSButton *deny = [NSButton buttonWithTitle:@"Deny" target:self action:@selector(deny:)];
    deny.bezelStyle = NSBezelStyleRounded;
    deny.frame = NSMakeRect(width - 106, height - 53, 82, 32);
    deny.keyEquivalent = @"\033";
    [self.surface addSubview:deny];
}

- (void)toggleEnvironment:(NSButton *)sender {
    @try {
        if (!self.environmentPane) {
            self.environmentPane = TextPane(self.surface, self.environmentText, @"Environment",
                [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular],
                self.detailsPane.frame, YES);
        }
        self.environmentPane.hidden = sender.state != NSControlStateValueOn;
        self.detailsPane.hidden = !self.environmentPane.hidden;
        sender.accessibilityExpanded = !self.environmentPane.hidden;
        sender.image = [NSImage imageWithSystemSymbolName:self.environmentPane.hidden ? @"chevron.right" : @"chevron.down"
                                 accessibilityDescription:nil];
    } @catch (NSException *exception) {
        (void)exception;
        [self finish:ReviewUnavailable code:6];
    }
}

- (void)attachAuthenticationView {
    self.authView.accessibilityLabel = @"Touch ID";
    self.authView.hidden = YES;
    NSSize size = self.surface.bounds.size;
    NSSize authSize = self.authView.fittingSize;
    if (authSize.width <= 0 || authSize.height <= 0) authSize = NSMakeSize(40, 40);
    self.authView.frame = NSMakeRect(size.width - 126 - authSize.width,
        size.height - 36 - authSize.height / 2, authSize.width, authSize.height);
    [self.surface addSubview:self.authView];
    self.status.stringValue = @"Touch ID waiting · Review the request";
}

- (void)completeRound:(ReviewReply)reply {
    void (^completion)(ReviewReply) = self.completion;
    self.completion = nil;
    self.attempt = NULL;
    if (completion) completion(reply);
}

- (void)finish:(ReviewResult)result code:(int64_t)code {
    if (self.closed) return;
    self.closed = YES;
    @try {
        [self.timer invalidate];
        self.timer = nil;
        [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self];
        if (result != ReviewAuthenticated) [self.context invalidate];
        self.window.delegate = nil;
        [self.window orderOut:nil];
        [self.window close];
    } @catch (NSException *exception) {
        (void)exception;
        result = ReviewFailed;
        code = 2;
    }
    self.terminalReply = (ReviewReply){result, code};
    // While between rounds there is no waiting worker. Remember a Deny or
    // close box action so the next round receives it instead of reopening.
    if (self.completion && activeReview == self) activeReview = nil;
    [self completeRound:self.terminalReply];
}

- (void)interrupt {
    if (self.interrupted) return;
    self.interrupted = YES;
    self.evaluating = NO;
    self.visibleSince = 0;
    self.sawEnd = NO;
    [self.context invalidate];
    self.context = nil;
    [self.authView removeFromSuperview];
    self.authView = nil;
    self.access = nil;
    self.status.stringValue = @"Touch ID paused · Waiting for the window";
    // Keep the panel and scroll position; let the same panel come back into
    // view naturally, without ordering it to the front on every timer tick.
}

- (BOOL)canReview {
    NSTimeInterval left = self.expiresAt - NSDate.date.timeIntervalSince1970;
    int32_t state = self.attemptState(self.attempt);
    if (left <= 0 || state == 0) {
        [self finish:ReviewExpired code:0];
        return NO;
    }
    if (state == 2 && !self.wasVisible) {
        [self finish:ReviewLocked code:0];
        return NO;
    }
    BOOL visible = state == 1 && !self.screensAsleep && ReviewIsVisible(self.window);
    BOOL timedOut = NSProcessInfo.processInfo.systemUptime - self.presentedAt > 2.0;
    switch (self.visibilityDecision(self.wasVisible, self.interrupted, visible, timedOut)) {
        case VisibilityVisible:
            self.wasVisible = YES;
            self.countdown.stringValue = [NSString stringWithFormat:@"Expires in %.0f s", ceil(left)];
            return YES;
        case VisibilityUnavailable:
            [self finish:ReviewUnavailable code:9];
            break;
        case VisibilityInterrupt:
            [self interrupt];
            break;
        case VisibilityRetry:
            [self completeRound:(ReviewReply){ReviewInterrupted, 0}];
            break;
        case VisibilityWait:
            break;
    }
    return NO;
}

- (void)windowDidChangeOcclusionState:(NSNotification *)notification {
    (void)notification;
    [self tick:nil];
}

- (void)screensDidSleep:(NSNotification *)notification {
    (void)notification;
    [self screenSleepChanged:YES];
}

- (void)screensDidWake:(NSNotification *)notification {
    (void)notification;
    [self screenSleepChanged:NO];
}

- (void)screenSleepChanged:(BOOL)asleep {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ [self screenSleepChanged:asleep]; });
        return;
    }
    self.screensAsleep = asleep;
    [self tick:nil];
}

- (void)deny:(id)sender { (void)sender; [self finish:ReviewDenied code:0]; }
- (BOOL)windowShouldClose:(NSWindow *)window {
    (void)window;
    [self deny:nil];
    return NO;
}

- (BOOL)commandEndVisible {
    return NSMaxY(self.commandPane.documentVisibleRect) >= NSHeight(self.commandPane.documentView.frame);
}

- (void)tick:(NSTimer *)timer {
    (void)timer;
    if (!self.completion) return;
    @try {
        if (![self canReview] || self.evaluating) return;
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        if (self.visibleSince == 0) self.visibleSince = now;
        self.sawEnd |= self.commandEndVisible;
        if (!self.sawEnd) {
            self.status.stringValue = @"Scroll to the end of the command to enable Touch ID";
            return;
        }
        if (now - self.visibleSince < 1.0) {
            self.status.stringValue = @"Touch ID waiting · Review the request";
            return;
        }
        self.evaluating = YES;
        self.authView.hidden = NO;
        self.status.stringValue = @"Touch ID ready · Touch the sensor";
        __weak OshiokiReview *review = self;
        __weak LAContext *evaluatedContext = self.context;
        [self.context evaluateAccessControl:(__bridge SecAccessControlRef)self.access operation:LAAccessControlOperationUseKeySign
                             localizedReason:@"authorize this Oshioki request"
                                       reply:^(BOOL success, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                OshiokiReview *current = review;
                @try {
                    LAContext *evaluated = evaluatedContext;
                    if (!evaluated || !current.completion || current.context != evaluated) return;
                    if (![current canReview]) return;
                    if (success) {
                        [current finish:ReviewAuthenticated code:0];
                    } else if ([error.domain isEqualToString:LAErrorDomain] &&
                               error.code == LAErrorSystemCancel) {
                        // The system can cancel before AppKit delivers an
                        // occlusion update, for example during a Space change.
                        [current interrupt];
                    } else if ([error.domain isEqualToString:LAErrorDomain] &&
                               error.code == LAErrorNotInteractive) {
                        [current finish:ReviewUnavailable code:7];
                    } else {
                        // Explicit denial comes only from our window controls.
                        [current finish:ReviewFailed code:error.code];
                    }
                } @catch (NSException *exception) {
                    (void)exception;
                    [current finish:ReviewUnavailable code:6];
                }
            });
        }];
    } @catch (NSException *exception) {
        (void)exception;
        [self finish:ReviewUnavailable code:6];
    }
}
@end

static NSArray<NSString *> *CopyFields(const char *const *fields) {
    NSMutableArray<NSString *> *copy = [NSMutableArray arrayWithCapacity:6];
    for (NSUInteger i = 0; i < 6; i++) [copy addObject:@(fields[i])];
    return copy;
}

static Class AuthenticationViewClass(void) {
    static Class viewClass;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (@available(macOS 12.0, *)) {
            // Keep the framework loaded for the lifetime of its ObjC classes.
            if (dlopen("/System/Library/Frameworks/LocalAuthenticationEmbeddedUI.framework/"
                       "LocalAuthenticationEmbeddedUI", RTLD_LAZY | RTLD_LOCAL)) {
                viewClass = NSClassFromString(@"LAAuthenticationView");
            }
        }
    });
    return viewClass;
}

static NSScreen *ActiveScreen(void) {
    NSPoint pointer = NSEvent.mouseLocation;
    for (NSScreen *screen in NSScreen.screens) {
        if (NSPointInRect(pointer, screen.frame)) return screen;
    }
    return NSScreen.mainScreen;
}

int32_t oshioki_app_prepare(void) {
    @autoreleasepool {
        @try {
            if (![NSThread isMainThread] || !ActiveScreen()) return 0;
            return [[NSApplication sharedApplication] setActivationPolicy:NSApplicationActivationPolicyAccessory];
        } @catch (NSException *exception) {
            (void)exception;
            return 0;
        }
    }
}

void oshioki_app_run(void) {
    @autoreleasepool { [NSApp run]; }
}

void oshioki_app_stop(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSApp stop:nil];
        // Wake -run, which observes stop after handling an event.
        [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined
            location:NSZeroPoint modifierFlags:0 timestamp:0 windowNumber:0 context:nil
            subtype:0 data1:0 data2:0] atStart:NO];
    });
}

void oshioki_close_review(uint64_t session) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (activeReview.session == session) {
            [activeReview finish:ReviewExpired code:0];
            activeReview = nil;
        }
    });
}

ReviewReply oshioki_show_review(uint64_t session, const char *const *fields,
                               void *contextPointer, SecKeyRef key, int64_t expiresAt,
                               AttemptState attemptState, const void *attempt,
                               VisibilityDecision visibilityDecision) {
    @autoreleasepool {
        if ([NSThread isMainThread]) return (ReviewReply){ReviewUnavailable, 1};
        NSArray<NSString *> *copy;
        LAContext *context = (__bridge LAContext *)contextPointer;
        id access;
        @try {
            copy = CopyFields(fields);
            NSDictionary *attributes = CFBridgingRelease(SecKeyCopyAttributes(key));
            access = attributes[(__bridge id)kSecAttrAccessControl];
            if (!access || CFGetTypeID((__bridge CFTypeRef)access) != SecAccessControlGetTypeID()) {
                return (ReviewReply){ReviewUnavailable, 2};
            }
        } @catch (NSException *exception) {
            (void)exception;
            return (ReviewReply){ReviewUnavailable, 6};
        }
        dispatch_semaphore_t finished = dispatch_semaphore_create(0);
        __block ReviewReply reply;
        dispatch_async(dispatch_get_main_queue(), ^{
            int32_t state = attemptState(attempt);
            if (state != 1 || expiresAt <= NSDate.date.timeIntervalSince1970) {
                reply = (ReviewReply){state == 2 ? ReviewLocked : ReviewExpired, 0};
                dispatch_semaphore_signal(finished);
                return;
            }
            OshiokiReview *review = activeReview;
            if (review && (review.session != session || review.completion)) {
                reply = (ReviewReply){ReviewFailed, 0};
                dispatch_semaphore_signal(finished);
                return;
            }
            if (review.closed) {
                reply = review.terminalReply;
                activeReview = nil;
                dispatch_semaphore_signal(finished);
                return;
            }
            if (!review) review = [OshiokiReview new];
            review.session = session;
            review.completion = ^(ReviewReply result) {
                reply = result;
                dispatch_semaphore_signal(finished);
            };
            @try {
                Class viewClass = AuthenticationViewClass();
                if (!viewClass) {
                    [review finish:ReviewUnavailable code:3];
                    return;
                }
                review.context = context;
                context.localizedFallbackTitle = @"";
                context.touchIDAuthenticationAllowableReuseDuration = 0;
                NSError *error = nil;
                if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error] ||
                    context.biometryType != LABiometryTypeTouchID) {
                    [review finish:ReviewUnavailable code:8];
                    return;
                }
                review.authView = (NSView *)[(id<OshiokiAuthenticationView>)[viewClass alloc] initWithContext:context];
                if (!review.authView) {
                    [review finish:ReviewUnavailable code:3];
                    return;
                }
                review.access = access;
                review.attempt = attempt;
                review.attemptState = attemptState;
                review.expiresAt = expiresAt;
                review.visibilityDecision = visibilityDecision;
                review.interrupted = NO;
                review.visibleSince = 0;
                if (review.window) {
                    [review attachAuthenticationView];
                    return;
                }
                NSScreen *screen = ActiveScreen();
                if (!screen) {
                    [review finish:ReviewUnavailable code:4];
                    return;
                }
                NSRect screenFrame = screen.visibleFrame;
                NSSize size = NSMakeSize(MIN(760, NSWidth(screenFrame) - 24),
                                         MIN(580, NSHeight(screenFrame) - 52));
                if (size.width < 540 || size.height < 390) {
                    [review finish:ReviewUnavailable code:5];
                    return;
                }
                [review layout:copy size:size];
                [review attachAuthenticationView];
                review.window = [[NSPanel alloc] initWithContentRect:(NSRect){NSZeroPoint, size}
                    styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskNonactivatingPanel
                    backing:NSBackingStoreBuffered defer:NO screen:screen];
                review.window.releasedWhenClosed = NO;
                review.window.title = @"Oshioki";
                review.window.contentView = review.surface;
                review.presentedAt = NSProcessInfo.processInfo.systemUptime;
                review.window.delegate = review;
                review.window.defaultButtonCell = nil;
                review.window.hidesOnDeactivate = NO;
                review.window.level = NSStatusWindowLevel;
                review.window.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces |
                    NSWindowCollectionBehaviorFullScreenAuxiliary | NSWindowCollectionBehaviorTransient;
                [review.window setFrameOrigin:NSMakePoint(NSMidX(screenFrame) - size.width / 2,
                                                         NSMidY(screenFrame) - NSHeight(review.window.frame) / 2)];
                activeReview = review;
                // A nonactivating panel can take keyboard input when clicked,
                // without activating the app or stealing focus on presentation.
                review.timer = [NSTimer timerWithTimeInterval:0.1 target:review
                    selector:@selector(tick:) userInfo:nil repeats:YES];
                [NSRunLoop.mainRunLoop addTimer:review.timer forMode:NSRunLoopCommonModes];
                NSNotificationCenter *workspace = NSWorkspace.sharedWorkspace.notificationCenter;
                [workspace addObserver:review selector:@selector(screensDidSleep:)
                                  name:NSWorkspaceScreensDidSleepNotification object:nil];
                [workspace addObserver:review selector:@selector(screensDidWake:)
                                  name:NSWorkspaceScreensDidWakeNotification object:nil];
                [review.window orderFrontRegardless];
            } @catch (NSException *exception) {
                (void)exception;
                [review finish:ReviewUnavailable code:6];
            }
        });
        dispatch_semaphore_wait(finished, DISPATCH_TIME_FOREVER);
        return reply;
    }
}

bool oshioki_render_review(const char *const *fields, const char *path, bool dark) {
    @autoreleasepool {
        @try {
            if (![NSThread isMainThread]) return false;
            [NSApplication sharedApplication];
            NSAppearance *appearance = [NSAppearance appearanceNamed:dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
            __block BOOL written = NO;
            [appearance performAsCurrentDrawingAppearance:^{
                OshiokiReview *review = [OshiokiReview new];
                [review layout:CopyFields(fields) size:NSMakeSize(760, 580)];
                review.surface.appearance = appearance;
                review.status.stringValue = [review commandEndVisible] ? @"Touch ID waiting · Review the request" :
                    @"Scroll to the end of the command to enable Touch ID";
                review.countdown.stringValue = @"Expires in 60 s";
                NSBitmapImageRep *image = [review.surface bitmapImageRepForCachingDisplayInRect:review.surface.bounds];
                [review.surface cacheDisplayInRect:review.surface.bounds toBitmapImageRep:image];
                NSData *png = [image representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
                written = [png writeToFile:@(path) atomically:YES];
            }];
            return written;
        } @catch (NSException *exception) {
            (void)exception;
            return false;
        }
    }
}
