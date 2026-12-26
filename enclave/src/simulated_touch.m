#import "simulated_touch.h"
#import <LocalAuthentication/LocalAuthentication.h>

#include <stdatomic.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <unistd.h>

bool oshioki_in_vm(void) {
    int present = 0;
    size_t length = sizeof(present);
    return sysctlbyname("kern.hv_vmm_present", &present, &length, NULL, 0) == 0 && present == 1;
}

static NSString *ControlDirectory(void) {
    return NSProcessInfo.processInfo.environment[@"OSHIOKI_VM_TOUCH_DIR"];
}

@implementation OshiokiSimulatedTouch {
    NSString *_identifier;
    NSString *_kind;
    NSString *_replyPath;
    NSString *_lastReply;
    NSTimeInterval _presentedAt;
    NSTimeInterval _due;
    BOOL _finished;
    atomic_bool _cancelled;
}

- (instancetype)initForHistory:(BOOL)history {
    if ((self = [super init])) {
        _identifier = NSUUID.UUID.UUIDString;
        _kind = history ? @"history" : @"signature";
        _replyPath = [ControlDirectory() stringByAppendingPathComponent:_identifier];
        _presentedAt = NSDate.date.timeIntervalSince1970;
        atomic_init(&_cancelled, false);
        [self record:@"prompt"];
    }
    return self;
}

- (void)record:(NSString *)event {
    NSString *path = [ControlDirectory() stringByAppendingPathComponent:@"touch.tsv"];
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    NSString *line = [NSString stringWithFormat:@"%.3f\t%@\t%@\t%@\n",
                      NSDate.date.timeIntervalSince1970, _identifier, _kind, event];
    NSData *bytes = [line dataUsingEncoding:NSUTF8StringEncoding];
    (void)write(fd, bytes.bytes, bytes.length);
    close(fd);
}

- (BOOL)consumeFinger {
    NSString *path = [ControlDirectory() stringByAppendingPathComponent:@"finger"];
    NSString *time = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
    if (!time) return NO;
    NSTimeInterval due = time.doubleValue;
    NSTimeInterval now = NSDate.date.timeIntervalSince1970;
    // There is one event shared by every prompt. A prompt that opens after
    // the finger landed cannot pick up the event later.
    if (due < _presentedAt || now < due || now - due > 0.1) return NO;
    NSString *receipt = [ControlDirectory() stringByAppendingPathComponent:@"finger-used"];
    if (rename(path.fileSystemRepresentation, receipt.fileSystemRepresentation) != 0) return NO;
    [self record:@"finger"];
    return YES;
}

- (SimulatedTouchResult)pollWithCancellation:(BOOL)cancelled {
    NSString *reply = [[NSString stringWithContentsOfFile:_replyPath encoding:NSUTF8StringEncoding error:NULL]
        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    BOOL ignoresCancellation = [reply hasPrefix:@"ignore "];
    if ([self consumeFinger]) return cancelled ? SimulatedTouchCancel : SimulatedTouchYes;
    if (cancelled && !ignoresCancellation) return SimulatedTouchCancel;
    if ([reply isEqualToString:@"yes"]) return SimulatedTouchYes;
    if ([reply isEqualToString:@"no"]) return SimulatedTouchNo;
    if ([reply isEqualToString:@"cancel"]) return SimulatedTouchCancel;
    BOOL delayed = [reply hasPrefix:@"yes "];
    if (delayed || ignoresCancellation) {
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        if (![_lastReply isEqualToString:reply]) {
            _lastReply = reply;
            double delay = [[reply substringFromIndex:delayed ? 4 : 7] doubleValue];
            _due = now + MIN(120000, MAX(0, delay)) / 1000;
        }
        if (now >= _due) return SimulatedTouchYes;
    }
    return SimulatedTouchWaiting;
}

- (void)finish:(SimulatedTouchResult)result {
    if (_finished) return;
    _finished = YES;
    [self record:result == SimulatedTouchYes ? @"yes" : result == SimulatedTouchNo ? @"no" : @"cancel"];
}

- (void)cancel {
    atomic_store(&_cancelled, true);
}

- (void)evaluateInWindow:(NSWindow *)window reply:(void (^)(BOOL, NSError *))reply {
    __weak NSWindow *host = window;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        SimulatedTouchResult result = SimulatedTouchWaiting;
        while (result == SimulatedTouchWaiting) {
            @autoreleasepool {
                BOOL cancelled = atomic_load(&self->_cancelled);
                // LAAuthenticationView pauses the sensor unless its app is
                // active or its window has the keyboard.
                __block BOOL listening = cancelled;
                if (!cancelled) dispatch_sync(dispatch_get_main_queue(), ^{ listening = NSApp.active || host.keyWindow; });
                if (listening) result = [self pollWithCancellation:cancelled];
            }
            if (result == SimulatedTouchWaiting) [NSThread sleepForTimeInterval:0.02];
        }
        [self finish:result];
        NSError *error = result == SimulatedTouchYes ? nil :
            [NSError errorWithDomain:LAErrorDomain
                                code:result == SimulatedTouchNo ? LAErrorAuthenticationFailed : LAErrorAppCancel
                            userInfo:nil];
        reply(result == SimulatedTouchYes, error);
    });
}
@end

int32_t oshioki_simulated_sheet(bool history, bool (*cancelled)(const void *), const void *state) {
    @autoreleasepool {
        if (cancelled(state)) return SimulatedTouchCancel;
        NSTask *panel = [NSTask new];
        NSFileManager *files = NSFileManager.defaultManager;
        NSString *ready = [ControlDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        NSString *hold = [ControlDirectory() stringByAppendingPathComponent:@"hold-history-panel"];
        BOOL staged = history && [files fileExistsAtPath:hold];
        panel.executableURL = [NSURL fileURLWithPath:NSProcessInfo.processInfo.environment[@"OSHIOKI_VM_UI"]];
        panel.arguments = @[@"touch-panel", history ? @"Ledger" : @"approval",
                            [NSString stringWithFormat:@"%d", getpid()], ready];
        if (staged) panel.arguments = [panel.arguments arrayByAddingObject:hold];
        if (![panel launchAndReturnError:NULL]) return SimulatedTouchCancel;
        if (staged) {
            [files createFileAtPath:[ControlDirectory() stringByAppendingPathComponent:@"history-panel-starting"]
                           contents:NSData.data attributes:nil];
        }
        NSTimeInterval limit = NSProcessInfo.processInfo.systemUptime + 3;
        while (panel.running && (staged || !cancelled(state)) && NSProcessInfo.processInfo.systemUptime < limit &&
               ![files fileExistsAtPath:ready]) {
            [NSThread sleepForTimeInterval:0.02];
        }
        BOOL presented = [files fileExistsAtPath:ready];
        if (!presented || (!staged && cancelled(state))) {
            if (panel.running) [panel terminate];
            [panel waitUntilExit];
            return SimulatedTouchCancel;
        }
        [files removeItemAtPath:ready error:NULL];
        OshiokiSimulatedTouch *touch = [[OshiokiSimulatedTouch alloc] initForHistory:history];
        if (staged) {
            // Model an in-flight sheet that gained focus just as cancellation
            // arrived. Its teardown leaves a short interval to observe focus.
            NSTimeInterval closing = NSProcessInfo.processInfo.systemUptime + 0.15;
            while (panel.running && NSProcessInfo.processInfo.systemUptime < closing) {
                [touch consumeFinger];
                [NSThread sleepForTimeInterval:0.02];
            }
        }
        SimulatedTouchResult result = SimulatedTouchWaiting;
        while (panel.running && result == SimulatedTouchWaiting) {
            @autoreleasepool {
                result = [touch pollWithCancellation:cancelled(state)];
            }
            if (result == SimulatedTouchWaiting) [NSThread sleepForTimeInterval:0.02];
        }
        if (panel.running) [panel terminate];
        [panel waitUntilExit];
        if (result == SimulatedTouchWaiting) result = SimulatedTouchCancel;
        [touch finish:result];
        return result;
    }
}
