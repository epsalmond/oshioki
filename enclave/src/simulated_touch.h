#import <AppKit/AppKit.h>

typedef NS_ENUM(int32_t, SimulatedTouchResult) {
    SimulatedTouchWaiting,
    SimulatedTouchYes,
    SimulatedTouchNo,
    SimulatedTouchCancel,
};

@interface OshiokiSimulatedTouch : NSObject
- (instancetype)initForHistory:(BOOL)history;
- (SimulatedTouchResult)pollWithCancellation:(BOOL)cancelled;
- (void)finish:(SimulatedTouchResult)result;
- (void)cancel;
- (void)evaluateInWindow:(NSWindow *)window reply:(void (^)(BOOL, NSError *))reply;
@end
