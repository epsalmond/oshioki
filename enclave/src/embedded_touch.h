#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <LocalAuthentication/LocalAuthentication.h>

@protocol OshiokiAuthenticationView
- (instancetype)initWithContext:(LAContext *)context controlSize:(NSControlSize)controlSize;
@end

typedef NS_ENUM(int32_t, OshiokiWindowCoverage) {
    OshiokiWindowNotFound,
    OshiokiWindowCovered,
    OshiokiWindowClear,
    OshiokiWindowUnderFullDisplayOverlay
};

#ifndef OSHIOKI_SIMULATED_TOUCH
Class OshiokiAuthenticationViewClass(void);
#endif
NSScreen *OshiokiActiveScreen(void);
OshiokiWindowCoverage OshiokiWindowCoverageForRect(CGWindowID window, CGRect rect,
                                                   CGRect display, BOOL allowFullDisplayOverlay);
