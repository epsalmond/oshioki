#import <AppKit/AppKit.h>
#import <LocalAuthentication/LocalAuthentication.h>

@protocol OshiokiAuthenticationView
- (instancetype)initWithContext:(LAContext *)context controlSize:(NSControlSize)controlSize;
@end

#ifndef OSHIOKI_SIMULATED_TOUCH
Class OshiokiAuthenticationViewClass(void);
#endif
NSScreen *OshiokiActiveScreen(void);
