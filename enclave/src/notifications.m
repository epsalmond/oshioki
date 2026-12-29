// Crash-safe Objective-C wrapper around UNUserNotificationCenter.
//
// UNUserNotificationCenter throws NSInternalInconsistencyException
// ("bundleProxyForCurrentProcess is nil") when launched from a bare binary or
// unsigned bundle outside LaunchServices. Swift cannot catch ObjC exceptions
// and the workspace compiles with panic = "abort", so every call is isolated
// inside @try/@catch here.

#import <AppKit/AppKit.h>
#import <UserNotifications/UserNotifications.h>
#import <stdint.h>

typedef void (*OshiokiNotificationClick)(uint64_t viewId);

@interface OshiokiNotificationDelegate : NSObject <UNUserNotificationCenterDelegate>
@property(nonatomic) OshiokiNotificationClick onClick;
@end

@implementation OshiokiNotificationDelegate
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler {
    (void)center;
    (void)notification;
    if (@available(macOS 11.0, *)) {
        completionHandler(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionSound);
    } else {
        completionHandler(UNNotificationPresentationOptionSound);
    }
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
didReceiveNotificationResponse:(UNNotificationResponse *)response
         withCompletionHandler:(void (^)(void))completionHandler {
    (void)center;
    @try {
        NSNumber *value = response.notification.request.content.userInfo[@"view_id"];
        uint64_t viewId = [value isKindOfClass:[NSNumber class]] ? value.unsignedLongLongValue : 0;
        if (self.onClick) {
            self.onClick(viewId);
        }
    } @catch (NSException *exception) {
        (void)exception;
    }
    completionHandler();
}
@end

static OshiokiNotificationDelegate *notificationDelegate;
static BOOL notificationAuthorizationRequested = NO;

void oshioki_notifications_install(OshiokiNotificationClick onClick) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            @try {
                UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
                if (!center) return;
                if (!notificationDelegate) {
                    notificationDelegate = [OshiokiNotificationDelegate new];
                }
                notificationDelegate.onClick = onClick;
                center.delegate = notificationDelegate;
            } @catch (NSException *exception) {
                (void)exception;
            }
        }
    });
}

void oshioki_post_auto_deny_notification(const char *coalesceId, const char *title, const char *body, uint64_t viewId) {
    if (!coalesceId || !title || !body) return;
    NSString *idCopy = @(coalesceId);
    NSString *titleCopy = @(title);
    NSString *bodyCopy = @(body);
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            @try {
                UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
                if (!center) return;
                void (^deliver)(void) = ^{
                    @try {
                        UNMutableNotificationContent *content = [UNMutableNotificationContent new];
                        content.title = titleCopy;
                        content.body = bodyCopy;
                        content.sound = [UNNotificationSound defaultSound];
                        content.userInfo = @{@"view_id": @(viewId)};
                        NSString *identifier = idCopy.length > 0 ? idCopy : @"oshioki-autodenied";
                        UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:identifier
                                                                                              content:content
                                                                                              trigger:nil];
                        [center addNotificationRequest:request withCompletionHandler:nil];
                    } @catch (NSException *exception) {
                        (void)exception;
                    }
                };
                if (!notificationAuthorizationRequested) {
                    notificationAuthorizationRequested = YES;
                    [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert | UNAuthorizationOptionSound)
                                          completionHandler:^(BOOL granted, NSError *error) {
                        (void)error;
                        if (granted) {
                            deliver();
                        }
                    }];
                } else {
                    deliver();
                }
            } @catch (NSException *exception) {
                (void)exception;
            }
        }
    });
}
