// Build this as a separate executable so AppKit runs on the main thread.
// Exercise the production panel without ordering it onscreen or creating a key.
#import "../src/approval_window.m"

static void Require(BOOL condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "approval window: %s\n", message);
        exit(1);
    }
}

// Record attempts to start evaluation. Never interact with LocalAuthentication.
@interface EvaluationCounter : NSObject
@property(nonatomic) NSUInteger requests;
@property(nonatomic) BOOL invalidated;
@end
@implementation EvaluationCounter
- (void)invalidate { self.invalidated = YES; }
- (void)evaluateAccessControl:(SecAccessControlRef)access operation:(LAAccessControlOperation)operation
              localizedReason:(NSString *)reason reply:(void (^)(BOOL, NSError *))reply {
    (void)access;
    (void)reason;
    (void)reply;
    Require(operation == LAAccessControlOperationUseKeySign, "unexpected evaluation type");
    self.requests++;
}
@end

@interface VisibleReview : OshiokiReview
@end
@implementation VisibleReview
- (BOOL)canReview { return !self.closed; }
@end

static OshiokiReview *Fixture(NSString *command, NSSize available) {
    OshiokiReview *review = [VisibleReview new];
    NSData *logo = [NSData dataWithContentsOfFile:@"assets/oshioki-cli.png"];
    NSArray *fields = @[
        @"Run as administrator on WWWWWWWWWWWWWWWW", @"", command, @"", @"Environment (2)",
        @"PATH=one\nPATH=two", @"Signs only this command.",
        @"", @"", @"Requested by", @"demo (UID 501)", @"Target account", @"UID 0",
        @"Working folder", @"/srv", @"Caller chain", @"sudo (123) → shell (122)",
        @"Requester’s label", @"Example", @"", @""
    ];
    Require(logo.length && fields.count == FieldCount, "invalid fixture");
    Require([review layout:fields width:available.width maxHeight:available.height logo:logo],
            "request did not fit");
    [review.surface layoutSubtreeIfNeeded];
    Require(NSHeight(review.surface.frame) <= available.height, "panel extended below the screen");
    return review;
}

static void TestCommand(OshiokiReview *review, NSString *command, BOOL scrolls) {
    NSTextView *text = (NSTextView *)review.commandPane.documentView;
    Require([text.string isEqualToString:command] && text.selectable && !text.editable,
            "command must be complete, selectable and read-only");
    EvaluationCounter *counter = [EvaluationCounter new];
    review.context = (id)counter;
    review.completion = ^(ReviewReply reply) { (void)reply; };
    [review tick:nil];
    Require(!counter.requests && review.visibleSince > 0, "biometrics started on presentation");
    review.visibleSince = NSProcessInfo.processInfo.systemUptime - 1.1;
    [review tick:nil];
    if (scrolls) {
        Require(!counter.requests && review.surface.phase == SealScroll, "scroll gate opened early");
        [text scrollPoint:NSMakePoint(0, NSHeight(text.frame))];
        NSLayoutManager *layout = text.layoutManager;
        NSRect last = [layout boundingRectForGlyphRange:NSMakeRange(layout.numberOfGlyphs - 1, 1)
                                       inTextContainer:text.textContainer];
        last.origin.x += text.textContainerOrigin.x;
        last.origin.y += text.textContainerOrigin.y;
        Require(NSContainsRect(review.commandPane.documentVisibleRect, last), "last glyph unreachable");
        [review tick:nil];
    }
    [review tick:nil];
    Require(counter.requests == 1 && review.surface.phase == SealReady, "expected one evaluation");
    [review interrupt];
    Require(counter.invalidated && !review.context && !review.visibleSince && !review.sawEnd,
            "interruption did not reset the review");
    [review deny:nil];
}

static void TestDisclosure(NSString *command) {
    // The window can fit the command and metadata but has no spare room for another pane.
    OshiokiReview *review = Fixture(command, NSMakeSize(480, 400));
    review.disclosure.state = NSControlStateValueOn;
    [review toggleEnvironment:review.disclosure];
    NSTextView *env = (NSTextView *)review.environmentPane.documentView;
    Require(!review.environmentPane.hidden && NSHeight(review.environmentPane.frame) > 0 &&
            [env.string isEqualToString:@"PATH=one\nPATH=two"], "environment contents inaccessible");
    Require(NSContainsRect(review.surface.bounds, review.denyButton.frame), "Deny offscreen");
    review.disclosure.state = NSControlStateValueOff;
    [review toggleEnvironment:review.disclosure];
    Require(!review.detailsPane.hidden && review.environmentPane.hidden, "details failed to return");
}

// Only simulate the key-window bit. AppKit retains control of the user's keyboard.
@interface TestKeyPanel : OshiokiSealPanel
@property(nonatomic) BOOL hasFocus;
@end
@implementation TestKeyPanel
- (BOOL)isKeyWindow { return self.hasFocus; }
@end

static void TestEscape(void) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    TestKeyPanel *panel = [[TestKeyPanel alloc] initWithContentRect:review.surface.frame
        styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
        backing:NSBackingStoreBuffered defer:YES];
    panel.releasedWhenClosed = NO;
    panel.contentView = review.surface;
    Require(panel.canBecomeKeyWindow && !panel.defaultButtonCell, "unexpected keyboard policy");
    review.window = panel;
    [review windowDidResignKey:[NSNotification notificationWithName:NSWindowDidResignKeyNotification
                                                            object:panel]];
    Require(!review.denyButton.showsEscape, "Escape hint visible when the panel is inactive");
    panel.hasFocus = YES;
    [review windowDidBecomeKey:[NSNotification notificationWithName:NSWindowDidBecomeKeyNotification
                                                            object:panel]];
    Require(review.denyButton.showsEscape, "Escape hint missing when the panel is key");
    Require([panel makeFirstResponder:review.commandPane.documentView], "cannot focus command");
    __block NSUInteger replies = 0;
    review.completion = ^(ReviewReply reply) {
        Require(reply.result == ReviewDenied, "Escape did not deny");
        replies++;
    };
    __weak OshiokiReview *weakReview = review;
    panel.escapeHandler = ^BOOL{
        [weakReview deny:nil];
        return YES;
    };
    [panel sendEvent:[NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint
        modifierFlags:0 timestamp:0 windowNumber:0 context:nil characters:@"\033"
        charactersIgnoringModifiers:@"\033" isARepeat:NO keyCode:53]];
    [review finish:ReviewExpired code:0];
    Require(replies == 1 && review.terminalReply.result == ReviewDenied, "lost or duplicate denial");
    Require(!panel.visible && !panel.escapeHandler, "panel did not release keyboard handling");
}

int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        NSSize screen = NSMakeSize(560, 720);
        NSString *shortText = @"/usr/bin/id -u";
        NSString *longText = [@"" stringByPaddingToLength:65535 withString:@"a" startingAtIndex:0];
        OshiokiReview *brief = Fixture(shortText, screen);
        OshiokiReview *longer = Fixture(longText, screen);
        Require(NSHeight(brief.surface.frame) < NSHeight(longer.surface.frame), "short panel too tall");
        TestCommand(brief, shortText, NO);
        TestCommand(longer, longText, YES);
        TestEscape();
        TestDisclosure(longText);
        puts("Mac approval window checks passed");
    }
    return 0;
}
