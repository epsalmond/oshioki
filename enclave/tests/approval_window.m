// Build this as a separate executable so AppKit runs on the main thread.
// Exercise the production panel without ordering it onscreen or creating a key.
#import "../src/approval_window.m"
#include <stdatomic.h>
#ifdef OSHIOKI_LEDGER_TEST
#include "../src/ledger/boundary.h"
#endif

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
@property(nonatomic, copy) void (^reply)(BOOL, NSError *);
@end
@implementation EvaluationCounter
- (void)invalidate { self.invalidated = YES; }
- (void)evaluateAccessControl:(SecAccessControlRef)access operation:(LAAccessControlOperation)operation
              localizedReason:(NSString *)reason reply:(void (^)(BOOL, NSError *))reply {
    (void)access;
    (void)reason;
    self.reply = reply;
    Require(operation == LAAccessControlOperationUseKeySign, "unexpected evaluation type");
    self.requests++;
}
@end

@interface VisibleReview : OshiokiReview
@end
@implementation VisibleReview
- (BOOL)roundActive:(int32_t *)stateOut {
    if (self.closed || self.reflowingDisplay || !self.completion) return NO;
    if (stateOut) *stateOut = 1;
    return YES;
}
- (BOOL)applyVisibility:(PanelVisibility)panelVisibility { return !self.closed && panelVisibility == PanelVisibilityClear; }
- (void)checkVisibility:(void (^)(PanelVisibility))reply { reply(self.closed ? PanelVisibilityUnavailable : PanelVisibilityClear); }
@end

static int32_t TestAttemptActive(const void *attempt) {
    (void)attempt;
    return 1;
}

static VisibilityAction TestVisibilityDecision(bool wasVisible, bool interrupted,
                                               PanelVisibility visibility, bool initialTimeout) {
    if (interrupted) return visibility == PanelVisibilityClear ? VisibilityRetry : VisibilityWait;
    if (visibility == PanelVisibilityClear) return VisibilityVisible;
    if (visibility == PanelVisibilityCovered) return VisibilityInterrupt;
    if (wasVisible) return VisibilityInterrupt;
    return initialTimeout ? VisibilityUnavailable : VisibilityWait;
}

@interface OverlayTestReview : OshiokiReview {
@public
    atomic_int coverageValue;
    atomic_bool occlusionVisible;
    atomic_bool pauseWorker;
    atomic_bool workerWaiting;
    atomic_int workerCalls;
}
@property(nonatomic) CGWindowID fakeWindowNumber;
@property(nonatomic, strong) dispatch_semaphore_t workerRelease;
@end

@implementation OverlayTestReview
- (instancetype)init {
    if ((self = [super init])) {
        atomic_init(&coverageValue, OshiokiWindowClear);
        atomic_init(&occlusionVisible, true);
        atomic_init(&pauseWorker, false);
        atomic_init(&workerWaiting, false);
        atomic_init(&workerCalls, 0);
        _fakeWindowNumber = 4242;
        _workerRelease = dispatch_semaphore_create(0);
    }
    return self;
}

- (BOOL)panelOcclusionVisible {
    return atomic_load(&occlusionVisible);
}

- (BOOL)panelRect:(CGRect *)rect windowNumber:(CGWindowID *)number {
    if (!self.window || NSIsEmptyRect(self.window.frame)) return NO;
    *rect = self.window.frame;
    *number = self.fakeWindowNumber;
    return YES;
}

- (OshiokiWindowCoverage)coverageForWindow:(CGWindowID)window rect:(CGRect)rect {
    (void)window;
    (void)rect;
    atomic_fetch_add(&workerCalls, 1);
    if (atomic_load(&pauseWorker)) {
        atomic_store(&workerWaiting, true);
        dispatch_semaphore_wait(self.workerRelease, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
        atomic_store(&workerWaiting, false);
    }
    return (OshiokiWindowCoverage)atomic_load(&coverageValue);
}
@end

static void DrainUntil(BOOL (^condition)(void), const char *message) {
    NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + 2.0;
    while (!condition() && NSProcessInfo.processInfo.systemUptime < deadline) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.02, true);
    }
    Require(condition(), message);
}

static OshiokiReview *FixtureWithContext(NSString *command, NSSize available,
                                         NSString *agentReason, NSString *filterTone,
                                         NSString *filterTitle, NSString *filterSummary,
                                         NSString *filterSignals, NSString *openerLabel) {
    OshiokiReview *review = [VisibleReview new];
    NSData *logo = [NSData dataWithContentsOfFile:@"assets/oshioki-cli.png"];
    NSArray *fields = @[
        @"Run as administrator on WWWWWWWWWWWWWWWW", @"", command, @"", @"Environment (2)",
        @"PATH=one\nPATH=two", @"", @"",
        @"", @"", @"Requested by", @"demo (UID 501)", @"Target account", @"UID 0",
        @"Working folder", @"/srv", @"Caller chain", @"sudo (123) → shell (122)",
        @"Requester’s label", @"Example", @"", @"",
        agentReason ?: @"", filterTone ?: @"", filterTitle ?: @"",
        filterSummary ?: @"", filterSignals ?: @"", openerLabel ?: @""
    ];
    Require(logo.length && fields.count == FieldCount, "invalid fixture");
    Require([review layout:fields width:available.width maxHeight:available.height logo:logo],
            "request did not fit");
    [review.surface layoutSubtreeIfNeeded];
    Require(NSHeight(review.surface.frame) <= available.height, "panel extended below the screen");
    return review;
}

static OshiokiReview *Fixture(NSString *command, NSSize available) {
    return FixtureWithContext(command, available, @"", @"", @"", @"", @"", @"");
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
    review.visibleSince = NSProcessInfo.processInfo.systemUptime - 0.5;
    [review tick:nil];
    Require(!counter.requests, "biometrics started during the first second");
    review.visibleSince = NSProcessInfo.processInfo.systemUptime - 1.1;
    [review tick:nil];
    if (scrolls) {
        Require(!counter.requests && review.surface.phase == SealScroll, "scroll gate opened early");
        [text scrollPoint:NSMakePoint(0, NSHeight(text.frame) - NSHeight(review.commandPane.documentVisibleRect) - 25)];
        [review tick:nil];
        Require(!counter.requests, "biometrics started with the last line hidden");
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
@property(nonatomic) BOOL reclaimedFocus;
@end
@implementation TestKeyPanel
- (BOOL)isKeyWindow { return self.hasFocus; }
- (void)makeKeyAndOrderFront:(id)sender { (void)sender; self.reclaimedFocus = YES; }
@end

static TestKeyPanel *AttachPanel(OshiokiReview *review) {
    TestKeyPanel *panel = [[TestKeyPanel alloc] initWithContentRect:review.surface.frame
        styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
        backing:NSBackingStoreBuffered defer:YES];
    panel.releasedWhenClosed = NO;
    panel.contentView = review.surface;
    Require(panel.canBecomeKeyWindow && !panel.defaultButtonCell, "unexpected keyboard policy");
    review.window = panel;
    return panel;
}

#ifdef OSHIOKI_LEDGER_TEST
void oshioki_test_approval_after_ledger_failure(void) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    Require(!oshioki_ledger_approval_waiting_safely(), "broken Ledger handled another cover");
    TestKeyPanel *panel = AttachPanel(review);
    [panel makeKeyAndOrderFront:nil];
    Require(panel.reclaimedFocus && !panel.visible, "offscreen approval was not presented");
    __block BOOL denied = NO;
    review.completion = ^(ReviewReply reply) { denied = reply.result == ReviewDenied; };
    [review deny:nil];
    Require(denied, "approval did not answer after Ledger broke");
}
#endif

static void TestFooterOrder(CGFloat width) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(width, 720));
    review.authView = [NSView new];
    [review attachAuthenticationView];
    review.previewGlyph = [NSImageView new];
    for (int key = 0; key <= 1; key++) {
        review.rendering = key != 0;
        for (SealPhase phase = SealReview; phase <= SealPaused; phase++) {
            [review showPhase:phase];
            NSRect deny = review.denyButton.frame;
            CGFloat sealLeft = width - review.surface.inset - review.surface.sealSize;
            Require(NSMinX(deny) == review.surface.inset, "Deny must be on the Escape side");
            for (NSTextField *label in @[review.status, review.instructions]) {
                if (label.hidden) {
                    Require(label.stringValue.length == 0, "hidden footer label must clear stale text");
                    continue;
                }
                NSParagraphStyle *style = [label.attributedStringValue attribute:NSParagraphStyleAttributeName
                                                                         atIndex:0 effectiveRange:NULL];
                Require(style.alignment == NSTextAlignmentRight, "instructions must sit next to the seal");
                Require(NSMinX(label.frame) > NSMaxX(deny) && NSMaxX(label.frame) < sealLeft - 24,
                        "footer text overlaps Deny or the seal's circuit traces");
                Require(NSMinY(label.frame) >= review.surface.footerTop &&
                        NSMaxY(label.frame) <= NSHeight(review.surface.bounds), "footer text clipped");
            }
            CGFloat center = sealLeft + review.surface.sealSize / 2;
            Require(NSMidX(review.authView.frame) == center && NSMidX(review.previewGlyph.frame) == center,
                    "Touch ID must be centered in the right-hand seal in both layouts");
        }
    }
}

static void TestEscape(void) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    TestKeyPanel *panel = AttachPanel(review);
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

static EvaluationCounter *Ready(OshiokiReview *review) {
    EvaluationCounter *counter = [EvaluationCounter new];
    review.context = (id)counter;
    review.wasVisible = YES;
    review.visibleSince = NSProcessInfo.processInfo.systemUptime - 1.1;
    review.sawEnd = YES;
    review.totalTime = 30;
    review.expiresAt = NSDate.date.timeIntervalSince1970 + 30;
    review.completion = ^(ReviewReply reply) {
        Require(reply.result != ReviewAuthenticated, "stale callback approved a request");
    };
    [review tick:nil];
    Require(counter.requests == 1 && counter.reply, "evaluation was never armed");
    return counter;
}

static void DeliverSuccess(EvaluationCounter *counter) {
    counter.reply(YES, nil);
    // The production callback dispatches asynchronously to the AppKit queue.
    __block BOOL drained = NO;
    dispatch_async(dispatch_get_main_queue(), ^{
        drained = YES;
        CFRunLoopStop(CFRunLoopGetCurrent());
    });
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 2, false);
    Require(drained, "callback did not run");
}

static void TestCurrentReply(void) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    EvaluationCounter *counter = Ready(review);
    __block NSUInteger replies = 0;
    review.completion = ^(ReviewReply reply) {
        Require(reply.result == ReviewAuthenticated, "current reply was rejected");
        replies++;
    };
    DeliverSuccess(counter);
    Require(review.closed && replies == 1, "current reply failed to complete once");
}

static BOOL reviewReplied;

static void RequireReplyBeforeLedgerRedraw(void) {
    Require(reviewReplied, "Ledger redraw began before the answer was returned");
}

static void TestReplyBeforeLedgerRedraw(void) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    reviewReplied = NO;
    review.completion = ^(ReviewReply reply) {
        Require(reply.result == ReviewDenied, "the review did not return denial");
        reviewReplied = YES;
    };
    review.ledgerDidClose = RequireReplyBeforeLedgerRedraw;
    [review deny:nil];
    Require(reviewReplied && !review.ledgerDidClose, "finished review retained its callback");
}

static void TestLateTerminalReply(ReviewResult result) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    EvaluationCounter *counter = Ready(review);
    [review finish:result code:0];
    Require(counter.invalidated, "terminal outcome left the context valid");
    DeliverSuccess(counter);
    Require(review.closed && review.terminalReply.result == result, "late callback changed the outcome");
}

static void TestDisplayChange(NSString *command) {
    OshiokiReview *review = Fixture(command, NSMakeSize(560, 720));
    TestKeyPanel *panel = AttachPanel(review);
    EvaluationCounter *counter = Ready(review);
    NSRect smaller = NSMakeRect(80, 100, 504, 428);
    int64_t deadline = review.expiresAt;
    [review fitToVisibleFrame:smaller display:@11];
    Require(review.window == panel && NSContainsRect(smaller, panel.frame), "stranded on smaller display");
    Require(!panel.reclaimedFocus && !panel.visible, "display change took keyboard focus");
    Require(!review.closed && review.interrupted && !review.visibleSince && !review.sawEnd,
            "display change failed to restart review");
    Require(review.expiresAt == deadline && panel.contentView == review.surface,
            "display change replaced the deadline or detached the review");
    Require([((NSTextView *)review.commandPane.documentView).string isEqualToString:command],
            "display change lost part of the command");
    review.context = (id)[EvaluationCounter new];
    Require(counter.invalidated, "display change left the context valid");
    DeliverSuccess(counter);
    Require(!review.closed && review.completion, "stale context completed the new round");
    [review fitToVisibleFrame:NSMakeRect(0, 0, 200, 250) display:@11];
    Require(review.closed && review.terminalReply.result == ReviewFailed, "unusable display did not fail closed");
}

static void TestDisclosureAfterChange(void) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    TestKeyPanel *panel = AttachPanel(review);
    EvaluationCounter *counter = Ready(review);
    NSRect available = NSInsetRect(panel.frame, -24, -6);
    [review fitToVisibleFrame:available display:@11];
    Require(!counter.invalidated && !panel.reclaimedFocus, "unnecessary display interruption");
    review.disclosure.state = NSControlStateValueOn;
    [review toggleEnvironment:review.disclosure];
    Require(NSContainsRect(available, panel.frame) && !review.environmentPane.hidden,
            "expanded environment outgrew the changed display");
    [review deny:nil];
}

static void TestDisplayMigration(void) {
    OshiokiReview *review = Fixture(@"/usr/bin/id", NSMakeSize(560, 720));
    TestKeyPanel *panel = AttachPanel(review);
    EvaluationCounter *counter = Ready(review);
    NSRect available = NSInsetRect(panel.frame, -50, -50);
    [review fitToVisibleFrame:available display:@11];
    [review fitToVisibleFrame:available display:@11];
    Require(!counter.invalidated, "unchanged display interrupted the request");
    // AppKit already positioned the window before delivering the notification.
    [panel setFrameOrigin:NSMakePoint(NSMinX(panel.frame) + 10, NSMinY(panel.frame) + 10)];
    NSRect migratedFrame = panel.frame;
    [review fitToVisibleFrame:available display:@22];
    Require(counter.invalidated && review.interrupted && !review.sawEnd && !review.visibleSince,
            "old context remained armed across a display migration");
    Require(NSEqualRects(panel.frame, migratedFrame) && [review.displayID isEqualToNumber:@22],
            "panel moved again or lost track of its new display");
    Require(!panel.reclaimedFocus && !panel.visible, "display migration took keyboard focus");
    DeliverSuccess(counter);
    Require(!review.closed && review.completion, "old display approved on a new screen");
    [review deny:nil];
}

static void TestSudoedit(void) {
    OshiokiReview *review = [VisibleReview new];
    NSData *logo = [NSData dataWithContentsOfFile:@"assets/oshioki-cli.png"];
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    for (int i = 0; i < 20; i++) {
        [paths addObject:[NSString stringWithFormat:@"/etc/nginx/sites-available/site-%02d.conf", i]];
    }
    NSString *fileList = [paths componentsJoinedByString:@"\n"];
    NSArray *fields = @[
        @"Edit 20 files as root on build",
        @"Files to write as root",
        fileList,
        @"Writes back as root. Sudo copies files to caller-owned temp copies, so even a read-only viewer grants full write access to these paths.",
        @"Environment (1)",
        @"SUDO_EDITOR=/usr/bin/less",
        @"Signs only editing these 20 files.",
        @"edit",
        @"", @"",
        @"Editor (as demo)", @"/usr/bin/less",
        @"Requested by", @"demo (UID 501)",
        @"Target account", @"UID 0 · root",
        @"Working folder", @"/etc/nginx",
        @"Caller chain", @"sudoedit (123) → shell (122)",
        @"Requester’s label", @"Update nginx",
        @"",
        @"",
        @"",
        @"",
        @"",
        @""
    ];
    Require(logo.length && fields.count == FieldCount, "invalid sudoedit fixture");
    Require([review layout:fields width:560 maxHeight:720 logo:logo], "sudoedit panel did not fit");
    Require(review.fileEdit, "sudoedit panel did not enable fileEdit mode");
    TestCommand(review, fileList, YES);
}

static void TestWindowsUac(void) {
    OshiokiReview *review = [VisibleReview new];
    NSData *logo = [NSData dataWithContentsOfFile:@"assets/oshioki-cli.png"];
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    [lines addObject:@"Executable: C:\\Users\\alex\\Downloads\\setup.exe"];
    [lines addObject:@"Command line: \"C:\\Users\\alex\\Downloads\\setup.exe\" /install"];
    [lines addObject:@"UAC trust state: Untrusted"];
    for (int i = 0; i < 20; i++) {
        [lines addObject:[NSString stringWithFormat:@"Detail line %02d: 0123456789abcdef", i]];
    }
    NSString *targetText = [lines componentsJoinedByString:@"\n"];
    NSArray *fields = @[
        @"Approve Windows UAC on workstation-01",
        @"Observed UAC target (context only)",
        targetText,
        @"Unsigned application — verify source before approving",
        @"",
        @"",
        @"Authenticates this Windows UAC prompt as an administrator. Windows AppInfo launches the program.",
        @"uac",
        @"", @"",
        @"Requested by", @"WORKSTATION-01\\alex (S-1-5-21-0-0-0-1001)",
        @"Elevates as", @"WORKSTATION-01\\oshioki-admin (Administrator)",
        @"Publisher", @"Unsigned",
        @"Application", @"setup.exe",
        @"Origin", @"Internet (Zone 3)",
        @"Prompt", @"Secure desktop",
        @"",
        @"",
        @"",
        @"",
        @"",
        @""
    ];
    Require(logo.length && fields.count == FieldCount, "invalid UAC fixture");
    Require([review layout:fields width:560 maxHeight:720 logo:logo], "UAC panel did not fit");
    Require(review.windowsUac && !review.fileEdit, "UAC panel did not enable windowsUac mode");
    Require(!review.positiveUacShield, "unsigned/untrusted UAC fixture must not show positive shield");

    // Key-window UAC Deny button must NOT draw the esc keycap and must explain
    // that Escape only dismisses on this Mac while Deny rejects the request.
    TestKeyPanel *panel = AttachPanel(review);
    panel.hasFocus = YES;
    [review windowDidBecomeKey:[NSNotification notificationWithName:NSWindowDidBecomeKeyNotification
                                                            object:panel]];
    Require(!review.denyButton.showsEscape, "UAC Deny button must not draw esc keycap");
    Require([review.denyButton.accessibilityHelp isEqualToString:
                @"Click Deny to reject this request, or press Escape to dismiss on this Mac."],
            "UAC Deny button accessibilityHelp mismatch");

    NSTextView *text = (NSTextView *)review.commandPane.documentView;
    [text scrollPoint:NSMakePoint(0, NSHeight(text.frame))];
    [review updateCommandHint];
    Require([review.commandHint.stringValue isEqualToString:@"End of request"],
            "UAC scroll hint did not say End of request");
    __block ReviewResult outcome = ReviewAuthenticated;
    review.completion = ^(ReviewReply reply) { outcome = reply.result; };
    [review explicitDeny:review.denyButton];
    Require(outcome == ReviewExplicitlyDenied && review.terminalReply.result == ReviewExplicitlyDenied,
            "explicit Deny button click did not return ReviewExplicitlyDenied");

    // Positive shield gating: ONLY shown when warning is empty AND Publisher is
    // Verified AND trust state is Trusted.
    OshiokiReview *verified = [VisibleReview new];
    NSMutableArray *verifiedFields = [fields mutableCopy];
    verifiedFields[FieldCommand] =
        @"Executable: C:\\Program Files\\Example\\setup.exe\nUAC trust state: Trusted";
    verifiedFields[FieldWarning] = @"";
    verifiedFields[FieldFirstDetail + 7] = @"Verified: Example Corp";
    Require([verified layout:verifiedFields width:560 maxHeight:720 logo:logo],
            "verified UAC panel did not fit");
    Require(verified.positiveUacShield, "verified+trusted UAC fixture should show positive shield");
    [verified deny:nil];

    OshiokiReview *untrusted = [VisibleReview new];
    NSMutableArray *untrustedFields = [verifiedFields mutableCopy];
    untrustedFields[FieldCommand] =
        @"Executable: C:\\Program Files\\Example\\setup.exe\nUAC trust state: Untrusted";
    Require([untrusted layout:untrustedFields width:560 maxHeight:720 logo:logo],
            "untrusted UAC panel did not fit");
    Require(!untrusted.positiveUacShield,
            "untrusted UAC fixture must not show positive shield even if warning is empty");
    [untrusted deny:nil];
}

static BOOL openerClicked;

static void RecordOpenerClick(const void *ctx) {
    (void)ctx;
    openerClicked = YES;
}

static void TestAgentContextFilterAndOpener(void) {
    OshiokiReview *review = FixtureWithContext(
        @"/usr/bin/systemctl restart nginx",
        NSMakeSize(480, 400),
        @"Restarting nginx after renewing the TLS certificate.",
        @"checking",
        @"Checking with jev…",
        @"Annotating this request in the background.",
        @"",
        @"Rex");
    Require(review.agentCard != nil && !review.agentCard.hidden, "agent card missing");
    Require(!review.agentHeader.hidden && !review.agentBadge.hidden, "unverified header hidden");
    Require(review.filterCard != nil && !review.filterCard.hidden, "filter card missing");
    Require(review.openerButton != nil && [review.openerButton.title isEqualToString:@"Open in Rex ↗"],
            "header pill opener missing or unexpected title");
    Require([review.openerButton.toolTip containsString:@"unverified"],
            "opener pill tooltip must warn locator is unverified");
    openerClicked = NO;
    review.openOrigin = RecordOpenerClick;
    review.openOriginCtx = NULL;
    [review openOriginAction:review.openerButton];
    Require(openerClicked && !review.closed, "opener click did not run or closed the panel");

    // Simulate async filter update expanding summary on an attached panel
    // while Touch ID is already armed: window frame must resize, stay within
    // bounds, AND invalidate the armed context so the operator gets a fresh
    // 1-second review gate for the caution / recommends-deny banner.
    TestKeyPanel *panel = AttachPanel(review);
    EvaluationCounter *counter = Ready(review);
    [review updateFilterTone:@"warn"
                       title:@"jev: recommends deny"
                     summary:@"Command restarts a system service; verify unit name before approving."
                     signals:@"risk: block (92%)"];
    Require(counter.invalidated && !review.visibleSince && !review.sawEnd,
            "late warn filter update did not re-arm the review gate");
    Require([review.filterCard.tone isEqualToString:@"warn"], "filter tone did not update");
    Require(!review.filterCard.hidden, "warn filter card must not be hidden");
    Require(NSEqualSizes(panel.frame.size, review.surface.bounds.size),
            "panel window did not resize to match updated filter surface");
    Require(NSHeight(review.surface.frame) <= 400, "async filter update exceeded compact height");
    Require(NSContainsRect(review.surface.bounds, review.denyButton.frame), "Deny offscreen after filter update");
    [review deny:nil];

    // Minimum-height display (356 px): agent card must either keep its
    // "Unverified claim" header visible or hide the entire card, and a warn
    // filter strip must stay visible.
    OshiokiReview *tight = FixtureWithContext(
        @"/usr/bin/systemctl restart nginx",
        NSMakeSize(480, 356),
        @"Restarting nginx after renewing the TLS certificate.",
        @"warn",
        @"jev: recommends deny",
        @"High operational risk.",
        @"risk: block",
        @"");
    if (!tight.agentCard.hidden) {
        Require(!tight.agentHeader.hidden && !tight.agentBadge.hidden,
                "unverified claim header hidden while agent text remained visible");
    }
    Require(!tight.filterCard.hidden, "warn filter card hidden on minimum-height display");
    [tight deny:nil];
}

static OverlayTestReview *MakeOverlayReview(void) {
    OverlayTestReview *review = [OverlayTestReview new];
    NSData *logo = [NSData dataWithContentsOfFile:@"assets/oshioki-cli.png"];
    NSArray *fields = @[
        @"Run as administrator on build", @"", @"/usr/bin/id -u", @"", @"Environment (2)",
        @"PATH=one\nPATH=two", @"", @"",
        @"", @"", @"Requested by", @"demo (UID 501)", @"Target account", @"UID 0",
        @"Working folder", @"/srv", @"Caller chain", @"sudo (123) → shell (122)",
        @"Requester’s label", @"Overlay test", @"", @"",
        @"", @"", @"", @"", @"", @""
    ];
    Require(logo.length && fields.count == FieldCount, "invalid overlay fixture");
    Require([review layout:fields width:560 maxHeight:720 logo:logo], "overlay fixture did not fit");
    AttachPanel(review);
    review.attemptState = TestAttemptActive;
    review.visibilityDecision = TestVisibilityDecision;
    review.totalTime = 30;
    review.expiresAt = NSDate.date.timeIntervalSince1970 + 30;
    review.presentedAt = NSProcessInfo.processInfo.systemUptime;
    return review;
}

static NSDictionary *WindowEntry(CGWindowID number, pid_t ownerPid, NSString *ownerName,
                                 NSInteger layer, CGRect bounds, double alpha) {
    NSDictionary *rectDict = CFBridgingRelease(CGRectCreateDictionaryRepresentation(bounds));
    return @{
        (__bridge NSString *)kCGWindowNumber: @(number),
        (__bridge NSString *)kCGWindowOwnerPID: @(ownerPid),
        (__bridge NSString *)kCGWindowOwnerName: ownerName,
        (__bridge NSString *)kCGWindowLayer: @(layer),
        (__bridge NSString *)kCGWindowBounds: rectDict,
        (__bridge NSString *)kCGWindowAlpha: @(alpha),
    };
}

static void TestOverlayCoverage(void) {
    // 1a. Covering window present from the start (even fully opaque so AppKit
    //     reports occluded) pauses in SealPaused and NEVER falls back to the
    //     unchecked system Touch ID sheet, even after 2s. Uncovering resumes
    //     and authenticates cleanly.
    {
        OverlayTestReview *review = MakeOverlayReview();
        atomic_store(&review->coverageValue, OshiokiWindowCovered);
        atomic_store(&review->occlusionVisible, false);
        EvaluationCounter *counter = [EvaluationCounter new];
        review.context = (id)counter;
        __block NSUInteger replies = 0;
        __block ReviewReply lastReply = {ReviewFailed, 0};
        review.completion = ^(ReviewReply reply) { replies++; lastReply = reply; };
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && review.interrupted; },
                   "covered-from-start panel did not pause");
        Require(!review.closed && !review.wasVisible && review.visibleSince == 0 &&
                !counter.requests && replies == 0 &&
                review.surface.phase == SealPaused &&
                [review.status.stringValue isEqualToString:@"Touch ID paused"] &&
                [review.instructions.stringValue isEqualToString:@"Bring the request back into view."],
                "covered-from-start approval window did not enter SealPaused");
        review.presentedAt = NSProcessInfo.processInfo.systemUptime - 2.5;
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility; }, "covered-from-start tick after 2s did not finish");
        Require(!review.closed && review.interrupted && replies == 0 &&
                review.surface.phase == SealPaused,
                "covered-from-start panel fell back to system sheet after 2s");

        // Uncover: requests a retry round and marks wasVisible so a later blip cannot fall back.
        atomic_store(&review->coverageValue, OshiokiWindowClear);
        atomic_store(&review->occlusionVisible, true);
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && replies == 1; },
                   "uncovered-after-start panel did not retry");
        Require(!review.closed && review.wasVisible && lastReply.result == ReviewInterrupted,
                "uncovered-after-start panel did not request a retry round");

        // Retry round arms after 1s and authenticates cleanly.
        EvaluationCounter *retryCounter = [EvaluationCounter new];
        review.interrupted = NO;
        review.visibleSince = 0;
        review.context = (id)retryCounter;
        review.completion = ^(ReviewReply reply) { replies++; lastReply = reply; };
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && review.visibleSince > 0; },
                   "post-cover retry round did not start");
        review.visibleSince = NSProcessInfo.processInfo.systemUptime - 1.1;
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && retryCounter.requests == 1; },
                   "post-cover retry round did not arm");
        retryCounter.reply(YES, nil);
        DrainUntil(^BOOL{ return review.closed && replies == 2; },
                   "post-cover retry round did not authenticate");
        Require(lastReply.result == ReviewAuthenticated,
                "post-cover retry round failed to authenticate");
    }

    // 1b. Genuine non-overlay presentation failure (window never present in
    //     WindowServer) still returns VisibilityUnavailable (code 9) after 2s.
    {
        OverlayTestReview *review = MakeOverlayReview();
        atomic_store(&review->coverageValue, OshiokiWindowNotFound);
        EvaluationCounter *counter = [EvaluationCounter new];
        review.context = (id)counter;
        __block BOOL completed = NO;
        __block ReviewReply got = {ReviewFailed, 0};
        review.completion = ^(ReviewReply reply) { completed = YES; got = reply; };
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility; }, "unavailable tick did not finish");
        Require(!review.wasVisible && !review.interrupted && review.visibleSince == 0 &&
                !counter.requests && !completed,
                "unpresented window armed or completed early");
        review.presentedAt = NSProcessInfo.processInfo.systemUptime - 2.5;
        [review tick:nil];
        DrainUntil(^BOOL{ return completed; }, "unpresented window did not fall back after 2s");
        Require(review.closed && got.result == ReviewUnavailable && got.code == 9,
                "unpresented window did not return VisibilityUnavailable (code 9)");
    }

    // 2. Covering window interrupts an armed biometric reply; uncovering resumes cleanly.
    {
        OverlayTestReview *review = MakeOverlayReview();
        EvaluationCounter *counter = [EvaluationCounter new];
        review.context = (id)counter;
        __block NSUInteger replies = 0;
        __block ReviewReply lastReply = {ReviewFailed, 0};
        review.completion = ^(ReviewReply reply) { replies++; lastReply = reply; };
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && review.wasVisible; }, "clear window did not become visible");
        Require(review.visibleSince > 0 && !counter.requests, "biometrics armed immediately");
        review.visibleSince = NSProcessInfo.processInfo.systemUptime - 1.1;
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && counter.requests == 1; }, "clear window did not arm Touch ID");
        Require(review.surface.phase == SealReady && counter.reply != nil, "expected armed Touch ID");

        // Cover the panel right as Touch ID reports success.
        atomic_store(&review->coverageValue, OshiokiWindowCovered);
        counter.reply(YES, nil);
        DrainUntil(^BOOL{ return review.interrupted; }, "covered biometric reply did not interrupt");
        Require(!review.closed && replies == 0 && counter.invalidated,
                "covered biometric reply authenticated instead of pausing");
        Require(review.surface.phase == SealPaused &&
                [review.status.stringValue isEqualToString:@"Touch ID paused"] &&
                [review.instructions.stringValue isEqualToString:@"Bring the request back into view."],
                "covered panel did not enter SealPaused state");

        // Still covered: stays paused.
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility; }, "paused tick did not finish");
        Require(review.interrupted && replies == 0 && !review.closed, "covered panel resumed early");

        // Uncover: completes the interrupted round so the caller can start a fresh retry round.
        atomic_store(&review->coverageValue, OshiokiWindowClear);
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && replies == 1; }, "uncovered panel did not retry");
        Require(!review.closed && lastReply.result == ReviewInterrupted,
                "uncovered panel did not request a retry round");

        // Fresh retry round arms after 1s and authenticates cleanly while clear.
        EvaluationCounter *retryCounter = [EvaluationCounter new];
        review.interrupted = NO;
        review.visibleSince = 0;
        review.context = (id)retryCounter;
        review.completion = ^(ReviewReply reply) { replies++; lastReply = reply; };
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && review.visibleSince > 0; }, "retry round did not start");
        review.visibleSince = NSProcessInfo.processInfo.systemUptime - 1.1;
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && retryCounter.requests == 1; }, "retry round did not re-arm");
        retryCounter.reply(YES, nil);
        DrainUntil(^BOOL{ return review.closed && replies == 2; }, "uncovered retry reply did not authenticate");
        Require(lastReply.result == ReviewAuthenticated, "uncovered retry round failed to authenticate");
    }

    // 3. Stale rect after mid-flight resize is rejected (before arming AND during biometric reply).
    {
        OverlayTestReview *review = MakeOverlayReview();
        EvaluationCounter *counter = [EvaluationCounter new];
        review.context = (id)counter;
        __block NSUInteger replies = 0;
        review.completion = ^(ReviewReply reply) {
            Require(reply.result != ReviewAuthenticated, "stale rect authenticated a request");
            replies++;
        };

        // 3a. Resize while initial tick check is in flight -> must NOT mark visible or start visibleSince.
        atomic_store(&review->pauseWorker, true);
        [review tick:nil];
        DrainUntil(^BOOL{ return atomic_load(&review->workerWaiting); }, "tick visibility worker did not run");
        review.disclosure.state = NSControlStateValueOn;
        [review toggleEnvironment:review.disclosure];
        atomic_store(&review->pauseWorker, false);
        dispatch_semaphore_signal(review.workerRelease);
        DrainUntil(^BOOL{ return !review.checkingVisibility; }, "stale-rect tick did not finish");
        Require(!review.wasVisible && review.visibleSince == 0 && !counter.requests,
                "stale rect after resize was accepted before arming");

        // Now settle with stable rect and arm Touch ID.
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && review.wasVisible; }, "stable rect did not become visible");
        review.visibleSince = NSProcessInfo.processInfo.systemUptime - 1.1;
        [review tick:nil];
        DrainUntil(^BOOL{ return !review.checkingVisibility && counter.requests == 1; }, "stable rect did not arm");

        // 3b. Resize while biometric reply visibility check is in flight -> must NOT authenticate.
        atomic_store(&review->pauseWorker, true);
        counter.reply(YES, nil);
        DrainUntil(^BOOL{ return atomic_load(&review->workerWaiting); }, "biometric reply visibility worker did not run");
        review.disclosure.state = NSControlStateValueOff;
        [review toggleEnvironment:review.disclosure];
        atomic_store(&review->pauseWorker, false);
        dispatch_semaphore_signal(review.workerRelease);
        DrainUntil(^BOOL{ return review.interrupted; }, "stale rect on biometric reply did not interrupt");
        Require(!review.closed && replies == 0 && counter.invalidated && review.surface.phase == SealPaused,
                "stale rect after resize authenticated instead of interrupting");
        [review deny:nil];
    }

    // 4. Own-PID tooltips are exempt; kCGCursorWindowLevelKey exempts only
    //    cursor-sized WindowServer windows (UID 88), never other processes or oversized surfaces.
    {
        const CGWindowID panelID = 4242;
        const pid_t selfPid = 9001;
        const pid_t wsPid = 88;
        const pid_t otherPid = 7777;
        const CGRect panelRect = CGRectMake(100, 100, 560, 420);
        const NSInteger cursorLevel = CGWindowLevelForKey(kCGCursorWindowLevelKey);
        const NSInteger screenSaverLevel = CGWindowLevelForKey(kCGScreenSaverWindowLevelKey);
        NSDictionary *panelEntry = WindowEntry(panelID, selfPid, @"Oshioki",
                                               NSStatusWindowLevel, panelRect, 1.0);
        BOOL (^wsCheck)(pid_t) = ^BOOL(pid_t pid) { return pid == wsPid; };

        // Own-PID tooltip intersecting the panel does not cover.
        NSDictionary *ownTooltip = WindowEntry(4243, selfPid, @"Oshioki",
                                               NSPopUpMenuWindowLevel, CGRectMake(120, 120, 260, 40), 1.0);
        Require(OshiokiWindowCoverageForWindowList(@[ownTooltip, panelEntry], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowClear,
                "own-PID tooltip incorrectly marked approval panel covered");

        // Genuine cursor-sized WindowServer window at cursor level is exempt
        // (macOS reports kCGWindowOwnerName as "Window Server" with a space).
        NSDictionary *realCursor = WindowEntry(4244, wsPid, @"Window Server",
                                               cursorLevel, CGRectMake(150, 150, 17, 23), 1.0);
        Require(OshiokiWindowCoverageForWindowList(@[realCursor, panelEntry], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowClear,
                "Window Server cursor incorrectly marked approval panel covered");

        // Cursor-level window at exact 128x128 bound owned by WindowServer is exempt.
        NSDictionary *largeCursor = WindowEntry(4245, wsPid, @"WindowServer",
                                                cursorLevel, CGRectMake(150, 150, 128, 128), 1.0);
        Require(OshiokiWindowCoverageForWindowList(@[largeCursor, panelEntry], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowClear,
                "128x128 WindowServer cursor incorrectly marked approval panel covered");

        // Oversized WindowServer window at cursor level (> 128 pt) MUST cover.
        NSDictionary *oversizedCursor = WindowEntry(4246, wsPid, @"Window Server",
                                                    cursorLevel, CGRectMake(150, 150, 129, 32), 1.0);
        Require(OshiokiWindowCoverageForWindowList(@[oversizedCursor, panelEntry], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowCovered,
                "oversized cursor-level window was not treated as covering");

        // Non-WindowServer window at cursor level (even small and spoofed name) MUST cover.
        NSDictionary *spoofCursor = WindowEntry(4247, otherPid, @"Window Server",
                                                cursorLevel, CGRectMake(150, 150, 32, 32), 1.0);
        Require(OshiokiWindowCoverageForWindowList(@[spoofCursor, panelEntry], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowCovered,
                "non-WindowServer cursor-level window was not treated as covering");

        NSDictionary *otherAppCursor = WindowEntry(4248, otherPid, @"EvilOverlay",
                                                   cursorLevel, CGRectMake(150, 150, 64, 64), 1.0);
        Require(OshiokiWindowCoverageForWindowList(@[otherAppCursor, panelEntry], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowCovered,
                "third-party cursor-level window was not treated as covering");

        // WindowServer window at non-cursor level MUST cover.
        NSDictionary *wsScreenSaver = WindowEntry(4249, wsPid, @"WindowServer",
                                                  screenSaverLevel, CGRectMake(150, 150, 32, 32), 1.0);
        Require(OshiokiWindowCoverageForWindowList(@[wsScreenSaver, panelEntry], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowCovered,
                "non-cursor-level WindowServer window was not treated as covering");

        // Target panel absent from WindowServer list returns OshiokiWindowNotFound.
        Require(OshiokiWindowCoverageForWindowList(@[realCursor], panelID, panelRect,
                                                   CGRectZero, NO, selfPid, wsCheck) == OshiokiWindowNotFound,
                "missing target panel did not return OshiokiWindowNotFound");
    }

    // 5. Coverage polling timer uses jittered one-shot delays in [75ms, 125ms]
    //    and is cancelled cleanly on finish.
    {
        NSTimeInterval first = NextVisibilityPollDelay();
        BOOL varied = NO;
        for (int i = 0; i < 64; i++) {
            NSTimeInterval delay = NextVisibilityPollDelay();
            Require(delay >= 0.075 - 1e-9 && delay <= 0.125 + 1e-9,
                    "jittered visibility poll delay out of [75ms, 125ms] range");
            if (delay != first) varied = YES;
        }
        Require(varied, "visibility poll delay did not jitter");

        OverlayTestReview *review = MakeOverlayReview();
        [review scheduleNextTick];
        Require(review.timer != nil && review.timer.valid, "scheduleNextTick did not arm timer");
        [review finish:ReviewDenied code:0];
        Require(review.timer == nil, "finish did not cancel jittered timer");
    }
}

int main(void) {
    @autoreleasepool {
        // The packaged agent declares LSUIElement, so AppKit can already
        // have the requested activation policy before we prepare the panel.
        Require(oshioki_app_prepare() && NSApp.activationPolicy == NSApplicationActivationPolicyAccessory,
                "could not prepare the approval agent");
        Require(oshioki_app_prepare(), "an existing accessory app incorrectly selected sheet fallback");
        NSSize screen = NSMakeSize(560, 720);
        NSString *shortText = @"/usr/bin/id -u";
        NSString *longText = [@"" stringByPaddingToLength:65535 withString:@"a" startingAtIndex:0];
        OshiokiReview *brief = Fixture(shortText, screen);
        OshiokiReview *longer = Fixture(longText, screen);
        Require(NSHeight(brief.surface.frame) < NSHeight(longer.surface.frame), "short panel too tall");
        TestCommand(brief, shortText, NO);
        TestCommand(longer, longText, YES);
        TestFooterOrder(348);
        TestFooterOrder(560);
        TestEscape();
        TestDisclosure(longText);
        TestCurrentReply();
        TestReplyBeforeLedgerRedraw();
        TestLateTerminalReply(ReviewDenied);
        TestLateTerminalReply(ReviewExpired);
        TestDisplayChange(longText);
        TestDisclosureAfterChange();
        TestDisplayMigration();
        TestSudoedit();
        TestWindowsUac();
        TestAgentContextFilterAndOpener();
        TestOverlayCoverage();
        puts("Mac approval window checks passed");
    }
    return 0;
}
