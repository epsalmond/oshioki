// Build this as a separate executable so AppKit runs on the main thread.
// Exercise the production panel without ordering it onscreen or creating a key.
#import "../src/approval_window.m"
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
- (BOOL)canReview { return !self.closed; }
@end

static OshiokiReview *FixtureWithContext(NSString *command, NSSize available,
                                         NSString *agentReason, NSString *filterTone,
                                         NSString *filterTitle, NSString *filterSummary,
                                         NSString *filterSignals, NSString *openerLabel) {
    OshiokiReview *review = [VisibleReview new];
    NSData *logo = [NSData dataWithContentsOfFile:@"assets/oshioki-cli.png"];
    NSArray *fields = @[
        @"Run as administrator on WWWWWWWWWWWWWWWW", @"", command, @"", @"Environment (2)",
        @"PATH=one\nPATH=two", @"Signs only this command.", @"",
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
    Require(review.openerButton != nil && [review.openerButton.title containsString:@"Rex"],
            "header pill opener missing");
    Require([review.openerButton.title containsString:@"unverified"],
            "opener pill title must visibly mark locator as unverified");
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
        puts("Mac approval window checks passed");
    }
    return 0;
}
