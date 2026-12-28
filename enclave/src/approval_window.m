#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <QuartzCore/QuartzCore.h>
#import <LocalAuthentication/LocalAuthentication.h>
#ifdef OSHIOKI_SIMULATED_TOUCH
#import "simulated_touch.h"
#endif
#import <Security/Security.h>
#import <dlfcn.h>
#import <stdint.h>

#import "embedded_touch.h"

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


enum { DetailCount = 7 };

typedef NS_ENUM(NSUInteger, Field) {
    FieldTitle, FieldCommandLabel, FieldCommand, FieldWarning, FieldEnvironmentLabel,
    FieldEnvironment, FieldSignatureScope, FieldPromptKind, FieldFirstDetail,
    FieldCount = FieldFirstDetail + 2 * DetailCount
};

typedef NS_ENUM(NSInteger, SealPhase) { SealReview, SealScroll, SealReady, SealPaused };
static const CGFloat SealTraceLength = 22;

static NSColor *RGB(NSUInteger hex) {
    return [NSColor colorWithSRGBRed:((hex >> 16) & 255) / 255.0
                              green:((hex >> 8) & 255) / 255.0 blue:(hex & 255) / 255.0 alpha:1];
}

static NSColor *Tone(NSUInteger light, NSUInteger dark) {
    return [NSColor colorWithName:nil dynamicProvider:^NSColor *(NSAppearance *appearance) {
        NSAppearanceName name = [appearance bestMatchFromAppearancesWithNames:@[
            NSAppearanceNameAqua, NSAppearanceNameDarkAqua]];
        return RGB([name isEqualToString:NSAppearanceNameDarkAqua] ? dark : light);
    }];
}

static NSColor *Ink(void) { return Tone(0x17191f, 0xf6f7f9); }
static NSColor *Muted(void) { return Tone(0x595e69, 0xb6bbc7); }
static NSColor *Edge(void) { return Tone(0xdcdde2, 0x383d47); }
static NSColor *Accent(void) { return Tone(0xca271c, 0xff594b); }
static NSColor *Amber(void) { return Tone(0x855000, 0xffd397); }

static void FillRounded(NSRect bounds, CGFloat radius, NSColor *fill, NSColor *stroke) {
    NSBezierPath *path = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(bounds, 0.5, 0.5)
                                                         xRadius:radius yRadius:radius];
    [fill setFill];
    [path fill];
    if (stroke) {
        [stroke setStroke];
        path.lineWidth = 1;
        [path stroke];
    }
}

static void StrokeLine(NSColor *color, NSPoint from, NSPoint to) {
    [color setStroke];
    [NSBezierPath strokeLineFromPoint:from toPoint:to];
}

static void StrokeArc(NSRect bounds, CGFloat fraction, CGFloat lineWidth, NSColor *color) {
    if (fraction <= 0) return;
    NSBezierPath *ring = [NSBezierPath bezierPath];
    if (fraction >= 1) {
        [ring appendBezierPathWithOvalInRect:bounds];
    } else {
        [ring appendBezierPathWithArcWithCenter:NSMakePoint(NSMidX(bounds), NSMidY(bounds))
                                         radius:NSWidth(bounds) / 2 startAngle:-90
                                       endAngle:-90 + fraction * 360 clockwise:NO];
    }
    ring.lineWidth = lineWidth;
    ring.lineCapStyle = NSLineCapStyleRound;
    [color setStroke];
    [ring stroke];
}

@interface OshiokiFlippedView : NSView
@end
@implementation OshiokiFlippedView
- (BOOL)isFlipped { return YES; }
- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    self.needsDisplay = YES;
}
@end

@interface OshiokiSealPanel : NSPanel
@property(nonatomic, copy) BOOL (^escapeHandler)(void);
@end
@implementation OshiokiSealPanel
- (BOOL)canBecomeKeyWindow { return YES; }
- (BOOL)canBecomeMainWindow { return NO; }
- (void)sendEvent:(NSEvent *)event {
    // Catch Escape before an NSTextView, field editor or button handles it.
    if (self.keyWindow && event.type == NSEventTypeKeyDown &&
        (event.keyCode == 53 || [event.charactersIgnoringModifiers isEqualToString:@"\033"]) &&
        self.escapeHandler && self.escapeHandler()) return;
    [super sendEvent:event];
}
@end

@interface OshiokiSealSurface : OshiokiFlippedView
@property(nonatomic) CGFloat footerTop;
@property(nonatomic) CGFloat sealSize;
@property(nonatomic) CGFloat inset;
@property(nonatomic) SealPhase phase;
- (NSRect)sealFrame;
@end
@implementation OshiokiSealSurface
- (NSRect)sealFrame {
    CGFloat centerY = (self.footerTop + NSHeight(self.bounds)) / 2;
    return NSMakeRect(NSWidth(self.bounds) - self.inset - self.sealSize, centerY - self.sealSize / 2,
                      self.sealSize, self.sealSize);
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect bounds = self.bounds;
    FillRounded(bounds, 22, Tone(0xfcfcfd, 0x1e2128), nil);
    CGFloat y = self.footerTop;
    [Tone(0xf1f2f5, 0x181b21) setFill];
    NSRectFill(NSMakeRect(0, y, NSWidth(bounds), NSHeight(bounds) - y));
    StrokeLine(Edge(), NSMakePoint(0, y + 0.5), NSMakePoint(NSWidth(bounds), y + 0.5));

    NSRect seal = self.sealFrame;
    CGFloat r = NSWidth(seal) / 2;
    CGFloat x = NSMidX(seal);
    CGFloat centerY = NSMidY(seal);
    CGFloat tipX = NSMinX(seal) - SealTraceLength;
    NSColor *traceColor = [Accent() colorWithAlphaComponent:0.37];
    StrokeLine(traceColor, NSMakePoint(x, y + 1), NSMakePoint(x, NSHeight(bounds)));
    for (NSInteger sign = -1; sign <= 1; sign += 2) {
        CGFloat edgeY = centerY + sign * r * 0.69;
        CGFloat traceY = centerY + sign * r;
        NSBezierPath *trace = [NSBezierPath bezierPath];
        [trace moveToPoint:NSMakePoint(NSWidth(bounds), edgeY)];
        [trace lineToPoint:NSMakePoint(NSMaxX(seal) + 6, edgeY)];
        [trace lineToPoint:NSMakePoint(x, centerY)];
        [trace lineToPoint:NSMakePoint(NSMinX(seal), traceY)];
        [trace lineToPoint:NSMakePoint(tipX, traceY)];
        [traceColor setStroke];
        trace.lineWidth = 1;
        [trace stroke];
        [traceColor setFill];
        [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(tipX - 2, traceY - 2, 4, 4)] fill];
    }
    FillRounded(seal, r, Tone(0xffffff, 0x0c0e13), Tone(0xc7cad1, 0x4b515e));
    StrokeArc(NSInsetRect(seal, 4, 4), 1, 1,
              self.phase == SealReady ? [Accent() colorWithAlphaComponent:0.35] : Edge());
    if (self.phase == SealReview) {
        StrokeArc(NSInsetRect(seal, 2, 2), 0.23, 1.5, Muted());
    }

    // The view layer clips the footer into the bottom corners.
    NSBezierPath *outline = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(bounds, 0.5, 0.5)
                                                            xRadius:21.5 yRadius:21.5];
    outline.lineWidth = 1;
    [Tone(0xc7cad1, 0x383d47) setStroke];
    [outline stroke];
}
@end

@interface OshiokiCommandBackground : OshiokiFlippedView
@property(nonatomic) CGFloat hintTop;
@end
@implementation OshiokiCommandBackground
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    FillRounded(self.bounds, 11, Tone(0xeff0f3, 0x111319), Edge());
    if (self.hintTop > 0) {
        StrokeLine(Edge(), NSMakePoint(1, self.hintTop), NSMakePoint(NSWidth(self.bounds) - 1, self.hintTop));
    }
}
@end

@interface OshiokiCommandPrompt : OshiokiFlippedView
@end
@implementation OshiokiCommandPrompt
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSBezierPath *prompt = [NSBezierPath bezierPath];
    [prompt moveToPoint:NSMakePoint(2, 4)];
    [prompt lineToPoint:NSMakePoint(7, 9)];
    [prompt lineToPoint:NSMakePoint(2, 14)];
    [prompt moveToPoint:NSMakePoint(9, 14)];
    [prompt lineToPoint:NSMakePoint(15, 14)];
    prompt.lineWidth = 1.45;
    prompt.lineCapStyle = NSLineCapStyleRound;
    prompt.lineJoinStyle = NSLineJoinStyleRound;
    [Muted() setStroke];
    [prompt stroke];
}
- (NSView *)hitTest:(NSPoint)point { (void)point; return nil; }
@end

@interface OshiokiPassiveImage : NSImageView
@end
@implementation OshiokiPassiveImage
- (NSView *)hitTest:(NSPoint)point { (void)point; return nil; }
@end

@interface OshiokiDivider : OshiokiFlippedView
@end
@implementation OshiokiDivider
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    [Edge() setFill];
    NSRectFill(self.bounds);
}
@end

@interface OshiokiCountdownRing : OshiokiFlippedView
@property(nonatomic) CGFloat fraction;
@end
@implementation OshiokiCountdownRing
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect ring = NSInsetRect(self.bounds, 1.5, 1.5);
    StrokeArc(ring, 1, 2, [Muted() colorWithAlphaComponent:0.24]);
    StrokeArc(ring, self.fraction, 2, Muted());
}
@end

@interface OshiokiDenyButton : NSButton
@property(nonatomic) BOOL showsEscape;
@end
@implementation OshiokiDenyButton
- (void)drawRect:(NSRect)dirtyRect {
    NSRect button = NSInsetRect(self.bounds, 0.5, 1.5);
    NSColor *fill = self.highlighted ? Tone(0xe5e7eb, 0x444952) : Tone(0xffffff, 0x343841);
    FillRounded(button, 9, fill, Tone(0xc7cad1, 0x4b515e));
    [super drawRect:dirtyRect];
    if (self.showsEscape) {
        NSRect key = NSMakeRect(NSWidth(self.bounds) - 37, NSMidY(self.bounds) - 9, 25, 18);
        FillRounded(key, 4, fill, Tone(0xc7cad1, 0x4b515e));
        NSDictionary *attributes = @{NSFontAttributeName: [NSFont systemFontOfSize:11 weight:NSFontWeightSemibold],
                                      NSForegroundColorAttributeName: Muted()};
        NSSize size = [@"esc" sizeWithAttributes:attributes];
        [@"esc" drawAtPoint:NSMakePoint(NSMidX(key) - size.width / 2, NSMidY(key) - size.height / 2)
              withAttributes:attributes];
    }
}
@end

static NSTextField *Label(NSView *parent, NSString *value, NSFont *font, NSColor *color, NSRect frame) {
    NSTextField *label = [NSTextField labelWithString:value];
    label.font = font;
    label.textColor = color;
    label.frame = frame;
    [parent addSubview:label];
    return label;
}

static NSImageView *Icon(NSView *parent, NSString *symbol, NSColor *color, NSRect frame) {
    NSImageView *view = [[OshiokiPassiveImage alloc] initWithFrame:frame];
    view.image = [NSImage imageWithSystemSymbolName:symbol accessibilityDescription:nil];
    view.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:NSWidth(frame)
                                                                                weight:NSFontWeightRegular];
    view.imageScaling = NSImageScaleProportionallyUpOrDown;
    view.contentTintColor = color;
    [view setAccessibilityElement:NO];
    [parent addSubview:view];
    return view;
}

static NSTextView *DisplayDocument(NSString *text, NSString *label, NSFont *font,
                                   CGFloat width, CGFloat gutter, CGFloat verticalInset, CGFloat lineHeight) {
    NSTextView *document = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, width, 1)];
    document.editable = NO;
    document.selectable = YES;
    document.drawsBackground = NO;
    document.accessibilityLabel = label;
    document.horizontallyResizable = NO;
    document.verticallyResizable = NO;
    document.textContainerInset = NSMakeSize(2, verticalInset);
    document.textContainer.widthTracksTextView = NO;
    document.textContainer.lineFragmentPadding = 0;
    document.textContainer.containerSize = NSMakeSize(width - gutter - 4, CGFLOAT_MAX);
    NSMutableParagraphStyle *style = [NSMutableParagraphStyle new];
    style.baseWritingDirection = NSWritingDirectionLeftToRight;
    style.lineBreakMode = NSLineBreakByWordWrapping;
    style.minimumLineHeight = lineHeight;
    [document.textStorage setAttributedString:[[NSAttributedString alloc] initWithString:text
        attributes:@{NSFontAttributeName:font, NSForegroundColorAttributeName:Ink(),
                     NSParagraphStyleAttributeName:style, NSLigatureAttributeName:@0,
                     NSKernAttributeName:font.isFixedPitch ? @(-0.25) : @0}]];
    [document.layoutManager ensureLayoutForTextContainer:document.textContainer];
    CGFloat height = NSHeight([document.layoutManager usedRectForTextContainer:document.textContainer])
        + 2 * verticalInset;
    [document setFrameSize:NSMakeSize(width, ceil(height))];
    return document;
}

static NSScrollView *ScrollPane(NSView *document, NSString *label) {
    NSScrollView *pane = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, NSWidth(document.frame), 1)];
    pane.hasVerticalScroller = YES;
    pane.scrollerStyle = NSScrollerStyleOverlay;
    pane.autohidesScrollers = YES;
    pane.verticalScrollElasticity = NSScrollElasticityNone;
    pane.drawsBackground = NO;
    pane.accessibilityLabel = label;
    pane.documentView = document;
    return pane;
}

static CGFloat WrappedLabel(NSTextField *label, NSString *text, CGFloat width) {
    NSMutableParagraphStyle *style = [NSMutableParagraphStyle new];
    style.alignment = label.alignment;
    style.baseWritingDirection = NSWritingDirectionLeftToRight;
    style.lineBreakMode = NSLineBreakByWordWrapping;
    label.attributedStringValue = [[NSAttributedString alloc] initWithString:text
        attributes:@{NSFontAttributeName:label.font, NSForegroundColorAttributeName:label.textColor,
                     NSParagraphStyleAttributeName:style}];
    label.maximumNumberOfLines = 0;
    label.cell.usesSingleLineMode = NO;
    label.lineBreakMode = NSLineBreakByWordWrapping;
    return ceil(NSHeight([label.attributedStringValue boundingRectWithSize:NSMakeSize(width - 4, CGFLOAT_MAX)
                                                   options:NSStringDrawingUsesLineFragmentOrigin])) + 2;
}

static NSString *DetailSymbol(NSString *label, NSUInteger index) {
    if ([label isEqualToString:@"Host"]) return @"display";
    if ([label hasPrefix:@"Editor"]) return @"square.and.pencil";
    if ([label isEqualToString:@"Requested by"]) return @"person";
    if ([label isEqualToString:@"Target account"] || [label isEqualToString:@"Sudo account"]) {
        return @"person.crop.circle";
    }
    if ([label isEqualToString:@"Working folder"]) return @"folder";
    if ([label isEqualToString:@"Caller chain"]) return @"link";
    if ([label isEqualToString:@"Terminal"]) return @"terminal";
    if ([label isEqualToString:@"Requester’s label"]) return @"tag";
    if ([label isEqualToString:@"PAM service"]) return @"gearshape";
    NSArray<NSString *> *fallback = @[@"display", @"person", @"person.crop.circle", @"folder",
                                      @"link", @"tag", @"gearshape"];
    return index < fallback.count ? fallback[index] : @"tag";
}

static OshiokiFlippedView *DetailRows(NSArray<NSString *> *copy, CGFloat width, BOOL compact) {
    OshiokiFlippedView *rows = [[OshiokiFlippedView alloc] initWithFrame:NSMakeRect(0, 0, width, 1)];
    CGFloat valueX = compact ? 129 : 164;
    CGFloat rowTop = 0;
    NSFont *font = [NSFont systemFontOfSize:compact ? 13 : 14];
    for (NSUInteger i = 0; i < DetailCount; i++) {
        NSString *label = copy[FieldFirstDetail + 2 * i];
        if (label.length == 0) continue;
        NSString *value = copy[FieldFirstDetail + 2 * i + 1];
        NSString *symbol = DetailSymbol(label, i);
        Icon(rows, symbol, Muted(), NSMakeRect(1, rowTop + 6, 16, 16));
        NSTextField *caption = Label(rows, label, font, Muted(), NSMakeRect(23, rowTop + 4, valueX - 23, 21));
        // The selectable value exposes the row's full label through AX.
        [caption setAccessibilityElement:NO];
        NSTextView *text = DisplayDocument(value, label, font, width - valueX, 14, 2, 18);
        text.frameOrigin = NSMakePoint(valueX, rowTop + 3);
        [rows addSubview:text];
        rowTop += MAX(compact ? 26 : 29, NSHeight(text.frame) + 7);
    }
    [rows setFrameSize:NSMakeSize(width, rowTop)];
    return rows;
}

@interface OshiokiReview : NSObject <NSWindowDelegate>
@property(nonatomic, strong) OshiokiSealPanel *window;
@property(nonatomic, strong) OshiokiSealSurface *surface;
@property(nonatomic, copy) NSArray<NSString *> *layoutFields;
@property(nonatomic, strong) NSData *layoutLogo;
@property(nonatomic) BOOL reflowingDisplay;
@property(nonatomic, strong) OshiokiCommandBackground *commandBackground;
@property(nonatomic, strong) OshiokiCountdownRing *countdownRing;
@property(nonatomic, strong) OshiokiDenyButton *denyButton;
@property(nonatomic, strong) NSTextField *commandHint;
@property(nonatomic, strong) NSTextField *instructions;
@property(nonatomic, strong) NSImageView *scrollIcon;
@property(nonatomic, strong) NSImageView *previewGlyph;
@property(nonatomic, strong) NSImageView *disclosureChevron;
@property(nonatomic, strong) NSButton *disclosure;
@property(nonatomic, strong) NSView *disclosureRule;
@property(nonatomic, copy) NSString *signatureScope;
@property(nonatomic) BOOL fileEdit;
@property(nonatomic) BOOL rendering;
@property(nonatomic) CGFloat footerHeight;
@property(nonatomic) CGFloat maxHeight;
@property(nonatomic) NSRect displayVisibleFrame;
@property(nonatomic, strong) NSNumber *displayID;
@property(nonatomic) CGFloat bodyTop;
@property(nonatomic) CGFloat commandLimit;
@property(nonatomic) NSTimeInterval totalTime;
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
@property(nonatomic) void (*ledgerDidClose)(void);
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
#ifdef OSHIOKI_SIMULATED_TOUCH
@property(nonatomic, strong) OshiokiSimulatedTouch *simulatedTouch;
#endif
@end

static OshiokiReview *activeReview;

static NSSize ReviewLayoutLimit(NSRect frame) {
    return NSMakeSize(MIN(560, NSWidth(frame) - 24), NSHeight(frame) - 28);
}

static BOOL ReviewLayoutFits(NSSize limit) {
    return limit.width >= 348 && limit.height >= 356;
}

static NSRect CenteredReviewFrame(NSRect available, NSSize size) {
    return NSMakeRect(NSMidX(available) - size.width / 2, NSMidY(available) - size.height / 2,
                      size.width, size.height);
}

static BOOL ReviewIsVisible(NSWindow *window, NSNumber *expectedDisplay) {
    NSScreen *screen = window.screen;
    NSNumber *display = screen.deviceDescription[@"NSScreenNumber"];
    return window.visible && window.onActiveSpace && NSContainsRect(screen.frame, window.frame) &&
        (window.occlusionState & NSWindowOcclusionStateVisible) &&
        expectedDisplay && [display isEqualToNumber:expectedDisplay] && !CGDisplayIsAsleep(display.unsignedIntValue);
}

@implementation OshiokiReview
- (BOOL)layout:(NSArray<NSString *> *)copy width:(CGFloat)width maxHeight:(CGFloat)maxHeight logo:(NSData *)logo {
    self.layoutFields = copy;
    self.layoutLogo = logo;
    self.environmentPane = nil;
    self.maxHeight = maxHeight;
    BOOL compact = width < 480 || maxHeight < 465;
    CGFloat inset = compact ? 19 : 26;
    CGFloat contentWidth = width - 2 * inset;
    self.signatureScope = copy[FieldSignatureScope];
    self.fileEdit = [copy[FieldPromptKind] isEqualToString:@"edit"];
    self.environmentText = copy[FieldEnvironment];
    self.surface = [[OshiokiSealSurface alloc] initWithFrame:NSMakeRect(0, 0, width, maxHeight)];
    self.surface.wantsLayer = YES;
    self.surface.layer.cornerRadius = 22;
    self.surface.layer.masksToBounds = YES;
    self.surface.inset = inset;
    self.surface.sealSize = compact ? 46 : 64;
    NSFont *mono = [NSFont monospacedSystemFontOfSize:compact ? 14 : 15.5 weight:NSFontWeightRegular];
    NSFont *body = [NSFont systemFontOfSize:compact ? 13 : 14];
    NSTextView *command = DisplayDocument(copy[FieldCommand],
        copy[FieldCommandLabel].length ? copy[FieldCommandLabel] : @"Command", mono,
        contentWidth - 50, 14, compact ? 9 : 15, compact ? 20 : 23);
    BOOL longCommand = NSHeight(command.frame) > 136;
    self.commandLimit = compact ? 106 : (longCommand ? 112 : 136);
    self.footerHeight = compact ? 84 : (longCommand ? 90 : 104);

    CGFloat logoSize = compact ? 34 : 42;
    CGFloat logoTop = compact || longCommand ? 16 : 23;
    NSImageView *mark = [[NSImageView alloc] initWithFrame:NSMakeRect(inset, logoTop, logoSize, logoSize)];
    mark.image = [[NSImage alloc] initWithData:logo];
    mark.imageScaling = NSImageScaleProportionallyDown;
    [mark setAccessibilityElement:NO];
    [self.surface addSubview:mark];
    Label(self.surface, @"Oshioki", [NSFont systemFontOfSize:compact ? 17 : 19 weight:NSFontWeightSemibold],
        Ink(), NSMakeRect(inset + logoSize + 11, logoTop + (logoSize - 25) / 2, 136, 25));
    self.countdown = Label(self.surface, @"", [NSFont monospacedDigitSystemFontOfSize:14 weight:NSFontWeightMedium],
        Muted(), NSMakeRect(width - inset - 65, logoTop + (logoSize - 20) / 2, 65, 20));
    self.countdown.alignment = NSTextAlignmentRight;
    self.countdownRing = [[OshiokiCountdownRing alloc]
        initWithFrame:NSMakeRect(width - inset - 87, logoTop + (logoSize - 18) / 2, 18, 18)];
    [self.surface addSubview:self.countdownRing];

    CGFloat y = logoTop + logoSize + (compact || longCommand ? 11 : 19);
    NSTextField *title = Label(self.surface, @"", [NSFont systemFontOfSize:compact ? 22 : 28 weight:NSFontWeightSemibold],
        Ink(), NSZeroRect);
    CGFloat height = WrappedLabel(title, copy[FieldTitle], contentWidth);
    title.frame = NSMakeRect(inset, y, contentWidth, height);
    y += height + (compact || longCommand ? 10 : 14);
    if (copy[FieldWarning].length) {
        Icon(self.surface, @"exclamationmark.triangle", Amber(), NSMakeRect(inset, y, 18, 18));
        NSTextField *warning = Label(self.surface, @"", [NSFont systemFontOfSize:compact ? 13 : 14 weight:NSFontWeightSemibold],
            Amber(), NSZeroRect);
        height = WrappedLabel(warning, copy[FieldWarning], contentWidth - 26);
        warning.frame = NSMakeRect(inset + 26, y, contentWidth - 26, height);
        y += height + 12;
    }
    if (copy[FieldCommandLabel].length) {
        Label(self.surface, copy[FieldCommandLabel], body, Muted(), NSMakeRect(inset, y, contentWidth, 19));
        y += 24;
    }

    self.bodyTop = y;
    self.commandBackground = [OshiokiCommandBackground new];
    [self.surface addSubview:self.commandBackground];
    self.commandPane = ScrollPane(command, command.accessibilityLabel);
    [self.commandBackground addSubview:self.commandPane];
    if (self.fileEdit) {
        Icon(self.commandBackground, @"square.and.pencil", Muted(),
             NSMakeRect(15, compact ? 12 : 18, 18, 18));
    } else {
        [self.commandBackground addSubview:[[OshiokiCommandPrompt alloc]
            initWithFrame:NSMakeRect(15, compact ? 12 : 18, 18, 18)]];
    }
    self.commandHint = Label(self.commandBackground, @"More below",
        [NSFont systemFontOfSize:13 weight:NSFontWeightMedium], Muted(), NSZeroRect);
    self.scrollIcon = Icon(self.commandBackground, @"arrow.down", Muted(), NSZeroRect);
    self.scrollIcon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:14
                                                                                         weight:NSFontWeightRegular];

    self.detailsPane = ScrollPane(DetailRows(copy, contentWidth, compact), @"Request details");
    [self.surface addSubview:self.detailsPane];
    if (copy[FieldEnvironmentLabel].length > 0) {
        self.disclosureRule = [OshiokiDivider new];
        [self.surface addSubview:self.disclosureRule];
        self.disclosure = [NSButton buttonWithTitle:copy[FieldEnvironmentLabel] target:self action:@selector(toggleEnvironment:)];
        self.disclosure.buttonType = NSButtonTypePushOnPushOff;
        self.disclosure.bordered = NO;
        self.disclosure.alignment = NSTextAlignmentLeft;
        self.disclosure.attributedTitle = [[NSAttributedString alloc]
            initWithString:copy[FieldEnvironmentLabel]
                attributes:@{NSFontAttributeName:body, NSForegroundColorAttributeName:Ink()}];
        self.disclosure.accessibilityLabel = copy[FieldEnvironmentLabel];
        self.disclosure.accessibilityExpanded = NO;
        [self.surface addSubview:self.disclosure];
        self.disclosure.image = [NSImage imageWithSystemSymbolName:@"slider.horizontal.3" accessibilityDescription:nil];
        self.disclosure.imagePosition = NSImageLeft;
        self.disclosureChevron = Icon(self.disclosure, @"chevron.down", Muted(), NSMakeRect(contentWidth - 16, 9, 12, 12));
    }

    self.status = Label(self.surface, @"", [NSFont systemFontOfSize:compact ? 15 : 17 weight:NSFontWeightSemibold],
        Ink(), NSZeroRect);
    self.instructions = Label(self.surface, @"", [NSFont systemFontOfSize:13.5], Muted(), NSZeroRect);
    self.status.alignment = self.instructions.alignment = NSTextAlignmentRight;
    self.denyButton = [OshiokiDenyButton buttonWithTitle:@"Deny" target:self action:@selector(deny:)];
    self.denyButton.bordered = NO;
    self.denyButton.accessibilityLabel = @"Deny";
    [self.surface addSubview:self.denyButton];
    [self showPhase:SealReview];
    return [self layoutPanes];
}

- (BOOL)layoutPanes {
    CGFloat width = NSWidth(self.surface.bounds);
    CGFloat inset = self.surface.inset;
    CGFloat contentWidth = width - 2 * inset;
    CGFloat documentHeight = NSHeight(self.commandPane.documentView.frame);
    CGFloat commandHeight = MIN(documentHeight, self.commandLimit);
    CGFloat fullDetailsHeight = NSHeight(self.detailsPane.documentView.frame);
    CGFloat detailsHeight = MIN(fullDetailsHeight, 174);
    BOOL expanded = self.disclosure.state == NSControlStateValueOn;
    CGFloat envHeight = expanded ? MIN(NSHeight(self.environmentPane.documentView.frame), 106) : 0;
    CGFloat disclosureHeight = self.disclosure ? 36 : 0;
    CGFloat visibleBudget = self.maxHeight - self.bodyTop - self.footerHeight - disclosureHeight - 30;
    CGFloat hintHeight = documentHeight > commandHeight ? 33 : 0;
    CGFloat overflow = MAX(0, commandHeight + hintHeight + detailsHeight + envHeight - visibleBudget);
    detailsHeight -= MIN(overflow, MAX(0, detailsHeight - 56));
    overflow = MAX(0, commandHeight + hintHeight + detailsHeight + envHeight - visibleBudget);
    if (overflow > 0 && commandHeight > 40) {
        commandHeight = MAX(40, commandHeight - overflow - (hintHeight == 0 ? 33 : 0));
        hintHeight = documentHeight > commandHeight ? 33 : 0;
    }
    overflow = MAX(0, commandHeight + hintHeight + detailsHeight + envHeight - visibleBudget);
    detailsHeight -= MIN(overflow, MAX(0, detailsHeight - 26));
    overflow = MAX(0, commandHeight + hintHeight + detailsHeight + envHeight - visibleBudget);
    envHeight -= MIN(overflow, MAX(0, envHeight - 34));
    if (commandHeight + hintHeight + detailsHeight + envHeight > visibleBudget) {
        if (!expanded) return NO;
        // The collapsed layout fit. Share its details viewport in this
        // case so every accepted panel can disclose all environment entries.
        NSRect existing = self.detailsPane.frame;
        self.environmentPane.frame = NSMakeRect(NSMinX(existing) + 22, NSMinY(existing),
                                                 NSWidth(existing) - 22, NSHeight(existing));
        self.environmentPane.scrollerStyle = NSHeight(self.environmentPane.documentView.frame) > NSHeight(existing)
            ? NSScrollerStyleLegacy : NSScrollerStyleOverlay;
        self.detailsPane.hidden = YES;
        return YES;
    }

    self.detailsPane.hidden = NO;
    self.detailsPane.scrollerStyle = fullDetailsHeight > detailsHeight ? NSScrollerStyleLegacy : NSScrollerStyleOverlay;
    CGFloat y = self.bodyTop;
    self.commandBackground.frame = NSMakeRect(inset, y, contentWidth, commandHeight + hintHeight + 2);
    // The border never overlaps the viewport whose exact bounds gate approval.
    self.commandPane.frame = NSMakeRect(44, 1, contentWidth - 50, commandHeight);
    self.commandBackground.hintTop = hintHeight ? commandHeight + 1 : 0;
    self.commandHint.hidden = self.scrollIcon.hidden = hintHeight == 0;
    self.commandHint.frame = NSMakeRect(34, commandHeight + 8, contentWidth - 43, 22);
    self.scrollIcon.frame = NSMakeRect(14, commandHeight + 10, 14, 14);
    self.commandBackground.needsDisplay = YES;
    y += commandHeight + hintHeight + 15;
    self.detailsPane.frame = NSMakeRect(inset, y, contentWidth, detailsHeight);
    y += detailsHeight;
    if (self.disclosure) {
        self.disclosureRule.frame = NSMakeRect(inset, y + 4, contentWidth, 1);
        self.disclosure.frame = NSMakeRect(inset, y + 8, contentWidth, 28);
        self.environmentPane.frame = NSMakeRect(inset + 22, y + disclosureHeight, contentWidth - 22, envHeight);
        self.environmentPane.scrollerStyle = NSHeight(self.environmentPane.documentView.frame) > envHeight
            ? NSScrollerStyleLegacy : NSScrollerStyleOverlay;
        y += disclosureHeight + envHeight;
    }
    y += 15;
    self.surface.footerTop = y;
    NSSize size = NSMakeSize(width, y + self.footerHeight);
    if (self.window && !self.reflowingDisplay) {
        NSRect frame = self.window.frame;
        frame.origin.y = NSMaxY(frame) - size.height;
        NSRect available = self.displayVisibleFrame;
        if (NSIsEmptyRect(available) && self.window.screen) available = self.window.screen.visibleFrame;
        if (!NSIsEmptyRect(available)) {
            frame.origin.y = MAX(NSMinY(available), MIN(NSMinY(frame), NSMaxY(available) - size.height));
        }
        frame.size = size;
        [self.window setFrame:frame display:YES];
    } else {
        [self.surface setFrameSize:size];
    }
    [self layoutFooter];
    self.surface.needsDisplay = YES;
    [self updateCommandHint];
    return YES;
}

- (void)toggleEnvironment:(NSButton *)sender {
    @try {
        BOOL expanded = sender.state == NSControlStateValueOn;
        if (expanded && !self.environmentPane) {
            CGFloat width = NSWidth(self.surface.bounds) - 2 * self.surface.inset - 22;
            NSTextView *document = DisplayDocument(self.environmentText, @"Environment",
                [NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular], width, 14, 3, 18);
            self.environmentPane = ScrollPane(document, @"Environment");
            [self.surface addSubview:self.environmentPane positioned:NSWindowBelow relativeTo:self.status];
        }
        if (![self layoutPanes]) {
            sender.state = NSControlStateValueOff;
            [self layoutPanes];
            expanded = NO;
        }
        self.environmentPane.hidden = !expanded;
        sender.accessibilityExpanded = expanded;
        [self.window recalculateKeyViewLoop];
        self.disclosureChevron.image = [NSImage imageWithSystemSymbolName:expanded ? @"chevron.up" : @"chevron.down"
                                                 accessibilityDescription:nil];
    } @catch (NSException *exception) {
        (void)exception;
        [self finish:ReviewFailed code:6];
    }
}

- (void)showPhase:(SealPhase)phase {
    BOOL changed = self.surface.phase != phase;
    self.surface.phase = phase;
    self.surface.needsDisplay = YES;
    [self layoutFooter];
    if (changed && self.window.keyWindow && !self.reflowingDisplay) {
        NSString *message = [NSString stringWithFormat:@"%@. %@", self.status.stringValue, self.instructions.stringValue];
        NSAccessibilityPostNotificationWithUserInfo(self.surface, NSAccessibilityAnnouncementRequestedNotification,
            @{NSAccessibilityAnnouncementKey: message, NSAccessibilityPriorityKey: @(NSAccessibilityPriorityMedium)});
    }
}

- (void)layoutFooter {
    NSRect seal = self.surface.sealFrame;
    CGFloat inset = self.surface.inset;
    CGFloat midY = NSMidY(seal);
    BOOL key = self.window.keyWindow || self.rendering;
    CGFloat buttonWidth = key ? 100 : 74;
    self.denyButton.frame = NSMakeRect(inset, midY - 19, buttonWidth, 38);
    if (self.denyButton.showsEscape != key || self.denyButton.attributedTitle.length == 0 ||
        [self.denyButton.title isEqualToString:@"Deny"]) {
        self.denyButton.showsEscape = key;
        self.denyButton.attributedTitle = [[NSAttributedString alloc]
            initWithString:key ? @"    Deny" : @"Deny"
                attributes:@{NSFontAttributeName:[NSFont systemFontOfSize:14 weight:NSFontWeightSemibold],
                             NSForegroundColorAttributeName:Ink()}];
        self.denyButton.alignment = key ? NSTextAlignmentLeft : NSTextAlignmentCenter;
        self.denyButton.accessibilityHelp = key ? @"Press Escape to deny." : nil;
    }
    self.denyButton.needsDisplay = YES;

    NSString *status;
    NSString *instructions;
    switch (self.surface.phase) {
        case SealReview: status = @"Review the request"; instructions = @"Touch ID available in 1 second"; break;
        case SealScroll: status = @"Scroll to the end"; instructions = @"Touch ID is off until then."; break;
        case SealReady: status = @"Use Touch ID to approve"; instructions = self.signatureScope; break;
        case SealPaused: status = @"Touch ID paused"; instructions = @"Bring the request back into view."; break;
    }
    CGFloat sealSize = NSWidth(seal);
    CGFloat x = NSMaxX(self.denyButton.frame) + 9;
    CGFloat textWidth = NSMinX(seal) - x - SealTraceLength - 4;
    CGFloat statusHeight = WrappedLabel(self.status, status, textWidth);
    CGFloat instructionsHeight = WrappedLabel(self.instructions, instructions, textWidth);
    CGFloat textTop = midY - (statusHeight + 3 + instructionsHeight) / 2;
    self.status.frame = NSMakeRect(x, textTop, textWidth, statusHeight);
    self.instructions.frame = NSMakeRect(x, textTop + statusHeight + 3, textWidth, instructionsHeight);
    CGFloat iconSize = sealSize == 64 ? 38 : 29;
    NSRect iconFrame = NSMakeRect(NSMidX(seal) - iconSize / 2, midY - iconSize / 2, iconSize, iconSize);
    NSSize nativeSize = self.authView.fittingSize;
    if (nativeSize.width > 0 && nativeSize.height > 0) {
        CGFloat scale = MIN(1, (sealSize - 10) / MAX(nativeSize.width, nativeSize.height));
        nativeSize.width *= scale;
        nativeSize.height *= scale;
        self.authView.frame = NSMakeRect(NSMidX(seal) - nativeSize.width / 2, midY - nativeSize.height / 2,
                                          nativeSize.width, nativeSize.height);
    } else {
        self.authView.frame = iconFrame;
    }
    self.previewGlyph.frame = iconFrame;
    self.previewGlyph.contentTintColor = self.surface.phase == SealReady ? Accent() : Muted();
}

- (void)updateCountdown:(NSTimeInterval)left {
    self.countdown.stringValue = [NSString stringWithFormat:@"%.0fs left", ceil(MAX(0, left))];
    self.countdownRing.fraction = MIN(1, MAX(0, left / self.totalTime));
    self.countdownRing.needsDisplay = YES;
}

- (void)updateCommandHint {
    self.commandHint.stringValue = self.commandEndVisible
        ? (self.fileEdit ? @"End of file list" : @"End of command")
        : @"More below";
}

- (void)attachAuthenticationView {
    self.authView.accessibilityLabel = @"Touch ID";
    [self.surface addSubview:self.authView];
    [self showPhase:SealReview];
}

- (void)completeRound:(ReviewReply)reply {
#ifdef OSHIOKI_SIMULATED_TOUCH
    [self.simulatedTouch cancel];
    self.simulatedTouch = nil;
#endif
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
        [NSNotificationCenter.defaultCenter removeObserver:self
            name:NSApplicationDidChangeScreenParametersNotification object:NSApp];
        if (result != ReviewAuthenticated) [self.context invalidate];
        self.window.escapeHandler = nil;
        self.window.delegate = nil;
        // AppKit relinquishes key status to whichever app currently owns it.
        [self.window orderOut:nil];
        [self.window close];
    } @catch (NSException *exception) {
        (void)exception;
        result = ReviewFailed;
        code = 2;
    }
    void (*ledgerDidClose)(void) = self.ledgerDidClose;
    self.ledgerDidClose = NULL;
    self.terminalReply = (ReviewReply){result, code};
    // While between rounds there is no waiting worker. Remember denial so
    // the next round receives it instead of reopening.
    if (self.completion && activeReview == self) activeReview = nil;
    [self completeRound:self.terminalReply];
    if (ledgerDidClose) ledgerDidClose();
}

- (void)interrupt {
    if (self.interrupted) return;
    self.interrupted = YES;
#ifdef OSHIOKI_SIMULATED_TOUCH
    [self.simulatedTouch cancel];
    self.simulatedTouch = nil;
#endif
    self.evaluating = NO;
    self.visibleSince = 0;
    self.sawEnd = NO;
    [self.context invalidate];
    self.context = nil;
    [self.authView removeFromSuperview];
    self.authView = nil;
    self.access = nil;
    [self showPhase:SealPaused];
    // Keep the panel and scroll position; let the same panel come back into
    // view naturally, without ordering it to the front on every timer tick.
}

- (BOOL)canReview {
    if (self.reflowingDisplay) return NO;
    NSTimeInterval left = self.expiresAt - NSDate.date.timeIntervalSince1970;
    int32_t state = self.attemptState(self.attempt);
    if (left <= 0 || state == 0) {
        [self finish:ReviewExpired code:0];
        return NO;
    }
    [self updateCountdown:left];
    if (state == 2 && !self.wasVisible) {
        [self finish:ReviewLocked code:0];
        return NO;
    }
    // A biometric reply can arrive before AppKit reports a display move.
    BOOL visible = state == 1 && !self.screensAsleep && ReviewIsVisible(self.window, self.displayID);
    BOOL timedOut = NSProcessInfo.processInfo.systemUptime - self.presentedAt > 2.0;
    switch (self.visibilityDecision(self.wasVisible, self.interrupted, visible, timedOut)) {
        case VisibilityVisible:
            self.wasVisible = YES;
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

- (void)fitToVisibleFrame:(NSRect)available display:(NSNumber *)display {
    if (self.closed || !self.window || self.reflowingDisplay || !display) return;
    BOOL migrated = self.displayID && ![self.displayID isEqualToNumber:display];
    self.displayID = display;
    NSRect current = self.window.frame;
    // AppKit may have resized the window before reporting the display change.
    // The command and footer frames still describe the existing layout.
    NSSize size = NSMakeSize(NSWidth(self.commandBackground.frame) + 2 * self.surface.inset,
                             self.surface.footerTop + self.footerHeight);
    BOOL needsLayout = !NSEqualSizes(size, current.size) ||
        size.width > NSWidth(available) || size.height > NSHeight(available);
    BOOL needsReposition = needsLayout || !NSContainsRect(available, current);
    self.displayVisibleFrame = available;
    if (!needsLayout) {
        // Keep the current layout and update the budget for later disclosure.
        // If the current panel already uses the gutter, it still fits as-is.
        self.maxHeight = MAX(size.height, ReviewLayoutLimit(available).height);
    }
    if (!needsReposition && !migrated) return;

    self.reflowingDisplay = YES;
    @try {
        // Stop the old round before setting the frame. AppKit may deliver
        // occlusion notifications synchronously while adjusting the window.
        [self interrupt];
        if (needsLayout) {
            NSSize limit = ReviewLayoutLimit(available);
            BOOL fitted = ReviewLayoutFits(limit) &&
                [self layout:self.layoutFields width:limit.width maxHeight:limit.height logo:self.layoutLogo];
            if (!fitted) {
                // The gutters are optional when a display can just contain
                // the panel. Keep the same minimum usable content size.
                limit = NSMakeSize(MIN(560, NSWidth(available)), NSHeight(available));
                fitted = ReviewLayoutFits(limit) &&
                    [self layout:self.layoutFields width:limit.width maxHeight:limit.height logo:self.layoutLogo];
            }
            if (!fitted) {
                NSLog(@"Oshioki approval closed because the changed display cannot fit the panel");
                [self finish:ReviewFailed code:5];
                return;
            }
            size = self.surface.bounds.size;
        }
        if (needsReposition) {
            [self.window setFrame:CenteredReviewFrame(available, size) display:NO];
        }
        if (needsLayout) {
            self.window.contentView = self.surface;
            [self.window recalculateKeyViewLoop];
        }
        [self showPhase:SealPaused];
        [self updateCountdown:self.expiresAt - NSDate.date.timeIntervalSince1970];
        if (needsReposition) [self.window invalidateShadow];
    } @catch (NSException *exception) {
        (void)exception;
        NSLog(@"Oshioki approval closed because AppKit could not reposition the panel");
        [self finish:ReviewFailed code:6];
    } @finally {
        self.reflowingDisplay = NO;
    }
}

- (void)screenParametersDidChange:(NSNotification *)notification {
    (void)notification;
    if (self.closed || self.reflowingDisplay) return;
    NSNumber *display = self.window.screen.deviceDescription[@"NSScreenNumber"];
    NSArray<NSScreen *> *screens = NSScreen.screens;
    for (NSScreen *screen in screens) {
        if ([screen.deviceDescription[@"NSScreenNumber"] isEqual:display]) {
            [self fitToVisibleFrame:screen.visibleFrame display:display];
            return;
        }
    }
    NSScreen *screen = NSScreen.mainScreen ?: screens.firstObject;
    if (screen) [self fitToVisibleFrame:screen.visibleFrame display:screen.deviceDescription[@"NSScreenNumber"]];
}

- (void)windowDidChangeScreen:(NSNotification *)notification {
    [self screenParametersDidChange:notification];
}

- (void)windowDidBecomeKey:(NSNotification *)notification {
    (void)notification;
    [self layoutFooter];
}

- (void)windowDidResignKey:(NSNotification *)notification {
    (void)notification;
    [self layoutFooter];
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

- (BOOL)commandEndVisible {
    NSRect visible = self.commandPane.documentVisibleRect;
    NSRect document = self.commandPane.documentView.bounds;
    return NSWidth(visible) > 0 && NSHeight(visible) > 0 && NSWidth(visible) >= NSWidth(document) &&
        NSMaxY(visible) >= NSMaxY(document);
}

- (void)tick:(NSTimer *)timer {
    (void)timer;
    if (self.closed || self.reflowingDisplay) return;
    @try {
        if (!self.completion) {
            NSTimeInterval left = self.expiresAt - NSDate.date.timeIntervalSince1970;
            if (left <= 0) [self finish:ReviewExpired code:0];
            else [self updateCountdown:left];
            return;
        }
        if (![self canReview]) return;
        [self updateCommandHint];
        if (self.evaluating) return;
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        if (self.visibleSince == 0) self.visibleSince = now;
        self.sawEnd |= self.commandEndVisible;
        if (!self.sawEnd) {
            if (self.surface.phase != SealScroll) [self showPhase:SealScroll];
            return;
        }
        if (now - self.visibleSince < 1.0) {
            if (self.surface.phase != SealReview) [self showPhase:SealReview];
            return;
        }
        self.evaluating = YES;
        [self showPhase:SealReady];
        __weak OshiokiReview *review = self;
        __weak LAContext *evaluatedContext = self.context;
        void (^reply)(BOOL, NSError *) = ^(BOOL success, NSError *error) {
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
        };
#ifdef OSHIOKI_SIMULATED_TOUCH
        self.simulatedTouch = [[OshiokiSimulatedTouch alloc] initForHistory:NO];
        [self.simulatedTouch evaluateInWindow:self.window reply:reply];
#else
        [self.context evaluateAccessControl:(__bridge SecAccessControlRef)self.access operation:LAAccessControlOperationUseKeySign
                             localizedReason:@"authorize this Oshioki request"
                                       reply:reply];
#endif
    } @catch (NSException *exception) {
        (void)exception;
        [self finish:ReviewUnavailable code:6];
    }
}
@end

static NSArray<NSString *> *CopyFields(const char *const *fields, size_t fieldCount) {
    if (fieldCount != FieldCount) return nil;
    NSMutableArray<NSString *> *copy = [NSMutableArray arrayWithCapacity:FieldCount];
    for (NSUInteger i = 0; i < FieldCount; i++) [copy addObject:@(fields[i])];
    return copy;
}

#ifndef OSHIOKI_SIMULATED_TOUCH
Class OshiokiAuthenticationViewClass(void) {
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
#endif

NSScreen *OshiokiActiveScreen(void) {
    NSPoint pointer = NSEvent.mouseLocation;
    for (NSScreen *screen in NSScreen.screens) {
        if (NSPointInRect(pointer, screen.frame)) return screen;
    }
    return NSScreen.mainScreen;
}

int32_t oshioki_app_prepare(void) {
    @autoreleasepool {
        @try {
            if (![NSThread isMainThread] || !OshiokiActiveScreen()) return 0;
            NSApplication *app = NSApplication.sharedApplication;
            return app.activationPolicy == NSApplicationActivationPolicyAccessory ||
                [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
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

ReviewReply oshioki_show_review(uint64_t session, const char *const *fields, size_t fieldCount,
                               const uint8_t *logo, size_t logoSize, void *contextPointer, SecKeyRef key, int64_t expiresAt,
                               AttemptState attemptState, const void *attempt,
                               VisibilityDecision visibilityDecision, void (*beforeReview)(void), void (*afterReview)(void)) {
    @autoreleasepool {
        if ([NSThread isMainThread]) return (ReviewReply){ReviewUnavailable, 1};
        NSArray<NSString *> *copy;
        LAContext *context = (__bridge LAContext *)contextPointer;
#ifndef OSHIOKI_SIMULATED_TOUCH
        id access;
#endif
        @try {
            copy = CopyFields(fields, fieldCount);
            if (!copy) return (ReviewReply){ReviewFailed, 6};
#ifndef OSHIOKI_SIMULATED_TOUCH
            NSDictionary *attributes = CFBridgingRelease(SecKeyCopyAttributes(key));
            access = attributes[(__bridge id)kSecAttrAccessControl];
            if (!access || CFGetTypeID((__bridge CFTypeRef)access) != SecAccessControlGetTypeID()) {
                return (ReviewReply){ReviewUnavailable, 2};
            }
#endif
        } @catch (NSException *exception) {
            (void)exception;
            return (ReviewReply){ReviewUnavailable, 6};
        }
#ifdef OSHIOKI_SIMULATED_TOUCH
        (void)key;
#endif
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
                review.context = context;
#ifndef OSHIOKI_SIMULATED_TOUCH
                Class viewClass = OshiokiAuthenticationViewClass();
                if (!viewClass) {
                    [review finish:ReviewUnavailable code:3];
                    return;
                }
                context.localizedFallbackTitle = @"";
                context.touchIDAuthenticationAllowableReuseDuration = 0;
                NSError *error = nil;
                if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error] ||
                    context.biometryType != LABiometryTypeTouchID) {
                    [review finish:ReviewUnavailable code:8];
                    return;
                }
                review.access = access;
#endif
                review.attempt = attempt;
                review.attemptState = attemptState;
                review.expiresAt = expiresAt;
                review.visibilityDecision = visibilityDecision;
                review.interrupted = NO;
                review.visibleSince = 0;
                NSScreen *screen = nil;
                NSRect screenFrame = NSZeroRect;
                if (!review.window) {
                    screen = OshiokiActiveScreen();
                    if (!screen) {
                        [review finish:ReviewUnavailable code:4];
                        return;
                    }
                    screenFrame = screen.visibleFrame;
                    review.displayVisibleFrame = screenFrame;
                    review.displayID = screen.deviceDescription[@"NSScreenNumber"];
                    NSSize limit = ReviewLayoutLimit(screenFrame);
                    NSData *image = [NSData dataWithBytes:logo length:logoSize];
                    if (!ReviewLayoutFits(limit) ||
                        ![review layout:copy width:limit.width maxHeight:limit.height logo:image]) {
                        [review finish:ReviewUnavailable code:5];
                        return;
                    }
                }
#ifdef OSHIOKI_SIMULATED_TOUCH
                review.authView = [NSImageView imageViewWithImage:
                    [NSImage imageWithSystemSymbolName:@"touchid" accessibilityDescription:@"Simulated Touch ID"]];
#else
                NSControlSize controlSize = review.surface.sealSize == 64 ? NSControlSizeSmall : NSControlSizeMini;
                review.authView = (NSView *)[(id<OshiokiAuthenticationView>)[viewClass alloc]
                    initWithContext:context controlSize:controlSize];
#endif
                if (!review.authView) {
                    [review finish:ReviewUnavailable code:3];
                    return;
                }
                [review attachAuthenticationView];
                if (review.window) return;
                NSSize size = review.surface.bounds.size;
                review.window = [[OshiokiSealPanel alloc] initWithContentRect:(NSRect){NSZeroPoint, size}
                    styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
                    backing:NSBackingStoreBuffered defer:NO screen:screen];
                review.window.releasedWhenClosed = NO;
                review.window.title = @"Oshioki approval";
                review.window.opaque = NO;
                review.window.backgroundColor = NSColor.clearColor;
                review.window.hasShadow = YES;
                review.window.contentView = review.surface;
                review.presentedAt = NSProcessInfo.processInfo.systemUptime;
                review.totalTime = MAX(1, expiresAt - NSDate.date.timeIntervalSince1970);
                [review updateCountdown:review.totalTime];
                review.window.delegate = review;
                review.window.defaultButtonCell = nil;
                review.window.hidesOnDeactivate = NO;
                review.window.becomesKeyOnlyIfNeeded = NO;
                __weak OshiokiReview *current = review;
                review.window.escapeHandler = ^BOOL{
                    OshiokiReview *openReview = current;
                    if (!openReview || openReview.closed) return NO;
                    [openReview deny:nil];
                    return YES;
                };
                review.window.level = NSStatusWindowLevel;
                review.window.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces |
                    NSWindowCollectionBehaviorFullScreenAuxiliary | NSWindowCollectionBehaviorTransient;
                [review.window setFrameOrigin:CenteredReviewFrame(screenFrame, review.window.frame.size).origin];
                activeReview = review;
                // Take key focus once for immediate Escape. Do not activate
                // the app or reclaim the keyboard if the user switches away.
                review.timer = [NSTimer timerWithTimeInterval:0.1 target:review
                    selector:@selector(tick:) userInfo:nil repeats:YES];
                [NSRunLoop.mainRunLoop addTimer:review.timer forMode:NSRunLoopCommonModes];
                NSNotificationCenter *workspace = NSWorkspace.sharedWorkspace.notificationCenter;
                [workspace addObserver:review selector:@selector(screensDidSleep:)
                                  name:NSWorkspaceScreensDidSleepNotification object:nil];
                [workspace addObserver:review selector:@selector(screensDidWake:)
                                  name:NSWorkspaceScreensDidWakeNotification object:nil];
                [NSNotificationCenter.defaultCenter addObserver:review selector:@selector(screenParametersDidChange:)
                    name:NSApplicationDidChangeScreenParametersNotification object:NSApp];
                state = attemptState(attempt);
                if (state != 1 || expiresAt <= NSDate.date.timeIntervalSince1970) {
                    [review finish:state == 2 ? ReviewLocked : ReviewExpired code:0];
                    return;
                }
                review.ledgerDidClose = afterReview;
                beforeReview();
                [review.window makeKeyAndOrderFront:nil];
                [review.window recalculateKeyViewLoop];
                [review tick:nil];
            } @catch (NSException *exception) {
                (void)exception;
                [review finish:ReviewUnavailable code:6];
            }
        });
        dispatch_semaphore_wait(finished, DISPATCH_TIME_FOREVER);
        return reply;
    }
}

bool oshioki_render_review(const char *const *fields, size_t fieldCount, const uint8_t *logo, size_t logoSize,
                           const char *path, bool dark, bool ready) {
    @autoreleasepool {
        @try {
            if (![NSThread isMainThread]) return false;
            [NSApplication sharedApplication];
            NSAppearance *appearance = [NSAppearance appearanceNamed:dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua];
            __block BOOL written = NO;
            [appearance performAsCurrentDrawingAppearance:^{
                OshiokiReview *review = [OshiokiReview new];
                review.rendering = YES;
                NSData *image = [NSData dataWithBytes:logo length:logoSize];
                NSArray<NSString *> *copy = CopyFields(fields, fieldCount);
                if (!copy || ![review layout:copy width:560 maxHeight:680 logo:image]) return;
                review.surface.appearance = appearance;
                review.previewGlyph = Icon(review.surface, @"touchid", Muted(), NSMakeRect(0, 0, 38, 38));
                review.totalTime = 60.0;
                [review updateCountdown:48.0];
                [review showPhase:review.commandEndVisible ? (ready ? SealReady : SealReview) : SealScroll];
                NSRect bounds = review.surface.bounds;
                NSBitmapImageRep *bitmap = [review.surface bitmapImageRepForCachingDisplayInRect:bounds];
                [review.surface cacheDisplayInRect:bounds toBitmapImageRep:bitmap];
                NSData *png = [bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
                written = [png writeToFile:@(path) atomically:YES];
            }];
            return written;
        } @catch (NSException *exception) {
            (void)exception;
            return false;
        }
    }
}
