// Dedicated, non-locking macOS Preferences window for editing safety filter
// settings, per-host policies/aliases, Keychain API keys, and session openers.
//
// Kept strictly outside `enclave/src/ledger/*.swift` so the Ledger window stays
// auto-locking on focus loss and free of Keychain/input-form complexity.
// Users can freely switch to 1Password or Terminal to copy an API key without
// losing their form state.

#import <AppKit/AppKit.h>
#import <math.h>
#import <stdint.h>

typedef char *(*OshiokiPrefsLoad)(void);
typedef char *(*OshiokiPrefsSave)(const char *json, const char *apiKey);
typedef char *(*OshiokiPrefsTest)(const char *json, const char *apiKey);
typedef void (*OshiokiPrefsFree)(char *ptr);

@interface OshiokiPrefsFlipped : NSView
@end
@implementation OshiokiPrefsFlipped
- (BOOL)isFlipped { return YES; }
@end

@interface OshiokiPreferencesController : NSObject <NSWindowDelegate>
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic) OshiokiPrefsLoad onLoad;
@property(nonatomic) OshiokiPrefsSave onSave;
@property(nonatomic) OshiokiPrefsTest onTest;
@property(nonatomic) OshiokiPrefsFree onFree;

@property(nonatomic, strong) NSPopUpButton *providerPopup;
@property(nonatomic, strong) NSPopUpButton *defaultPolicyPopup;
@property(nonatomic, strong) NSTextField *nameField;
@property(nonatomic, strong) NSTextField *endpointField;
@property(nonatomic, strong) NSTextField *modelField;
@property(nonatomic, strong) NSSecureTextField *apiKeyField;
@property(nonatomic, strong) NSTextField *apiKeyRefField;
@property(nonatomic, strong) NSTextField *commandField;
@property(nonatomic, strong) NSTextField *timeoutField;
@property(nonatomic, strong) NSTextField *blockThresholdField;
@property(nonatomic, strong) NSTextField *injectionThresholdField;
@property(nonatomic, strong) NSTextField *mismatchThresholdField;
@property(nonatomic, strong) NSTextView *promptView;
@property(nonatomic, strong) NSTextView *hostsView;
@property(nonatomic, strong) NSButton *openersEnabledCheck;
@property(nonatomic, strong) NSTextField *rexStatusLabel;
@property(nonatomic, strong) NSTextView *openersView;
@property(nonatomic, strong) NSTextField *statusLabel;
@property(nonatomic, strong) NSButton *testButton;
@property(nonatomic, strong) NSButton *saveButton;
@property(nonatomic) BOOL stopAppOnClose;
@end

static OshiokiPreferencesController *sharedPrefs;

static NSTextField *PrefsLabel(NSView *parent, NSString *text, NSRect frame, BOOL bold) {
    NSTextField *label = [NSTextField labelWithString:text];
    label.font = bold ? [NSFont systemFontOfSize:13 weight:NSFontWeightSemibold]
                      : [NSFont systemFontOfSize:12.5];
    label.textColor = bold ? NSColor.labelColor : NSColor.secondaryLabelColor;
    label.frame = frame;
    [parent addSubview:label];
    return label;
}

static NSTextField *PrefsInput(NSView *parent, NSRect frame, NSString *placeholder, BOOL mono) {
    NSTextField *field = [[NSTextField alloc] initWithFrame:frame];
    field.placeholderString = placeholder;
    field.font = mono ? [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular]
                      : [NSFont systemFontOfSize:12.5];
    [parent addSubview:field];
    return field;
}

static NSScrollView *PrefsTextArea(NSView *parent, NSRect frame, NSTextView **outView, BOOL mono) {
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:frame];
    scroll.hasVerticalScroller = YES;
    scroll.borderType = NSBezelBorder;
    NSTextView *tv = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, NSWidth(frame) - 16, NSHeight(frame))];
    tv.editable = YES;
    tv.selectable = YES;
    tv.richText = NO;
    tv.automaticQuoteSubstitutionEnabled = NO;
    tv.automaticDashSubstitutionEnabled = NO;
    tv.font = mono ? [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular]
                   : [NSFont systemFontOfSize:12];
    scroll.documentView = tv;
    [parent addSubview:scroll];
    *outView = tv;
    return scroll;
}

@implementation OshiokiPreferencesController

- (void)show {
    if (!self.window) {
        [self buildWindow];
    }
    [self reloadFromDisk];
    [self.window center];
    [NSApp activateIgnoringOtherApps:YES];
    [self.window makeKeyAndOrderFront:nil];
}

- (void)buildWindow {
    NSRect frame = NSMakeRect(0, 0, 640, 660);
    self.window = [[NSWindow alloc] initWithContentRect:frame
        styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable)
        backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"Oshioki — Safety Filter & Session Openers";
    self.window.releasedWhenClosed = NO;
    self.window.delegate = self;

    NSScrollView *outer = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 56, 640, 604)];
    outer.hasVerticalScroller = YES;
    outer.drawsBackground = NO;
    OshiokiPrefsFlipped *doc = [[OshiokiPrefsFlipped alloc] initWithFrame:NSMakeRect(0, 0, 622, 820)];
    outer.documentView = doc;
    [self.window.contentView addSubview:outer];

    CGFloat x = 20, labelW = 165, fieldX = 192, fieldW = 406, y = 18;

    PrefsLabel(doc, @"Safety filter (never auto-approves)", NSMakeRect(x, y, 560, 20), YES);
    y += 28;

    PrefsLabel(doc, @"Provider preset", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.providerPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fieldX, y, fieldW, 26) pullsDown:NO];
    [self.providerPopup addItemsWithTitles:@[
        @"Jev (System One API)",
        @"Claude (claude -p, tool-less)",
        @"Custom command",
        @"Custom HTTP"
    ]];
    self.providerPopup.target = self;
    self.providerPopup.action = @selector(providerChanged:);
    [doc addSubview:self.providerPopup];
    y += 34;

    PrefsLabel(doc, @"Default policy", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.defaultPolicyPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fieldX, y, fieldW, 26) pullsDown:NO];
    [self.defaultPolicyPopup addItemsWithTitles:@[@"Off", @"Annotate only", @"Annotate & auto-deny"]];
    [doc addSubview:self.defaultPolicyPopup];
    y += 34;

    PrefsLabel(doc, @"Display name", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.nameField = PrefsInput(doc, NSMakeRect(fieldX, y, fieldW, 24), @"jev", NO);
    y += 32;

    PrefsLabel(doc, @"HTTP endpoint", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.endpointField = PrefsInput(doc, NSMakeRect(fieldX, y, fieldW, 24), @"https://api.typesafe.ai/v1/systemone", YES);
    y += 32;

    PrefsLabel(doc, @"Model", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.modelField = PrefsInput(doc, NSMakeRect(fieldX, y, fieldW, 24), @"jev-latest or haiku", YES);
    y += 32;

    PrefsLabel(doc, @"API key (Keychain)", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.apiKeyField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(fieldX, y, fieldW, 24)];
    self.apiKeyField.placeholderString = @"Leave blank to keep existing Keychain secret";
    self.apiKeyField.font = [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightRegular];
    [doc addSubview:self.apiKeyField];
    y += 32;

    PrefsLabel(doc, @"API key reference", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.apiKeyRefField = PrefsInput(doc, NSMakeRect(fieldX, y, fieldW, 24), @"keychain:oshioki-filter-jev or env:TYPESAFE_API_KEY", YES);
    y += 32;

    PrefsLabel(doc, @"Command (CLI adapter)", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.commandField = PrefsInput(doc, NSMakeRect(fieldX, y, fieldW, 24), @"claude (or /path/to/filter.sh arg1)", YES);
    y += 32;

    PrefsLabel(doc, @"Timeout (ms)", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.timeoutField = PrefsInput(doc, NSMakeRect(fieldX, y, 120, 24), @"4000", YES);
    y += 32;

    PrefsLabel(doc, @"Jev thresholds", NSMakeRect(x, y + 3, labelW, 18), NO);
    self.blockThresholdField = PrefsInput(doc, NSMakeRect(fieldX, y, 120, 24), @"block 0.75", YES);
    self.injectionThresholdField = PrefsInput(doc, NSMakeRect(fieldX + 132, y, 120, 24), @"inject 0.70", YES);
    self.mismatchThresholdField = PrefsInput(doc, NSMakeRect(fieldX + 264, y, 142, 24), @"mismatch 0.20", YES);
    y += 34;

    PrefsLabel(doc, @"Review prompt (CLI)", NSMakeRect(x, y + 3, labelW, 18), NO);
    NSTextView *prompt = nil;
    PrefsTextArea(doc, NSMakeRect(fieldX, y, fieldW, 64), &prompt, NO);
    self.promptView = prompt;
    y += 76;

    PrefsLabel(doc, @"Per-host overrides", NSMakeRect(x, y, 560, 20), YES);
    y += 22;
    PrefsLabel(doc, @"One per line: host = default|off|annotate|auto_deny [, opener_host]", NSMakeRect(x, y, 580, 18), NO);
    y += 22;
    NSTextView *hosts = nil;
    PrefsTextArea(doc, NSMakeRect(x, y, 578, 86), &hosts, YES);
    self.hostsView = hosts;
    y += 98;

    PrefsLabel(doc, @"Session openers (opt-in; requesting host supplies the pane ID; remote hosts require opener_host above)", NSMakeRect(x, y, 580, 20), YES);
    y += 24;
    self.openersEnabledCheck = [NSButton checkboxWithTitle:@"Enable session opener pill in approval window (Touch ID signs on Save)" target:nil action:nil];
    self.openersEnabledCheck.frame = NSMakeRect(x, y, 560, 20);
    [doc addSubview:self.openersEnabledCheck];
    y += 26;

    self.rexStatusLabel = PrefsLabel(doc, @"Built-in Rex opener: checking…", NSMakeRect(x, y, 560, 18), NO);
    y += 24;
    PrefsLabel(doc, @"Custom openers (JSON map: {\"wezterm\": {\"label\":\"WezTerm\",\"enabled\":true,\"command\":[\"/path\"]}})",
               NSMakeRect(x, y, 580, 18), NO);
    y += 22;
    NSTextView *openers = nil;
    PrefsTextArea(doc, NSMakeRect(x, y, 578, 82), &openers, YES);
    self.openersView = openers;
    y += 96;

    [doc setFrameSize:NSMakeSize(622, y)];

    // Bottom action bar
    NSView *bar = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 640, 56)];
    [self.window.contentView addSubview:bar];

    self.statusLabel = PrefsLabel(bar, @"", NSMakeRect(20, 18, 370, 20), NO);
    self.statusLabel.lineBreakMode = NSLineBreakByTruncatingTail;

    self.testButton = [NSButton buttonWithTitle:@"Test sample" target:self action:@selector(testFilter:)];
    self.testButton.frame = NSMakeRect(402, 12, 114, 32);
    [bar addSubview:self.testButton];

    self.saveButton = [NSButton buttonWithTitle:@"Save" target:self action:@selector(savePrefs:)];
    self.saveButton.keyEquivalent = @"\r";
    self.saveButton.frame = NSMakeRect(524, 12, 96, 32);
    [bar addSubview:self.saveButton];
}

- (void)providerChanged:(id)sender {
    (void)sender;
    NSInteger idx = self.providerPopup.indexOfSelectedItem;
    if (idx == 0) {
        self.nameField.stringValue = @"jev";
        if (self.endpointField.stringValue.length == 0) self.endpointField.stringValue = @"https://api.typesafe.ai/v1/systemone";
        if (self.modelField.stringValue.length == 0) self.modelField.stringValue = @"jev-latest";
        if (self.apiKeyRefField.stringValue.length == 0) self.apiKeyRefField.stringValue = @"keychain:oshioki-filter-jev";
        self.timeoutField.stringValue = @"4000";
    } else if (idx == 1) {
        self.nameField.stringValue = @"claude";
        self.modelField.stringValue = @"haiku";
        self.apiKeyRefField.stringValue = @"";
        self.commandField.stringValue = @"claude";
        self.timeoutField.stringValue = @"12000";
    }
}

- (void)reloadFromDisk {
    if (!self.onLoad) return;
    char *raw = self.onLoad();
    if (!raw) return;
    NSString *jsonStr = [NSString stringWithUTF8String:raw];
    if (self.onFree) self.onFree(raw);
    if (!jsonStr) return;
    NSData *data = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return;
    NSDictionary *doc = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![doc isKindOfClass:[NSDictionary class]]) return;

    NSInteger providerIdx = [doc[@"provider_code"] integerValue];
    if (providerIdx >= 0 && providerIdx < self.providerPopup.numberOfItems) {
        [self.providerPopup selectItemAtIndex:providerIdx];
    }
    NSInteger policyIdx = [doc[@"default_policy_code"] integerValue];
    if (policyIdx >= 0 && policyIdx < self.defaultPolicyPopup.numberOfItems) {
        [self.defaultPolicyPopup selectItemAtIndex:policyIdx];
    }
    self.nameField.stringValue = doc[@"name"] ?: @"jev";
    self.endpointField.stringValue = doc[@"endpoint"] ?: @"";
    self.modelField.stringValue = doc[@"model"] ?: @"";
    self.apiKeyField.stringValue = @"";
    self.apiKeyRefField.stringValue = doc[@"api_key_ref"] ?: @"";
    self.commandField.stringValue = doc[@"command_line"] ?: @"";
    self.timeoutField.stringValue = doc[@"timeout_ms_text"] ?: @"4000";
    self.blockThresholdField.stringValue = doc[@"block_deny_text"] ?: @"0.75";
    self.injectionThresholdField.stringValue = doc[@"injection_deny_text"] ?: @"0.70";
    self.mismatchThresholdField.stringValue = doc[@"reason_mismatch_deny_text"] ?: @"0.20";
    self.promptView.string = doc[@"prompt"] ?: @"";
    self.hostsView.string = doc[@"hosts_text"] ?: @"";
    self.openersEnabledCheck.state = [doc[@"openers_enabled"] boolValue] ? NSControlStateValueOn : NSControlStateValueOff;
    self.rexStatusLabel.stringValue = doc[@"rex_status"] ?: @"";
    self.openersView.string = doc[@"openers_json"] ?: @"{}";
    NSString *warning = doc[@"load_warning"];
    self.statusLabel.stringValue = (warning && warning.length > 0) ? warning : @"";
}

- (NSString *)collectFormJson {
    NSDictionary *payload = @{
        @"provider_code": @(self.providerPopup.indexOfSelectedItem),
        @"default_policy_code": @(self.defaultPolicyPopup.indexOfSelectedItem),
        @"name": self.nameField.stringValue ?: @"",
        @"endpoint": self.endpointField.stringValue ?: @"",
        @"model": self.modelField.stringValue ?: @"",
        @"api_key_ref": self.apiKeyRefField.stringValue ?: @"",
        @"command_line": self.commandField.stringValue ?: @"",
        @"timeout_ms_text": self.timeoutField.stringValue ?: @"",
        @"block_deny_text": self.blockThresholdField.stringValue ?: @"",
        @"injection_deny_text": self.injectionThresholdField.stringValue ?: @"",
        @"reason_mismatch_deny_text": self.mismatchThresholdField.stringValue ?: @"",
        @"prompt": self.promptView.string ?: @"",
        @"hosts_text": self.hostsView.string ?: @"",
        @"openers_enabled": @(self.openersEnabledCheck.state == NSControlStateValueOn),
        @"rex_status": self.rexStatusLabel.stringValue ?: @"",
        @"openers_json": self.openersView.string ?: @"{}",
    };
    @try {
        NSData *data = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
        return data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"{}";
    } @catch (NSException *exception) {
        (void)exception;
        return @"{}";
    }
}

- (void)savePrefs:(id)sender {
    (void)sender;
    if (!self.onSave) return;
    NSString *json = [self collectFormJson];
    NSString *key = [self.apiKeyField.stringValue copy] ?: @"";
    self.apiKeyField.stringValue = @"";
    self.saveButton.enabled = NO;
    self.statusLabel.stringValue = @"Saving…";
    OshiokiPrefsSave saveFn = self.onSave;
    OshiokiPrefsFree freeFn = self.onFree;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char *reply = saveFn(json.UTF8String, key.UTF8String);
        NSString *text = reply ? ([NSString stringWithUTF8String:reply] ?: @"Saved.") : @"Save failed.";
        if (reply && freeFn) freeFn(reply);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.saveButton.enabled = YES;
            self.statusLabel.stringValue = text;
        });
    });
}

- (void)testFilter:(id)sender {
    (void)sender;
    if (!self.onTest) return;
    NSString *json = [self collectFormJson];
    NSString *key = [self.apiKeyField.stringValue copy] ?: @"";
    self.testButton.enabled = NO;
    self.statusLabel.stringValue = @"Running sample filter test…";
    OshiokiPrefsTest testFn = self.onTest;
    OshiokiPrefsFree freeFn = self.onFree;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char *reply = testFn(json.UTF8String, key.UTF8String);
        NSString *text = reply ? ([NSString stringWithUTF8String:reply] ?: @"Test failed.") : @"Test failed.";
        if (reply && freeFn) freeFn(reply);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.testButton.enabled = YES;
            self.statusLabel.stringValue = text;
        });
    });
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    if (self.stopAppOnClose) {
        [NSApp stop:nil];
        [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined
            location:NSZeroPoint modifierFlags:0 timestamp:0 windowNumber:0 context:nil
            subtype:0 data1:0 data2:0] atStart:NO];
    }
}

@end

void oshioki_preferences_install(OshiokiPrefsLoad onLoad, OshiokiPrefsSave onSave,
                                 OshiokiPrefsTest onTest, OshiokiPrefsFree onFree) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!sharedPrefs) {
            sharedPrefs = [OshiokiPreferencesController new];
        }
        sharedPrefs.onLoad = onLoad;
        sharedPrefs.onSave = onSave;
        sharedPrefs.onTest = onTest;
        sharedPrefs.onFree = onFree;
    });
}

void oshioki_preferences_show(bool stopOnClose) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            if (sharedPrefs) {
                sharedPrefs.stopAppOnClose = stopOnClose;
                [sharedPrefs show];
            }
        } @catch (NSException *exception) {
            (void)exception;
        }
    });
}
