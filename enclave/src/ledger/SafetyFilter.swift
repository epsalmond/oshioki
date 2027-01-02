import AppKit

// Native Oshioki Safety Filter & Session Openers editor.
//
// Pure AppKit + Foundation (and zero Swift concurrency runtime symbols):
// Keychain storage and Touch ID signing stay strictly in Rust behind the
// callbacks registered via `oshioki_preferences_install`. This view is hosted
// both inline inside the Oshioki Ledger window (Settings) and in a standalone
// native window for `oshioki-agent preferences`.

private final class PreferencesBridge {
    static let shared = PreferencesBridge()
    var onLoad: OshiokiPrefsLoad?
    var onSave: OshiokiPrefsSave?
    var onTest: OshiokiPrefsTest?
    var onFree: OshiokiPrefsFree?
}

@_cdecl("oshioki_preferences_install")
public func oshiokiPreferencesInstall(_ onLoad: OshiokiPrefsLoad?, _ onSave: OshiokiPrefsSave?,
                                      _ onTest: OshiokiPrefsTest?, _ onFree: OshiokiPrefsFree?) {
    let apply = {
        let bridge = PreferencesBridge.shared
        bridge.onLoad = onLoad
        bridge.onSave = onSave
        bridge.onTest = onTest
        bridge.onFree = onFree
    }
    if Thread.isMainThread { apply() }
    else { DispatchQueue.main.async(execute: apply) }
}

@_cdecl("oshioki_preferences_show")
public func oshiokiPreferencesShow(_ stopOnClose: Bool) {
    DispatchQueue.main.async {
        if !stopOnClose, let ledger = LedgerController.shared, ledger.window.isVisible {
            ledger.openSafetyFilter()
            return
        }
        PreferencesWindowController.shared.show(stopOnClose: stopOnClose)
    }
}

/// Routes Cmd+A/C/V/X/Z/Shift+Cmd+Z to editable controls in the Safety Filter
/// form without requiring an AppKit main menu, while never touching
/// `PrivateFieldEditor`.
@MainActor func handleEditableShortcut(_ event: NSEvent, in window: NSWindow) -> Bool {
    guard let responder = window.firstResponder as? NSText, !(responder is PrivateFieldEditor) else {
        return false
    }
    let flags = event.modifierFlags.intersection([.command, .option, .control, .shift])
    guard let key = event.charactersIgnoringModifiers?.lowercased() else { return false }
    if flags == [.command, .shift], key == "z" {
        if let undo = (responder as? NSTextView)?.undoManager, undo.canRedo {
            undo.redo()
            return true
        }
        return NSApp.sendAction(Selector(("redo:")), to: nil, from: nil)
    }
    guard flags == .command else { return false }
    switch key {
    case "a":
        return NSApp.sendAction(#selector(NSText.selectAll(_:)), to: responder, from: nil)
    case "c":
        return NSApp.sendAction(#selector(NSText.copy(_:)), to: responder, from: nil)
    case "x":
        return NSApp.sendAction(#selector(NSText.cut(_:)), to: responder, from: nil)
    case "v":
        let isSecure = NSStringFromClass(type(of: responder)).contains("Secure")
        if !isSecure, NSApp.sendAction(#selector(NSTextView.pasteAsPlainText(_:)), to: responder, from: nil) {
            return true
        }
        return NSApp.sendAction(#selector(NSText.paste(_:)), to: responder, from: nil)
    case "z":
        if let undo = (responder as? NSTextView)?.undoManager, undo.canUndo {
            undo.undo()
            return true
        }
        return NSApp.sendAction(Selector(("undo:")), to: nil, from: nil)
    default:
        return false
    }
}

// MARK: - Native Oshioki Input Controls

private func styledPlaceholder(_ text: String, font: NSFont) -> NSAttributedString {
    NSAttributedString(string: text, attributes: [
        .font: font,
        .foregroundColor: Palette.muted.withAlphaComponent(0.6),
    ])
}

private final class FocusTextField: NSTextField {
    var onFocusChange: ((Bool) -> Void)?
    override func becomeFirstResponder() -> Bool {
        let accepted = super.becomeFirstResponder()
        if accepted { onFocusChange?(true) }
        return accepted
    }
}

private final class FocusSecureField: NSSecureTextField {
    var onFocusChange: ((Bool) -> Void)?
    override func becomeFirstResponder() -> Bool {
        let accepted = super.becomeFirstResponder()
        if accepted { onFocusChange?(true) }
        return accepted
    }
}

/// Multi-line text view with its own local undo manager (so LedgerWindow keeps
/// `undoManager == nil` for Activity) and non-trapping Tab navigation.
final class FieldTextView: NSTextView {
    private let localUndo = UndoManager()
    var onFocusChange: ((Bool) -> Void)?

    override var undoManager: UndoManager? { localUndo }

    func clearUndoHistory() {
        localUndo.removeAllActions()
    }

    override func becomeFirstResponder() -> Bool {
        let accepted = super.becomeFirstResponder()
        if accepted { onFocusChange?(true) }
        return accepted
    }

    override func resignFirstResponder() -> Bool {
        let resigned = super.resignFirstResponder()
        if resigned { onFocusChange?(false) }
        return resigned
    }

    override func insertTab(_ sender: Any?) {
        window?.selectNextKeyView(self)
    }

    override func insertBacktab(_ sender: Any?) {
        window?.selectPreviousKeyView(self)
    }
}

/// Single-line text input drawn with Oshioki's dark/light palette.
final class TextInput: FlippedView, Block, NSTextFieldDelegate {
    private let innerField = FocusTextField(frame: .zero)
    var field: NSTextField { innerField }
    var onTextChange: ((String) -> Void)?
    private let placeholderText: String
    private let fieldFont: NSFont
    private var isEditing = false

    init(label: String, placeholder: String, mono: Bool = false) {
        placeholderText = placeholder
        fieldFont = mono
            ? .monospacedSystemFont(ofSize: 12.5, weight: .regular)
            : .systemFont(ofSize: 13)
        super.init(frame: .zero)
        innerField.isEditable = true
        innerField.isSelectable = true
        innerField.isBordered = false
        innerField.drawsBackground = false
        innerField.focusRingType = .none
        innerField.font = fieldFont
        innerField.textColor = Palette.ink
        innerField.usesSingleLineMode = true
        innerField.lineBreakMode = .byTruncatingTail
        innerField.cell?.isScrollable = true
        innerField.delegate = self
        innerField.setAccessibilityLabel(label)
        innerField.placeholderAttributedString = styledPlaceholder(placeholder, font: fieldFont)
        innerField.onFocusChange = { [weak self] focused in
            self?.isEditing = focused
            self?.needsDisplay = true
        }
        addSubview(innerField)
    }
    required init?(coder: NSCoder) { nil }

    var text: String {
        get { innerField.stringValue }
        set { innerField.stringValue = newValue }
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        innerField.textColor = Palette.ink
        innerField.placeholderAttributedString = styledPlaceholder(placeholderText, font: fieldFont)
        needsDisplay = true
    }

    func controlTextDidBeginEditing(_ obj: Notification) {
        isEditing = true
        needsDisplay = true
    }

    func controlTextDidChange(_ obj: Notification) {
        onTextChange?(innerField.stringValue)
    }

    func controlTextDidEndEditing(_ obj: Notification) {
        isEditing = false
        needsDisplay = true
    }

    func fit(_ width: CGFloat) -> CGFloat {
        innerField.frame = NSRect(x: 10, y: 6, width: max(width - 20, 1), height: 20)
        return 32
    }

    override func draw(_ dirtyRect: NSRect) {
        roundedBox(bounds, 8, fill: Palette.inset, stroke: isEditing ? Palette.ink : Palette.control)
    }
}

/// Secure API-key input drawn with Oshioki's dark/light palette.
final class SecretInput: FlippedView, Block, NSTextFieldDelegate {
    private let innerField = FocusSecureField(frame: .zero)
    var field: NSSecureTextField { innerField }
    private var placeholderText: String
    private let fieldFont = NSFont.monospacedSystemFont(ofSize: 12.5, weight: .regular)
    private var isEditing = false

    init(label: String, placeholder: String) {
        placeholderText = placeholder
        super.init(frame: .zero)
        innerField.isEditable = true
        innerField.isSelectable = true
        innerField.isBordered = false
        innerField.drawsBackground = false
        innerField.focusRingType = .none
        innerField.font = fieldFont
        innerField.textColor = Palette.ink
        innerField.usesSingleLineMode = true
        innerField.lineBreakMode = .byTruncatingTail
        innerField.cell?.isScrollable = true
        innerField.delegate = self
        innerField.setAccessibilityLabel(label)
        innerField.placeholderAttributedString = styledPlaceholder(placeholder, font: fieldFont)
        innerField.onFocusChange = { [weak self] focused in
            self?.isEditing = focused
            self?.needsDisplay = true
        }
        addSubview(innerField)
    }
    required init?(coder: NSCoder) { nil }

    var secret: String {
        get { innerField.stringValue }
        set { innerField.stringValue = newValue }
    }

    func setPlaceholder(_ text: String) {
        placeholderText = text
        innerField.placeholderAttributedString = styledPlaceholder(text, font: fieldFont)
    }

    func clearSecret() {
        if let editor = innerField.currentEditor() {
            editor.string = ""
        }
        innerField.stringValue = ""
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        innerField.textColor = Palette.ink
        innerField.placeholderAttributedString = styledPlaceholder(placeholderText, font: fieldFont)
        needsDisplay = true
    }

    func controlTextDidBeginEditing(_ obj: Notification) {
        isEditing = true
        needsDisplay = true
    }

    func controlTextDidEndEditing(_ obj: Notification) {
        isEditing = false
        needsDisplay = true
    }

    func fit(_ width: CGFloat) -> CGFloat {
        innerField.frame = NSRect(x: 10, y: 6, width: max(width - 20, 1), height: 20)
        return 32
    }

    override func draw(_ dirtyRect: NSRect) {
        roundedBox(bounds, 8, fill: Palette.inset, stroke: isEditing ? Palette.ink : Palette.control)
    }
}

/// Multi-line text editor that explicitly follows Oshioki's dark/light palette.
final class TextArea: FlippedView, Block, NSTextViewDelegate {
    private let scroll = NSScrollView()
    let textView: FieldTextView
    private let areaFont: NSFont
    private let areaHeight: CGFloat
    private var isEditing = false

    init(label: String, height: CGFloat, mono: Bool = true) {
        areaHeight = height
        areaFont = mono
            ? .monospacedSystemFont(ofSize: 12, weight: .regular)
            : .systemFont(ofSize: 12.5)
        textView = FieldTextView(frame: .zero)
        super.init(frame: .zero)

        scroll.drawsBackground = false
        scroll.borderType = .noBorder
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.focusRingType = .none

        textView.isEditable = true
        textView.isSelectable = true
        textView.isRichText = false
        textView.allowsUndo = true
        textView.drawsBackground = false
        textView.font = areaFont
        textView.textColor = Palette.ink
        textView.insertionPointColor = Palette.ink
        textView.typingAttributes = [.font: areaFont, .foregroundColor: Palette.ink]
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.isAutomaticDashSubstitutionEnabled = false
        textView.isAutomaticTextReplacementEnabled = false
        textView.isContinuousSpellCheckingEnabled = false
        textView.isGrammarCheckingEnabled = false
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.isHorizontallyResizable = false
        textView.isVerticallyResizable = true
        textView.autoresizingMask = [.width]
        textView.textContainerInset = NSSize(width: 6, height: 6)
        textView.textContainer?.widthTracksTextView = true
        textView.delegate = self
        textView.setAccessibilityLabel(label)
        textView.onFocusChange = { [weak self] focused in
            self?.isEditing = focused
            self?.needsDisplay = true
        }

        scroll.documentView = textView
        addSubview(scroll)
    }
    required init?(coder: NSCoder) { nil }

    var text: String {
        get { textView.string }
        set {
            textView.string = newValue
            textView.clearUndoHistory()
            applyTextColors()
        }
    }

    func clearUndoHistory() {
        textView.clearUndoHistory()
    }

    private func applyTextColors() {
        textView.textColor = Palette.ink
        textView.insertionPointColor = Palette.ink
        textView.typingAttributes = [.font: areaFont, .foregroundColor: Palette.ink]
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyTextColors()
        needsDisplay = true
    }

    func textDidBeginEditing(_ notification: Notification) {
        isEditing = true
        needsDisplay = true
    }

    func textDidEndEditing(_ notification: Notification) {
        isEditing = false
        needsDisplay = true
    }

    func fit(_ width: CGFloat) -> CGFloat {
        scroll.frame = NSRect(x: 4, y: 4, width: max(width - 8, 1), height: max(areaHeight - 8, 1))
        textView.minSize = NSSize(width: 0, height: max(areaHeight - 8, 1))
        textView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        let contentWidth = max(scroll.contentSize.width, 1)
        textView.frame.size.width = contentWidth
        textView.textContainer?.containerSize = NSSize(
            width: max(contentWidth - textView.textContainerInset.width * 2, 1),
            height: CGFloat.greatestFiniteMagnitude
        )
        return areaHeight
    }

    override func draw(_ dirtyRect: NSRect) {
        roundedBox(bounds, 8, fill: Palette.inset, stroke: isEditing ? Palette.ink : Palette.control)
    }
}

/// Labeled form field with optional caption/hint text.
final class LabeledField: FlippedView, Block {
    private let caption: Label
    private let badge: Label?
    private let control: NSView & Block
    private let hint: Label?

    init(_ title: String, badge badgeText: String? = nil, badgeColor: NSColor = Palette.muted,
         hint hintText: String? = nil, control: NSView & Block) {
        caption = Label(title, .systemFont(ofSize: 12.5, weight: .medium), Palette.ink, wraps: true)
        badge = badgeText.map { Label($0, .systemFont(ofSize: 11.5, weight: .medium), badgeColor) }
        hint = hintText.map { Label($0, .systemFont(ofSize: 11.5), Palette.muted, wraps: true) }
        self.control = control
        super.init(frame: .zero)
        addSubview(caption)
        if let badge = badge { addSubview(badge) }
        addSubview(control)
        if let hint = hint { addSubview(hint) }
    }
    required init?(coder: NSCoder) { nil }

    func updateBadge(_ text: String, color: NSColor) {
        badge?.stringValue = text
        badge?.textColor = color
        needsLayout = true
    }

    func fit(_ width: CGFloat) -> CGFloat {
        var y: CGFloat = 0
        if let badge = badge, !badge.stringValue.isEmpty {
            let badgeWidth = min(badge.naturalWidth, width * 0.6)
            let captionWidth = max(width - badgeWidth - 10, 1)
            let captionHeight = caption.height(captionWidth)
            let badgeHeight = badge.height(badgeWidth)
            caption.frame = NSRect(x: 0, y: y, width: captionWidth, height: captionHeight)
            badge.alignment = .right
            badge.frame = NSRect(x: width - badgeWidth, y: y + 1, width: badgeWidth, height: badgeHeight)
            y += max(captionHeight, badgeHeight) + 5
        } else {
            let captionHeight = caption.height(width)
            caption.frame = NSRect(x: 0, y: y, width: width, height: captionHeight)
            badge?.frame = .zero
            y += captionHeight + 5
        }
        let controlHeight = control.fit(width)
        control.frame = NSRect(x: 0, y: y, width: width, height: controlHeight)
        y += controlHeight
        if let hint = hint, !hint.stringValue.isEmpty {
            y += 5
            let hintHeight = hint.height(width)
            hint.frame = NSRect(x: 0, y: y, width: width, height: hintHeight)
            y += hintHeight
        }
        return y
    }
}

/// Responsive row that places blocks side-by-side when wide, or stacks them when narrow.
final class ResponsiveRow: FlippedView, Block {
    private let items: [NSView & Block]
    private let minimumSideBySideWidth: CGFloat
    private let spacing: CGFloat

    init(_ items: [NSView & Block], minWidth: CGFloat = 420, spacing: CGFloat = 12) {
        self.items = items
        minimumSideBySideWidth = minWidth
        self.spacing = spacing
        super.init(frame: .zero)
        items.forEach(addSubview)
    }
    required init?(coder: NSCoder) { nil }

    func fit(_ width: CGFloat) -> CGFloat {
        guard !items.isEmpty else { return 0 }
        if width >= minimumSideBySideWidth && items.count > 1 {
            let count = CGFloat(items.count)
            let itemWidth = max((width - spacing * (count - 1)) / count, 1)
            var tallest: CGFloat = 0
            for (index, item) in items.enumerated() {
                let height = item.fit(itemWidth)
                item.frame = NSRect(x: CGFloat(index) * (itemWidth + spacing), y: 0, width: itemWidth, height: height)
                tallest = max(tallest, height)
            }
            return tallest
        }
        var y: CGFloat = 0
        for (index, item) in items.enumerated() {
            if index > 0 { y += 12 }
            let height = item.fit(width)
            item.frame = NSRect(x: 0, y: y, width: width, height: height)
            y += height
        }
        return y
    }
}

/// Collapsible section toggle styled in Oshioki's palette.
final class DisclosureToggle: NSButton, Block {
    private let onToggle: () -> Void
    var isExpanded: Bool {
        didSet {
            setAccessibilityValue(isExpanded ? 1 : 0)
            needsDisplay = true
        }
    }

    init(_ title: String, expanded: Bool, _ onToggle: @escaping () -> Void) {
        isExpanded = expanded
        self.onToggle = onToggle
        super.init(frame: .zero)
        self.title = title
        isBordered = false
        setButtonType(.momentaryChange)
        target = self
        action = #selector(press)
        focusRingType = .exterior
        setAccessibilityRole(.disclosureTriangle)
        setAccessibilityLabel(title)
        setAccessibilityValue(expanded ? 1 : 0)
    }
    required init?(coder: NSCoder) { nil }

    @objc private func press() { onToggle() }
    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }
    override var canBecomeKeyView: Bool { !isHiddenOrHasHiddenAncestor }
    override var focusRingMaskBounds: NSRect { bounds }
    override func drawFocusRingMask() { NSBezierPath(roundedRect: bounds, xRadius: 6, yRadius: 6).fill() }

    override func keyDown(with event: NSEvent) {
        switch event.specialKey {
        case .carriageReturn?, .enter?: performClick(nil)
        default: super.keyDown(with: event)
        }
    }

    func fit(_ width: CGFloat) -> CGFloat { 26 }

    override func draw(_ dirtyRect: NSRect) {
        let color = isHighlighted ? Palette.ink : Palette.muted
        let chevron = symbolImage(isExpanded ? "chevron.down" : "chevron.right", 11, .semibold)
        if let chevron = chevron {
            let rect = NSRect(x: 2, y: (bounds.height - chevron.size.height) / 2,
                              width: chevron.size.width, height: chevron.size.height)
            chevron.tinted(color).draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1,
                                       respectFlipped: true, hints: nil)
        }
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 12.5, weight: .semibold),
            .foregroundColor: color,
        ]
        let label = title as NSString
        let size = label.size(withAttributes: attrs)
        label.draw(at: NSPoint(x: 18, y: (bounds.height - size.height) / 2), withAttributes: attrs)
    }
}

/// Full-width wrapped result/status banner (never truncated).
final class StatusBanner: FlippedView, Block {
    enum Kind { case info, good, caution, error }

    private(set) var kind: Kind = .info
    private let icon = NSImageView()
    private let message = Label("", .systemFont(ofSize: 12.5), Palette.ink, wraps: true)

    init() {
        super.init(frame: .zero)
        icon.imageScaling = .scaleNone
        icon.setAccessibilityElement(false)
        addSubview(icon)
        addSubview(message)
        isHidden = true
    }
    required init?(coder: NSCoder) { nil }

    var text: String { message.stringValue }

    func show(_ text: String, kind: Kind) {
        self.kind = kind
        message.stringValue = text
        isHidden = text.isEmpty
        applyAppearance()
        needsDisplay = true
    }

    func clear() {
        show("", kind: .info)
    }

    private func accentColor() -> NSColor {
        switch kind {
        case .info: return Palette.muted
        case .good: return Palette.good
        case .caution: return Palette.amber
        case .error: return Palette.accent
        }
    }

    private func symbolName() -> String {
        switch kind {
        case .info: return "arrow.triangle.2.circlepath"
        case .good: return "checkmark.circle.fill"
        case .caution: return "exclamationmark.triangle.fill"
        case .error: return "xmark.circle.fill"
        }
    }

    private func applyAppearance() {
        let color = accentColor()
        icon.image = symbolImage(symbolName(), 14, .medium)
        icon.contentTintColor = color
        message.textColor = kind == .info ? Palette.muted : Palette.ink
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyAppearance()
        needsDisplay = true
    }

    func fit(_ width: CGFloat) -> CGFloat {
        guard !isHidden, !message.stringValue.isEmpty else { return 0 }
        let inner = max(width - 42, 1)
        let textHeight = message.height(inner)
        icon.frame = NSRect(x: 11, y: 10, width: 18, height: 18)
        message.frame = NSRect(x: 34, y: 10, width: inner, height: textHeight)
        return max(textHeight, 18) + 20
    }

    override func draw(_ dirtyRect: NSRect) {
        guard !isHidden else { return }
        let stroke = kind == .info ? Palette.control : accentColor().withAlphaComponent(0.6)
        roundedBox(bounds, 9, fill: Palette.inset, stroke: stroke)
    }
}

/// Simple icon + status line for built-in Rex detection.
final class RexStatusRow: FlippedView, Block {
    private let icon = NSImageView()
    private let label = Label("", .systemFont(ofSize: 12), Palette.muted, wraps: true)
    private var detected = false

    init() {
        super.init(frame: .zero)
        icon.imageScaling = .scaleNone
        icon.setAccessibilityElement(false)
        addSubview(icon)
        addSubview(label)
    }
    required init?(coder: NSCoder) { nil }

    func update(_ text: String) {
        label.stringValue = text
        detected = text.contains("detected (")
        applyAppearance()
    }

    var text: String { label.stringValue }

    private func applyAppearance() {
        icon.image = symbolImage(detected ? "checkmark.circle" : "minus.circle", 13, .medium)
        icon.contentTintColor = detected ? Palette.good : Palette.muted
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyAppearance()
    }

    func fit(_ width: CGFloat) -> CGFloat {
        guard !label.stringValue.isEmpty else { return 0 }
        let textHeight = label.height(max(width - 22, 1))
        icon.frame = NSRect(x: 0, y: 1, width: 16, height: 16)
        label.frame = NSRect(x: 22, y: 0, width: max(width - 22, 1), height: textHeight)
        return max(textHeight, 16)
    }
}

// MARK: - Native Safety Filter & Session Openers Editor

@MainActor final class SafetyFilterView: FlippedView {
    private static let providerTitles = [
        "Jev (System One API)",
        "Claude (claude -p, tool-less)",
        "Custom command",
        "Custom HTTP",
    ]
    private static let policyTitles = [
        "Off",
        "Annotate only",
        "Annotate & auto-deny",
    ]
    private static let defaultNames = ["jev", "claude", "custom-filter", "http-filter"]
    private static let defaultJevEndpoint = "https://api.typesafe.ai/v1/systemone"
    private static let defaultJevKeyRef = "keychain:oshioki-filter-jev"

    // Callbacks into host (LedgerController or standalone window)
    var onBack: (() -> Void)?
    var onSaveFinished: ((Bool) -> Void)?

    // Chrome
    private let topBar: FlippedView?
    private let backButton: Button?
    private let topNote: Label?
    private let topRule: Fill?
    private var scrollPane: ScrollPane?
    private let bottomBar = Fill(Palette.side)
    private let bottomRule = Fill(Palette.edge)
    let statusBanner = StatusBanner()
    private let bottomNote = Label("Filters can warn or auto-deny, never auto-approve.",
                                   .systemFont(ofSize: 11.5), Palette.muted)
    private(set) var testButton: Button!
    private(set) var saveButton: Button!

    // Persistent form state & controls (preserved across provider switches and disclosure toggles)
    private(set) var providerIndex = 0
    private(set) var policyIndex = 0
    private(set) var openersEnabled = false
    private(set) var apiKeyStored = false
    private var loadedProviderIndex = 0
    private var loadedEndpoint = ""
    private var loadedApiKeyRef = ""
    private var loadedApiKeyStored = false
    private var advancedExpanded = false
    private var customOpenersExpanded = false
    private var isBusy = false

    let nameInput = TextInput(label: "Display name", placeholder: "jev")
    let endpointInput = TextInput(label: "HTTP endpoint", placeholder: "https://api.typesafe.ai/v1/systemone", mono: true)
    let modelInput = TextInput(label: "Model", placeholder: "jev-latest", mono: true)
    let apiKeyInput = SecretInput(label: "API key", placeholder: "Paste API key (stored in macOS Keychain)")
    let apiKeyRefInput = TextInput(label: "API key reference", placeholder: "keychain:oshioki-filter-jev or env:TYPESAFE_API_KEY", mono: true)
    let commandInput = TextInput(label: "Command", placeholder: "claude (or /path/to/filter.sh arg1)", mono: true)
    let timeoutInput = TextInput(label: "Timeout (ms)", placeholder: "4000", mono: true)
    let blockThresholdInput = TextInput(label: "Block deny threshold", placeholder: "0.75", mono: true)
    let injectionThresholdInput = TextInput(label: "Injection deny threshold", placeholder: "0.70", mono: true)
    let mismatchThresholdInput = TextInput(label: "Reason mismatch threshold", placeholder: "0.20", mono: true)
    let promptArea = TextArea(label: "Review prompt", height: 84, mono: false)
    let hostsArea = TextArea(label: "Per-host overrides", height: 84, mono: true)
    let openersArea = TextArea(label: "Custom openers JSON", height: 84, mono: true)
    let rexStatusRow = RexStatusRow()

    private var apiKeyFieldBlock: LabeledField?

    init(showsBackButton: Bool, backTitle: String = "Settings") {
        if showsBackButton {
            topBar = FlippedView()
            topRule = Fill(Palette.edge)
            topNote = Label("Touch ID signs changes on Save", .systemFont(ofSize: 12), Palette.muted)
            var pressBack: () -> Void = {}
            backButton = Button(backTitle, symbol: "chevron.left", kind: .plain) { pressBack() }
            super.init(frame: .zero)
            pressBack = { [weak self] in self?.onBack?() }
            if let topBar = topBar, let backButton = backButton, let topNote = topNote, let topRule = topRule {
                topBar.addSubview(backButton)
                topBar.addSubview(topNote)
                addSubview(topBar)
                addSubview(topRule)
            }
        } else {
            topBar = nil
            backButton = nil
            topNote = nil
            topRule = nil
            super.init(frame: .zero)
        }

        testButton = Button("Test sample", symbol: "play") { [weak self] in self?.runTest() }
        testButton.identifier = .init("safety-filter-test")
        saveButton = Button("Save", symbol: "checkmark", kind: .primary) { [weak self] in self?.runSave() }
        saveButton.identifier = .init("safety-filter-save")

        apiKeyRefInput.onTextChange = { [weak self] newRef in
            guard let self = self else { return }
            let trimmed = newRef.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed != self.loadedApiKeyRef {
                self.apiKeyStored = false
            }
            self.updateApiKeyStatusBadge()
        }

        addSubview(bottomBar)
        addSubview(bottomRule)
        bottomBar.addSubview(statusBanner)
        bottomBar.addSubview(bottomNote)
        bottomBar.addSubview(testButton)
        bottomBar.addSubview(saveButton)

        applyDefaults()
        rebuildForm()
    }
    required init?(coder: NSCoder) { nil }

    func setBackTitle(_ title: String) {
        backButton?.title = title
        backButton?.setAccessibilityLabel(title)
        topBar?.needsLayout = true
        needsLayout = true
    }

    func clearSecrets() {
        apiKeyInput.clearSecret()
        promptArea.clearUndoHistory()
        hostsArea.clearUndoHistory()
        openersArea.clearUndoHistory()
    }

    private func applyDefaults() {
        providerIndex = 0
        policyIndex = 0
        nameInput.text = "jev"
        endpointInput.text = Self.defaultJevEndpoint
        modelInput.text = "jev-latest"
        apiKeyInput.clearSecret()
        apiKeyRefInput.text = Self.defaultJevKeyRef
        loadedProviderIndex = 0
        loadedEndpoint = Self.defaultJevEndpoint
        loadedApiKeyRef = Self.defaultJevKeyRef
        loadedApiKeyStored = false
        apiKeyStored = false
        commandInput.text = ""
        timeoutInput.text = "4000"
        blockThresholdInput.text = "0.75"
        injectionThresholdInput.text = "0.70"
        mismatchThresholdInput.text = "0.20"
        promptArea.text = ""
        hostsArea.text = ""
        openersEnabled = false
        rexStatusRow.update("Built-in Rex opener: not detected on PATH")
        openersArea.text = "{}"
    }

    func reloadFromHost(preservingStatus: Bool = false) {
        guard let onLoad = PreferencesBridge.shared.onLoad, let raw = onLoad() else {
            rebuildForm()
            return
        }
        let jsonString = String(cString: raw)
        PreferencesBridge.shared.onFree?(raw)
        applyLoadedJson(jsonString, preservingStatus: preservingStatus)
    }

    func applyLoadedJson(_ jsonString: String, preservingStatus: Bool = false) {
        guard let data = jsonString.data(using: .utf8),
              let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            rebuildForm()
            return
        }
        if let code = doc["provider_code"] as? Int, Self.providerTitles.indices.contains(code) {
            providerIndex = code
        }
        if let code = doc["default_policy_code"] as? Int, Self.policyTitles.indices.contains(code) {
            policyIndex = code
        }
        nameInput.text = (doc["name"] as? String) ?? "jev"
        endpointInput.text = (doc["endpoint"] as? String) ?? ""
        modelInput.text = (doc["model"] as? String) ?? ""
        if !preservingStatus {
            apiKeyInput.clearSecret()
        }
        let loadedRef = (doc["api_key_ref"] as? String) ?? ""
        apiKeyRefInput.text = loadedRef
        loadedProviderIndex = providerIndex
        loadedEndpoint = endpointInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
        loadedApiKeyRef = loadedRef.trimmingCharacters(in: .whitespacesAndNewlines)
        apiKeyStored = (doc["api_key_stored"] as? Bool) ?? false
        loadedApiKeyStored = apiKeyStored
        commandInput.text = (doc["command_line"] as? String) ?? ""
        timeoutInput.text = (doc["timeout_ms_text"] as? String) ?? "4000"
        blockThresholdInput.text = (doc["block_deny_text"] as? String) ?? "0.75"
        injectionThresholdInput.text = (doc["injection_deny_text"] as? String) ?? "0.70"
        mismatchThresholdInput.text = (doc["reason_mismatch_deny_text"] as? String) ?? "0.20"
        promptArea.text = (doc["prompt"] as? String) ?? ""
        hostsArea.text = (doc["hosts_text"] as? String) ?? ""
        openersEnabled = (doc["openers_enabled"] as? Bool) ?? false
        rexStatusRow.update((doc["rex_status"] as? String) ?? "")
        let openersText = ((doc["openers_json"] as? String) ?? "{}").trimmingCharacters(in: .whitespacesAndNewlines)
        openersArea.text = openersText.isEmpty ? "{}" : openersText
        customOpenersExpanded = openersText != "{}" && !openersText.isEmpty

        if !preservingStatus {
            if let warning = doc["load_warning"] as? String, !warning.isEmpty {
                statusBanner.show(warning, kind: .caution)
            } else {
                statusBanner.clear()
            }
        }
        rebuildForm()
    }

    func selectProvider(_ index: Int) {
        guard Self.providerTitles.indices.contains(index), index != providerIndex else { return }
        providerIndex = index
        let trimmedName = nameInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
        let isDefaultName = trimmedName.isEmpty || Self.defaultNames.contains(trimmedName)

        // Never carry a typed secret or another provider's API key reference
        // across provider boundaries (prevents sending one provider's key to
        // a different endpoint or command on Test/Save).
        apiKeyInput.clearSecret()
        if index == loadedProviderIndex {
            apiKeyRefInput.text = loadedApiKeyRef.isEmpty && index == 0 ? Self.defaultJevKeyRef : loadedApiKeyRef
            apiKeyStored = loadedApiKeyStored
        } else {
            apiKeyRefInput.text = index == 0 ? Self.defaultJevKeyRef : ""
            apiKeyStored = false
        }

        switch index {
        case 0: // Jev
            if isDefaultName { nameInput.text = "jev" }
            endpointInput.text = (loadedProviderIndex == 0 && !loadedEndpoint.isEmpty)
                ? loadedEndpoint
                : Self.defaultJevEndpoint
            let model = modelInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if model.isEmpty || model == "haiku" { modelInput.text = "jev-latest" }
            let timeout = timeoutInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if timeout.isEmpty || timeout == "12000" { timeoutInput.text = "4000" }
        case 1: // Claude CLI
            if isDefaultName { nameInput.text = "claude" }
            let model = modelInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if model.isEmpty || model == "jev-latest" { modelInput.text = "haiku" }
            if commandInput.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                commandInput.text = "claude"
            }
            let timeout = timeoutInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if timeout.isEmpty || timeout == "4000" { timeoutInput.text = "12000" }
        case 2: // Custom command
            if isDefaultName { nameInput.text = "custom-filter" }
            let timeout = timeoutInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if timeout.isEmpty || timeout == "4000" { timeoutInput.text = "12000" }
        case 3: // Custom HTTP
            if isDefaultName { nameInput.text = "http-filter" }
            endpointInput.text = loadedProviderIndex == 3 ? loadedEndpoint : ""
            let timeout = timeoutInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
            if timeout.isEmpty || timeout == "12000" { timeoutInput.text = "4000" }
        default: break
        }
        rebuildForm()
    }

    private func thresholdOrDefault(_ input: TextInput, fallback: String) -> String {
        let trimmed = input.text.trimmingCharacters(in: .whitespacesAndNewlines)
        if providerIndex != 0 && trimmed.isEmpty { return fallback }
        return input.text
    }

    func collectFormJson() -> String {
        let payload: [String: Any] = [
            "provider_code": providerIndex,
            "default_policy_code": policyIndex,
            "name": nameInput.text,
            "endpoint": endpointInput.text,
            "model": modelInput.text,
            "api_key_ref": apiKeyRefInput.text,
            "api_key_stored": apiKeyStored,
            "command_line": commandInput.text,
            "timeout_ms_text": timeoutInput.text,
            "block_deny_text": thresholdOrDefault(blockThresholdInput, fallback: "0.75"),
            "injection_deny_text": thresholdOrDefault(injectionThresholdInput, fallback: "0.70"),
            "reason_mismatch_deny_text": thresholdOrDefault(mismatchThresholdInput, fallback: "0.20"),
            "prompt": promptArea.text,
            "hosts_text": hostsArea.text,
            "openers_enabled": openersEnabled,
            "rex_status": rexStatusRow.text,
            "openers_json": openersArea.text,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let string = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return string
    }

    private func updateApiKeyStatusBadge() {
        let keyRef = apiKeyRefInput.text.trimmingCharacters(in: .whitespacesAndNewlines)
        let usingEnv = keyRef.hasPrefix("env:")
        if apiKeyStored {
            apiKeyInput.setPlaceholder("Leave blank to keep saved key")
            apiKeyFieldBlock?.updateBadge(
                usingEnv ? "Using \(keyRef)" : "Saved in login Keychain",
                color: Palette.good
            )
        } else {
            apiKeyInput.setPlaceholder("Paste API key (stored in macOS Keychain)")
            apiKeyFieldBlock?.updateBadge(
                usingEnv ? "Environment variable not set" : "Not saved yet",
                color: Palette.muted
            )
        }
    }

    private func makeApiKeyBlock() -> LabeledField {
        let block = LabeledField(
            "API key",
            badge: apiKeyStored ? "Saved in login Keychain" : "Not saved yet",
            badgeColor: apiKeyStored ? Palette.good : Palette.muted,
            hint: "Stored in your macOS login Keychain — never written to JSON.",
            control: apiKeyInput
        )
        apiKeyFieldBlock = block
        updateApiKeyStatusBadge()
        return block
    }

    private func findByIdentifier(_ id: NSUserInterfaceItemIdentifier, in view: NSView?) -> NSView? {
        guard let view = view else { return nil }
        if view.identifier == id { return view }
        for child in view.subviews {
            if let found = findByIdentifier(id, in: child) { return found }
        }
        return nil
    }

    func rebuildForm() {
        let focusedId = (window?.firstResponder as? NSView)?.identifier
        let savedScrollY = scrollPane?.contentView.bounds.minY ?? 0
        scrollPane?.removeFromSuperview()
        scrollPane = nil
        apiKeyFieldBlock = nil
        let persistentControls: [NSView] = [
            nameInput, endpointInput, modelInput, apiKeyInput, apiKeyRefInput,
            commandInput, timeoutInput, blockThresholdInput, injectionThresholdInput,
            mismatchThresholdInput, promptArea, hostsArea, openersArea, rexStatusRow,
        ]
        persistentControls.forEach { $0.removeFromSuperview() }

        let column = Column()
        column.insets = NSEdgeInsets(top: 18, left: 24, bottom: 24, right: 24)

        // Section 1: Safety filter
        column.add(Heading("Safety filter", symbol: "shield", size: 15))
        column.add(Label("Runs before or alongside your approval prompt to warn on risky commands or auto-deny unsafe agent calls.",
                         .systemFont(ofSize: 12), Palette.muted, wraps: true), gap: 6)

        let providerPopup = Popup("Provider", Self.providerTitles, selected: providerIndex) { [weak self] picked in
            self?.selectProvider(picked)
        }
        providerPopup.identifier = .init("safety-filter-provider")
        column.add(SettingRow(label: "Provider",
                              help: "Choose the service or local command that reviews incoming requests.",
                              control: providerPopup), gap: 6)

        column.add(Rule())

        let policyPopup = Popup("Default policy", Self.policyTitles, selected: policyIndex) { [weak self] picked in
            self?.policyIndex = picked
        }
        policyPopup.identifier = .init("safety-filter-policy")
        column.add(SettingRow(label: "Default policy",
                              help: "Applied to every host unless overridden below.",
                              control: policyPopup))

        column.add(Rule())

        // Provider-specific primary fields (progressive disclosure)
        switch providerIndex {
        case 0: // Jev (System One API)
            column.add(makeApiKeyBlock(), gap: 14)
            column.add(ResponsiveRow([
                LabeledField("Model", control: modelInput),
                LabeledField("Endpoint", control: endpointInput),
            ]), gap: 14)

            let toggle = DisclosureToggle("Advanced (thresholds, timeout, key ref)", expanded: advancedExpanded) { [weak self] in
                guard let self = self else { return }
                self.advancedExpanded.toggle()
                self.rebuildForm()
            }
            toggle.identifier = .init("safety-filter-advanced")
            column.add(toggle, gap: 14)
            if advancedExpanded {
                column.add(ResponsiveRow([
                    LabeledField("Display name", control: nameInput),
                    LabeledField("Timeout (ms)", control: timeoutInput),
                ]), gap: 10)
                column.add(LabeledField("API key reference",
                                        hint: "Use keychain:<account> or env:<VAR>.",
                                        control: apiKeyRefInput), gap: 12)
                column.add(ResponsiveRow([
                    LabeledField("Block deny", control: blockThresholdInput),
                    LabeledField("Injection deny", control: injectionThresholdInput),
                    LabeledField("Reason mismatch", control: mismatchThresholdInput),
                ], minWidth: 380), gap: 12)
            }

        case 1: // Claude CLI
            column.add(ResponsiveRow([
                LabeledField("Model", control: modelInput),
                LabeledField("Command", control: commandInput),
            ]), gap: 14)
            column.add(LabeledField("Review prompt",
                                    hint: "Passed to claude -p with tools disabled and JSON verdict schema.",
                                    control: promptArea), gap: 14)

            let toggle = DisclosureToggle("Advanced (name, timeout, API key)", expanded: advancedExpanded) { [weak self] in
                guard let self = self else { return }
                self.advancedExpanded.toggle()
                self.rebuildForm()
            }
            toggle.identifier = .init("safety-filter-advanced")
            column.add(toggle, gap: 14)
            if advancedExpanded {
                column.add(ResponsiveRow([
                    LabeledField("Display name", control: nameInput),
                    LabeledField("Timeout (ms)", control: timeoutInput),
                ]), gap: 10)
                column.add(makeApiKeyBlock(), gap: 12)
                column.add(LabeledField("API key reference",
                                        hint: "Optional override; leave blank to use your existing Claude CLI login.",
                                        control: apiKeyRefInput), gap: 12)
            }

        case 2: // Custom command
            column.add(LabeledField("Command",
                                    hint: "Executable and optional arguments (no shell; request JSON on stdin).",
                                    control: commandInput), gap: 14)
            column.add(ResponsiveRow([
                LabeledField("Display name", control: nameInput),
                LabeledField("Timeout (ms)", control: timeoutInput),
            ]), gap: 14)

            let toggle = DisclosureToggle("Advanced (optional API key)", expanded: advancedExpanded) { [weak self] in
                guard let self = self else { return }
                self.advancedExpanded.toggle()
                self.rebuildForm()
            }
            toggle.identifier = .init("safety-filter-advanced")
            column.add(toggle, gap: 14)
            if advancedExpanded {
                column.add(makeApiKeyBlock(), gap: 10)
                column.add(LabeledField("API key reference",
                                        hint: "Optional keychain:<account> or env:<VAR> passed to the adapter.",
                                        control: apiKeyRefInput), gap: 12)
            }

        default: // Custom HTTP
            column.add(LabeledField("HTTP endpoint",
                                    hint: "HTTPS required outside loopback (POST canonical request JSON).",
                                    control: endpointInput), gap: 14)
            column.add(makeApiKeyBlock(), gap: 14)

            let toggle = DisclosureToggle("Advanced (name, timeout, key ref)", expanded: advancedExpanded) { [weak self] in
                guard let self = self else { return }
                self.advancedExpanded.toggle()
                self.rebuildForm()
            }
            toggle.identifier = .init("safety-filter-advanced")
            column.add(toggle, gap: 14)
            if advancedExpanded {
                column.add(ResponsiveRow([
                    LabeledField("Display name", control: nameInput),
                    LabeledField("Timeout (ms)", control: timeoutInput),
                ]), gap: 10)
                column.add(LabeledField("API key reference",
                                        hint: "Use keychain:<account> or env:<VAR> for Bearer auth.",
                                        control: apiKeyRefInput), gap: 12)
            }
        }

        // Section 2: Per-host overrides
        column.add(Rule(), gap: 20)
        column.add(Heading("Per-host overrides", symbol: "display", size: 15), gap: 18)
        column.add(LabeledField("Host policies and opener aliases",
                                hint: "One per line: host = default | off | annotate | auto_deny [, opener_host]",
                                control: hostsArea), gap: 10)

        // Section 3: Session openers
        column.add(Rule(), gap: 20)
        column.add(Heading("Session openers", symbol: "arrow.up.right.square", size: 15), gap: 18)

        let openersSwitch = Switch(
            "Enable session opener button",
            help: "Adds an Open in Rex button on approval prompts. The requesting host reports its pane ID (unverified).",
            on: openersEnabled
        ) { [weak self] on in
            guard let self = self else { return }
            self.openersEnabled = on
            self.rebuildForm()
        }
        openersSwitch.identifier = .init("safety-filter-openers")
        column.add(SettingRow(
            label: "Enable session opener button",
            help: "Adds an \"Open in Rex ↗\" button on approval prompts. The requesting host reports its pane ID (unverified), and remote hosts require an opener_host mapping above.",
            control: openersSwitch
        ), gap: 4)

        column.add(rexStatusRow, gap: 6)

        let customToggle = DisclosureToggle("Custom openers (JSON)", expanded: customOpenersExpanded) { [weak self] in
            guard let self = self else { return }
            self.customOpenersExpanded.toggle()
            self.rebuildForm()
        }
        customToggle.identifier = .init("safety-filter-custom-openers")
        column.add(customToggle, gap: 12)
        if customOpenersExpanded {
            column.add(LabeledField("Custom opener map",
                                    hint: "JSON object: {\"wezterm\": {\"label\": \"WezTerm\", \"enabled\": true, \"command\": [\"/path\"]}}",
                                    control: openersArea), gap: 10)
        }

        let pane = ScrollPane(column, label: "Safety filter and openers")
        scrollPane = pane
        addSubview(pane, positioned: .below, relativeTo: bottomBar)
        needsLayout = true
        layoutSubtreeIfNeeded()
        if savedScrollY > 0 {
            let maxScroll = max(0, column.frame.height - pane.contentSize.height)
            pane.contentView.scroll(to: NSPoint(x: 0, y: min(savedScrollY, maxScroll)))
            pane.reflectScrolledClipView(pane.contentView)
        }
        window?.recalculateKeyViewLoop()
        if let id = focusedId, let same = findByIdentifier(id, in: self) {
            window?.makeFirstResponder(same)
        }
    }

    private func setBusy(_ busy: Bool) {
        isBusy = busy
        testButton.isEnabled = !busy
        saveButton.isEnabled = !busy
        for field in [nameInput.field, endpointInput.field, modelInput.field, apiKeyInput.field,
                      apiKeyRefInput.field, commandInput.field, timeoutInput.field,
                      blockThresholdInput.field, injectionThresholdInput.field, mismatchThresholdInput.field] {
            field.isEnabled = !busy
        }
        for area in [promptArea.textView, hostsArea.textView, openersArea.textView] {
            area.isEditable = !busy
        }
    }

    static func classifyReply(_ reply: String) -> StatusBanner.Kind {
        if reply.hasPrefix("Saved and signed") || reply.hasPrefix("Routine (") { return .good }
        if reply.hasPrefix("Saved configuration (unsigned") || reply.hasPrefix("Caution (") { return .caution }
        return .error
    }

    func runTest() {
        guard !isBusy, let onTest = PreferencesBridge.shared.onTest else { return }
        let onFree = PreferencesBridge.shared.onFree
        let json = collectFormJson()
        let key = apiKeyInput.secret
        setBusy(true)
        statusBanner.show("Running sample filter test…", kind: .info)
        needsLayout = true

        DispatchQueue.global(qos: .userInitiated).async {
            let replyPtr = json.withCString { jsonC in
                key.withCString { keyC in
                    onTest(jsonC, keyC)
                }
            }
            let text: String
            if let ptr = replyPtr {
                text = String(cString: ptr)
                onFree?(ptr)
            } else {
                text = "Test failed."
            }
            DispatchQueue.main.async {
                self.setBusy(false)
                self.statusBanner.show(text, kind: Self.classifyReply(text))
                self.needsLayout = true
                self.layoutSubtreeIfNeeded()
            }
        }
    }

    func runSave() {
        guard !isBusy, let onSave = PreferencesBridge.shared.onSave else { return }
        let onFree = PreferencesBridge.shared.onFree
        let json = collectFormJson()
        let key = apiKeyInput.secret
        setBusy(true)
        statusBanner.show("Waiting for Touch ID to sign settings…", kind: .info)
        needsLayout = true

        DispatchQueue.global(qos: .userInitiated).async {
            let replyPtr = json.withCString { jsonC in
                key.withCString { keyC in
                    onSave(jsonC, keyC)
                }
            }
            let text: String
            if let ptr = replyPtr {
                text = String(cString: ptr)
                onFree?(ptr)
            } else {
                text = "Save failed."
            }
            DispatchQueue.main.async {
                self.setBusy(false)
                let kind = Self.classifyReply(text)
                let saved = text.hasPrefix("Saved")
                self.statusBanner.show(text, kind: kind)
                if saved {
                    if !key.isEmpty && self.apiKeyInput.secret == key {
                        self.apiKeyInput.clearSecret()
                    }
                    // Reload from host so auto-created `keychain:` references
                    // and Keychain status sync immediately into the form.
                    self.reloadFromHost(preservingStatus: true)
                    if !key.isEmpty && !self.apiKeyStored {
                        self.apiKeyStored = true
                        self.updateApiKeyStatusBadge()
                    }
                }
                self.needsLayout = true
                self.layoutSubtreeIfNeeded()
                self.onSaveFinished?(kind == .good)
            }
        }
    }

    /// Configures deterministic preview states for offscreen design-review renders.
    func applyPreview(_ mode: Int32) {
        switch mode {
        case 1: // Jev default view
            providerIndex = 0
            policyIndex = 2
            nameInput.text = "jev"
            endpointInput.text = Self.defaultJevEndpoint
            modelInput.text = "jev-latest"
            apiKeyStored = true
            apiKeyRefInput.text = Self.defaultJevKeyRef
            loadedApiKeyRef = Self.defaultJevKeyRef
            timeoutInput.text = "4000"
            hostsArea.text = "prod-api = auto_deny, prod-api-ssh\nbuild-01 = annotate, build-01"
            openersEnabled = true
            rexStatusRow.update("Built-in Rex opener: detected (/opt/homebrew/bin/rex); remote hosts require an opener_host above")
            openersArea.text = "{}"
            advancedExpanded = false
            customOpenersExpanded = false
            statusBanner.clear()
        case 2: // Jev with advanced expanded + Test sample OK banner
            applyPreview(1)
            advancedExpanded = true
            statusBanner.show("Routine (142 ms): Scoped command consistent with stated intent. Risk: routine (97%), Matches reason: 99%, Injection: 1%.", kind: .good)
        case 3: // Claude CLI provider view
            providerIndex = 1
            policyIndex = 1
            nameInput.text = "claude"
            modelInput.text = "haiku"
            commandInput.text = "claude"
            timeoutInput.text = "12000"
            promptArea.text = "Review the JSON sudo approval request on stdin. Return verdict ok, warn, or deny with a concise summary."
            hostsArea.text = "staging-01 = annotate"
            openersEnabled = true
            rexStatusRow.update("Built-in Rex opener: detected (/opt/homebrew/bin/rex); remote hosts require an opener_host above")
            openersArea.text = "{}"
            advancedExpanded = false
            customOpenersExpanded = false
            statusBanner.clear()
        case 4: // Full-width wrapped error banner
            applyPreview(1)
            apiKeyStored = false
            statusBanner.show("Test failed: Jev API key is not configured (paste a key above and click Save to store it in your login Keychain).", kind: .error)
        default:
            break
        }
        rebuildForm()
    }

    override func layout() {
        super.layout()
        let width = bounds.width
        let height = bounds.height
        var topY: CGFloat = 0

        if let topBar = topBar, let backButton = backButton, let topNote = topNote, let topRule = topRule {
            let barHeight: CGFloat = 44
            topBar.frame = NSRect(x: 0, y: 0, width: width, height: barHeight)
            let backWidth = backButton.naturalSize.width
            backButton.frame = NSRect(x: 10, y: 6, width: min(backWidth, width - 24), height: 32)
            let noteWidth = topNote.naturalWidth
            topNote.isHidden = width < backWidth + noteWidth + 52
            topNote.frame = NSRect(x: width - noteWidth - 20, y: 14, width: noteWidth, height: 16)
            topRule.frame = NSRect(x: 0, y: barHeight, width: width, height: 1)
            topY = barHeight + 1
        }

        let bannerInner = max(width - 40, 1)
        let bannerHeight = statusBanner.fit(bannerInner)
        let bannerGap: CGFloat = bannerHeight > 0 ? 12 : 0
        let bottomHeight: CGFloat = 12 + bannerHeight + bannerGap + 32 + 12

        bottomRule.frame = NSRect(x: 0, y: max(height - bottomHeight - 1, topY), width: width, height: 1)
        bottomBar.frame = NSRect(x: 0, y: max(height - bottomHeight, topY), width: width, height: bottomHeight)

        var y: CGFloat = 12
        if bannerHeight > 0 {
            statusBanner.frame = NSRect(x: 20, y: y, width: bannerInner, height: bannerHeight)
            y += bannerHeight + bannerGap
        } else {
            statusBanner.frame = .zero
        }
        let saveWidth = min(saveButton.naturalSize.width, max(width - 40, 1))
        let testWidth = min(testButton.naturalSize.width, max(width - saveWidth - 50, 1))
        saveButton.frame = NSRect(x: width - 20 - saveWidth, y: y, width: saveWidth, height: 32)
        testButton.frame = NSRect(x: saveButton.frame.minX - 10 - testWidth, y: y, width: testWidth, height: 32)
        let noteAvail = testButton.frame.minX - 32
        bottomNote.isHidden = noteAvail < 160
        bottomNote.frame = NSRect(x: 20, y: y + 8, width: max(noteAvail, 1), height: 16)

        let bodyHeight = max(bottomRule.frame.minY - topY, 1)
        scrollPane?.frame = NSRect(x: 0, y: topY, width: width, height: bodyHeight)
    }

    override func draw(_ dirtyRect: NSRect) {
        Palette.surface.setFill()
        bounds.fill()
    }
}

// MARK: - Standalone Preferences Window (`oshioki-agent preferences`)

private final class PreferencesWindow: NSWindow {
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if isKeyWindow {
            let flags = event.modifierFlags.intersection([.command, .option, .control, .shift])
            if flags == .command, event.charactersIgnoringModifiers?.lowercased() == "w" {
                performClose(nil)
                return true
            }
            if handleEditableShortcut(event, in: self) { return true }
        }
        return super.performKeyEquivalent(with: event)
    }
}

private final class StandaloneRootView: FlippedView {
    let header = Fill(Palette.side)
    let headerRule = Fill(Palette.edge)
    let heading = Label("Safety filter & openers", .systemFont(ofSize: 16, weight: .semibold), Palette.ink)
    let subheading = Label("Oshioki", .systemFont(ofSize: 12, weight: .medium), Palette.muted)
    let editor = SafetyFilterView(showsBackButton: false)

    init() {
        super.init(frame: .zero)
        for view in [header, headerRule, heading, subheading, editor] { addSubview(view) }
    }
    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        let width = bounds.width
        let height = bounds.height
        let headerHeight: CGFloat = 52
        header.frame = NSRect(x: 0, y: 0, width: width, height: headerHeight)
        headerRule.frame = NSRect(x: 0, y: headerHeight, width: width, height: 1)
        heading.frame = NSRect(x: 84, y: 15, width: max(width - 170, 1), height: 22)
        let subWidth = subheading.naturalWidth
        subheading.frame = NSRect(x: width - subWidth - 20, y: 18, width: subWidth, height: 16)
        editor.frame = NSRect(x: 0, y: headerHeight + 1, width: width, height: max(height - headerHeight - 1, 1))
    }

    override func draw(_ dirtyRect: NSRect) {
        Palette.surface.setFill()
        bounds.fill()
    }
}

@MainActor final class PreferencesWindowController: NSObject, NSWindowDelegate {
    static let shared = PreferencesWindowController()

    private var window: PreferencesWindow?
    private var root: StandaloneRootView?
    private var stopAppOnClose = false
    private var observingSession = false

    private func observeSessionIfNeeded() {
        guard !observingSession else { return }
        observingSession = true
        let workspace = NSWorkspace.shared.notificationCenter
        workspace.addObserver(self, selector: #selector(clearUnsavedSecrets(_:)),
                              name: NSWorkspace.willSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(clearUnsavedSecrets(_:)),
                              name: NSWorkspace.screensDidSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(clearUnsavedSecrets(_:)),
                              name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
        DistributedNotificationCenter.default().addObserver(self, selector: #selector(clearUnsavedSecrets(_:)),
            name: Notification.Name("com.apple.screenIsLocked"), object: nil)
    }

    @objc private func clearUnsavedSecrets(_ notice: Notification) {
        root?.editor.clearSecrets()
    }

    func show(stopOnClose: Bool) {
        stopAppOnClose = stopOnClose
        observeSessionIfNeeded()
        if window == nil {
            let rootView = StandaloneRootView()
            let win = PreferencesWindow(
                contentRect: NSRect(x: 0, y: 0, width: 680, height: 680),
                styleMask: [.titled, .closable, .resizable, .fullSizeContentView],
                backing: .buffered, defer: false
            )
            win.title = "Oshioki — Safety Filter & Openers"
            win.titleVisibility = .hidden
            win.titlebarAppearsTransparent = true
            win.backgroundColor = Palette.surface
            win.contentMinSize = NSSize(width: 460, height: 420)
            win.isReleasedWhenClosed = false
            win.isRestorable = false
            win.sharingType = .none
            win.delegate = self
            win.contentView = rootView
            rootView.editor.onSaveFinished = { [weak win] touched in
                guard touched, let win = win, win.isVisible else { return }
                NSApp.activate(ignoringOtherApps: true)
                win.makeKeyAndOrderFront(nil)
            }
            window = win
            root = rootView
        }
        root?.editor.reloadFromHost()
        window?.center()
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        root?.editor.clearSecrets()
        if stopAppOnClose {
            NSApp.stop(nil)
            NSApp.postEvent(NSEvent.otherEvent(
                with: .applicationDefined, location: .zero, modifierFlags: [],
                timestamp: 0, windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0
            )!, atStart: false)
        }
    }
}
