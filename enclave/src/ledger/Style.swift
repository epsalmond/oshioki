import AppKit

// Colors, type and small controls that match the approval window, whose own
// copies are private to approval_window.m. The countdown ring, fingerprint and
// circuit traces are left out on purpose: they mean a live approval.

func tone(_ light: UInt32, _ dark: UInt32) -> NSColor {
    NSColor(name: nil) { appearance in
        let hex = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
        return NSColor(srgbRed: CGFloat((hex >> 16) & 255) / 255, green: CGFloat((hex >> 8) & 255) / 255,
                       blue: CGFloat(hex & 255) / 255, alpha: 1)
    }
}

enum Palette {
    static let surface = tone(0xfcfcfd, 0x1e2128)
    static let side = tone(0xf1f2f5, 0x181b21)
    static let inset = tone(0xeff0f3, 0x111319)
    static let raised = tone(0xffffff, 0x343841)
    static let pressed = tone(0xe5e7eb, 0x444952)
    static let selected = tone(0xe6e8ed, 0x2c313b)
    static let ink = tone(0x17191f, 0xf6f7f9)
    static let muted = tone(0x595e69, 0xb6bbc7)
    static let edge = tone(0xdcdde2, 0x383d47)
    static let control = tone(0xc7cad1, 0x4b515e)
    static let accent = tone(0xca271c, 0xff594b)
    static let amber = tone(0x855000, 0xffd397)
    static let good = tone(0x1c7a4c, 0x6fd6a3)
}

extension Tone {
    var color: NSColor {
        switch self {
        case .plain: return Palette.muted
        case .good: return Palette.good
        case .alert: return Palette.accent
        case .caution: return Palette.amber
        }
    }
}

func symbolImage(_ name: String, _ size: CGFloat, _ weight: NSFont.Weight = .regular) -> NSImage? {
    NSImage(systemSymbolName: name, accessibilityDescription: nil)?
        .withSymbolConfiguration(.init(pointSize: size, weight: weight))
}

@MainActor func roundedBox(_ bounds: NSRect, _ radius: CGFloat, fill: NSColor?, stroke: NSColor?) {
    let path = NSBezierPath(roundedRect: bounds.insetBy(dx: 0.5, dy: 0.5), xRadius: radius, yRadius: radius)
    if let fill = fill {
        fill.setFill()
        path.fill()
    }
    if let stroke = stroke {
        stroke.setStroke()
        path.stroke()
    }
}

class FlippedView: NSView {
    override var isFlipped: Bool { true }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

final class Fill: FlippedView {
    private let color: NSColor
    init(_ color: NSColor) {
        self.color = color
        super.init(frame: .zero)
        setAccessibilityElement(false)
    }
    required init?(coder: NSCoder) { nil }
    override func draw(_ dirtyRect: NSRect) {
        color.setFill()
        bounds.fill()
    }
}

/// A decorative symbol. The text beside it always says the same thing.
final class Icon: NSImageView {
    init(_ name: String, _ size: CGFloat, _ color: NSColor, _ weight: NSFont.Weight = .regular) {
        super.init(frame: .zero)
        image = symbolImage(name, size, weight)
        contentTintColor = color
        imageScaling = .scaleNone
        setAccessibilityElement(false)
    }
    required init?(coder: NSCoder) { nil }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

/// Text that cannot be selected, copied, dragged, looked up or sent to a
/// service, so nothing private leaves the window through it.
final class Label: NSTextField {
    init(_ value: String, _ font: NSFont, _ color: NSColor, wraps: Bool = false) {
        super.init(frame: .zero)
        isEditable = false
        isSelectable = false
        isBordered = false
        drawsBackground = false
        self.font = font
        textColor = color
        baseWritingDirection = .leftToRight
        allowsExpansionToolTips = false
        usesSingleLineMode = !wraps
        maximumNumberOfLines = wraps ? 0 : 1
        lineBreakMode = wraps ? .byWordWrapping : .byTruncatingTail
        cell?.wraps = wraps
        cell?.isScrollable = false
        stringValue = value
    }
    required init?(coder: NSCoder) { nil }

    func height(_ width: CGFloat) -> CGFloat {
        guard !stringValue.isEmpty, let cell = cell else { return 0 }
        return ceil(cell.cellSize(forBounds: NSRect(x: 0, y: 0, width: max(width, 1), height: 1_000_000)).height)
    }

    var naturalWidth: CGFloat { ceil(cell?.cellSize.width ?? 0) }
}

/// Mouse clicks leave the keyboard where it is; Tab always reaches a control,
/// whatever the system's keyboard navigation setting.
@MainActor private func acceptsKeyboardFocus() -> Bool {
    switch NSApp.currentEvent?.type {
    case .leftMouseDown, .leftMouseUp, .rightMouseDown: return false
    default: return true
    }
}

final class Button: NSButton {
    enum Kind { case normal, primary, danger, plain, tab }

    let kind: Kind
    var onPress: () -> Void
    var onKeyboardPress: (() -> Void)?
    /// Up and down arrows, for a group of tabs.
    var onArrow: ((Int) -> Void)?
    var isCurrent = false {
        didSet {
            setAccessibilityValue(isCurrent ? 1 : 0)
            needsDisplay = true
        }
    }
    private let symbol: String?
    var showsTitle = true { didSet { needsDisplay = true } }

    init(_ title: String, symbol: String? = nil, kind: Kind = .normal, _ onPress: @escaping () -> Void) {
        self.kind = kind
        self.symbol = symbol
        self.onPress = onPress
        super.init(frame: .zero)
        self.title = title
        isBordered = false
        setButtonType(.momentaryChange)
        target = self
        action = #selector(press)
        focusRingType = .exterior
        setAccessibilityLabel(title)
        if kind == .tab { setAccessibilityRole(.radioButton) }
    }
    required init?(coder: NSCoder) { nil }

    var accessibilityPress: (() -> Bool)?

    override func accessibilityPerformPress() -> Bool {
        accessibilityPress?() ?? super.accessibilityPerformPress()
    }

    @objc private func press() { onPress() }

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { isEnabled && acceptsKeyboardFocus() }
    override var canBecomeKeyView: Bool { isEnabled && !isHiddenOrHasHiddenAncestor }
    override var isEnabled: Bool { didSet { needsDisplay = true } }

    override func keyDown(with event: NSEvent) {
        switch event.specialKey {
        case .carriageReturn?, .enter?:
            if let press = onKeyboardPress { press() }
            else { performClick(nil) }
        case .upArrow? where onArrow != nil: onArrow?(-1)
        case .downArrow? where onArrow != nil: onArrow?(1)
        default:
            if event.charactersIgnoringModifiers == " ", let press = onKeyboardPress { press() }
            else { super.keyDown(with: event) }
        }
    }

    private var titleFont: NSFont {
        .systemFont(ofSize: 13, weight: kind == .tab && !isCurrent || kind == .plain ? .regular : .semibold)
    }

    var naturalSize: NSSize {
        let width = (title as NSString).size(withAttributes: [.font: titleFont]).width
        return NSSize(width: ceil(width) + (symbol == nil ? 28 : 48), height: 32)
    }

    override var focusRingMaskBounds: NSRect { bounds }
    override func drawFocusRingMask() { NSBezierPath(roundedRect: bounds, xRadius: 9, yRadius: 9).fill() }

    override func draw(_ dirtyRect: NSRect) {
        var ink = isEnabled ? Palette.ink : Palette.muted
        switch kind {
        case .normal, .danger:
            if kind == .danger { ink = Palette.accent }
            roundedBox(bounds, 9, fill: isHighlighted ? Palette.pressed : (isEnabled ? Palette.raised : nil),
                       stroke: isEnabled ? Palette.control : Palette.edge)
        case .primary:
            roundedBox(bounds, 9, fill: isHighlighted || !isEnabled ? Palette.muted : Palette.ink, stroke: nil)
            ink = Palette.surface
        case .plain:
            if isHighlighted { ink = Palette.muted }
        case .tab:
            if isCurrent || isHighlighted { roundedBox(bounds, 9, fill: Palette.selected, stroke: nil) }
            if !isCurrent { ink = Palette.muted }
        }
        let leading = kind == .tab && showsTitle
        let attributes: [NSAttributedString.Key: Any] = [.font: titleFont, .foregroundColor: ink]
        let label = showsTitle ? title as NSString : ""
        let size = label.size(withAttributes: attributes)
        let image = symbol.flatMap { symbolImage($0, 14, .medium) }
        let gap: CGFloat = image != nil && showsTitle ? 8 : 0
        let imageWidth: CGFloat = image == nil ? 0 : 16
        var x = leading ? 11 : (bounds.width - size.width - gap - imageWidth) / 2
        if let image = image {
            let frame = NSRect(x: x + (16 - image.size.width) / 2, y: (bounds.height - image.size.height) / 2,
                               width: image.size.width, height: image.size.height)
            image.tinted(ink).draw(in: frame, from: .zero, operation: .sourceOver, fraction: 1,
                                   respectFlipped: true, hints: nil)
            x += imageWidth + gap
        }
        label.draw(at: NSPoint(x: x, y: (bounds.height - size.height) / 2), withAttributes: attributes)
    }
}

extension NSImage {
    func tinted(_ color: NSColor) -> NSImage {
        let source = self
        return NSImage(size: size, flipped: false) { bounds in
            source.draw(in: bounds)
            color.set()
            bounds.fill(using: .sourceAtop)
            return true
        }
    }
}

/// An on/off control drawn like the rest of the window. It never flips itself:
/// it asks, and then shows whatever value it is given.
final class Switch: NSButton {
    private let onAsk: (Bool) -> Void
    private let isOn: Bool

    init(_ label: String, help: String, on: Bool, _ onAsk: @escaping (Bool) -> Void) {
        self.onAsk = onAsk
        isOn = on
        super.init(frame: .zero)
        title = ""
        isBordered = false
        setButtonType(.momentaryChange)
        target = self
        action = #selector(press)
        focusRingType = .exterior
        setAccessibilityRole(.checkBox)
        setAccessibilitySubrole(.switch)
        setAccessibilityLabel(label)
        setAccessibilityHelp(help)
        setAccessibilityValue(on ? 1 : 0)
    }
    required init?(coder: NSCoder) { nil }

    @objc private func press() { onAsk(!isOn) }

    override func accessibilityPerformPress() -> Bool {
        guard isEnabled else { return false }
        press()
        return true
    }

    override var acceptsFirstResponder: Bool { acceptsKeyboardFocus() }
    override var canBecomeKeyView: Bool { !isHiddenOrHasHiddenAncestor }
    override var focusRingMaskBounds: NSRect { bounds }
    override func drawFocusRingMask() {
        NSBezierPath(roundedRect: bounds, xRadius: bounds.height / 2, yRadius: bounds.height / 2).fill()
    }

    override func draw(_ dirtyRect: NSRect) {
        let radius = bounds.height / 2
        roundedBox(bounds, radius, fill: isOn ? Palette.good : Palette.inset, stroke: isOn ? nil : Palette.muted)
        let side = bounds.height - 6
        let knob = NSRect(x: isOn ? bounds.width - side - 3 : 3, y: 3, width: side, height: side)
        (isOn ? Palette.surface : Palette.muted).setFill()
        NSBezierPath(ovalIn: knob).fill()
    }
}

final class Popup: NSPopUpButton {
    private let onPick: (Int) -> Void

    init(_ label: String, _ titles: [String], selected: Int, _ onPick: @escaping (Int) -> Void) {
        self.onPick = onPick
        super.init(frame: .zero, pullsDown: false)
        addItems(withTitles: titles)
        if titles.indices.contains(selected) { selectItem(at: selected) }
        font = .systemFont(ofSize: 12)
        target = self
        action = #selector(pick)
        setAccessibilityLabel(label)
    }
    required init?(coder: NSCoder) { nil }

    @objc private func pick() { onPick(indexOfSelectedItem) }

    override var acceptsFirstResponder: Bool { acceptsKeyboardFocus() }
    override var canBecomeKeyView: Bool { !isHiddenOrHasHiddenAncestor }
}
