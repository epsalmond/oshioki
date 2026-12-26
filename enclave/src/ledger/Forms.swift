import AppKit

/// A view that lays itself out for a width and says how tall it became.
protocol Block: NSView {
    func fit(_ width: CGFloat) -> CGFloat
}

extension Label: Block {
    func fit(_ width: CGFloat) -> CGFloat { height(width) }
}

/// Blocks stacked from the top.
class Column: FlippedView, Block {
    private var items: [(view: NSView & Block, gap: CGFloat)] = []
    var insets = NSEdgeInsetsZero

    func add(_ view: NSView & Block, gap: CGFloat = 0) {
        items.append((view, gap))
        addSubview(view)
    }

    func fit(_ width: CGFloat) -> CGFloat {
        let inner = max(width - insets.left - insets.right, 1)
        var y = insets.top
        for (view, gap) in items {
            y += gap
            let height = view.fit(inner)
            view.frame = NSRect(x: insets.left, y: y, width: inner, height: height)
            y += height
        }
        return y + insets.bottom
    }
}

final class Rule: FlippedView, Block {
    override func draw(_ dirtyRect: NSRect) {
        Palette.edge.setFill()
        NSRect(x: 0, y: 0, width: bounds.width, height: 1).fill()
    }
    func fit(_ width: CGFloat) -> CGFloat { 1 }
}

/// The approval window's label and value row.
final class FieldRow: FlippedView, Block {
    private let icon: Icon?
    private let caption: Label
    private let content: Label
    private let note: Label?

    init(_ row: Row) {
        icon = row.symbol.map { Icon($0, 13, Palette.muted) }
        caption = Label(row.label, .systemFont(ofSize: 13), Palette.muted, wraps: true)
        content = Label(row.value, .systemFont(ofSize: 13), Palette.ink, wraps: true)
        note = row.note.map { Label($0, .systemFont(ofSize: 12), Palette.amber, wraps: true) }
        super.init(frame: .zero)
        [icon, caption, content, note].compactMap { $0 }.forEach(addSubview)
        // One stop for VoiceOver, which reads the label with its value.
        for child in [caption, content, note].compactMap({ $0 }) { child.setAccessibilityElement(false) }
        setAccessibilityElement(true)
        setAccessibilityRole(.staticText)
        let parts = [row.value, row.note].compactMap { $0 }.joined(separator: ", ")
        setAccessibilityValue(row.label.isEmpty ? parts : "\(row.label): \(parts)")
    }
    required init?(coder: NSCoder) { nil }

    func fit(_ width: CGFloat) -> CGFloat {
        icon?.frame = NSRect(x: 0, y: 5, width: 18, height: 18)
        let labelX: CGFloat = icon == nil ? 0 : 25
        let valueX: CGFloat = caption.stringValue.isEmpty ? labelX : min(164, width * 0.42)
        let labelWidth = max(valueX - labelX - 8, 1)
        let labelHeight = caption.height(labelWidth)
        caption.frame = NSRect(x: labelX, y: 6, width: labelWidth, height: labelHeight)
        let valueWidth = max(width - valueX, 1)
        let valueHeight = content.height(valueWidth)
        content.frame = NSRect(x: valueX, y: 6, width: valueWidth, height: valueHeight)
        var bottom = 6 + max(labelHeight, valueHeight)
        if let note = note {
            let height = note.height(valueWidth)
            note.frame = NSRect(x: valueX, y: bottom + 1, width: valueWidth, height: height)
            bottom += height + 1
        }
        return bottom + 6
    }
}

/// The approval window's command box, without its scrolling gate.
final class CommandBox: FlippedView, Block {
    private let command: Label

    init(_ value: String, label: String) {
        command = Label(value, .monospacedSystemFont(ofSize: 13, weight: .regular), Palette.ink, wraps: true)
        super.init(frame: .zero)
        command.setAccessibilityLabel(label)
        addSubview(command)
    }
    required init?(coder: NSCoder) { nil }

    func fit(_ width: CGFloat) -> CGFloat {
        let height = command.height(width - 56)
        command.frame = NSRect(x: 42, y: 13, width: width - 56, height: height)
        return max(height, 16) + 26
    }

    override func draw(_ dirtyRect: NSRect) {
        roundedBox(bounds, 11, fill: Palette.inset, stroke: Palette.edge)
        let prompt = NSBezierPath()
        prompt.move(to: NSPoint(x: 16, y: 16))
        prompt.line(to: NSPoint(x: 21, y: 21))
        prompt.line(to: NSPoint(x: 16, y: 26))
        prompt.move(to: NSPoint(x: 23, y: 26))
        prompt.line(to: NSPoint(x: 29, y: 26))
        prompt.lineWidth = 1.45
        prompt.lineCapStyle = .round
        prompt.lineJoinStyle = .round
        Palette.muted.setStroke()
        prompt.stroke()
    }
}

final class Notice: FlippedView, Block {
    private let icon = Icon("exclamationmark.triangle", 13, Palette.amber, .medium)
    private let message: Label

    init(_ value: String) {
        message = Label(value, .systemFont(ofSize: 12, weight: .medium), Palette.amber, wraps: true)
        super.init(frame: .zero)
        addSubview(icon)
        addSubview(message)
    }
    required init?(coder: NSCoder) { nil }

    func fit(_ width: CGFloat) -> CGFloat {
        let height = message.height(width - 24)
        icon.frame = NSRect(x: 0, y: 0, width: 16, height: 16)
        message.frame = NSRect(x: 24, y: 0, width: width - 24, height: height)
        return max(height, 16)
    }
}

/// A symbol and text beside each other, for a heading.
final class Heading: FlippedView, Block {
    private let icon: Icon
    private let label: Label

    init(_ value: String, symbol: String, color: NSColor = Palette.ink, size: CGFloat = 13) {
        icon = Icon(symbol, size, color, .medium)
        label = Label(value, .systemFont(ofSize: size, weight: .semibold), color, wraps: true)
        super.init(frame: .zero)
        addSubview(icon)
        addSubview(label)
    }
    required init?(coder: NSCoder) { nil }

    func fit(_ width: CGFloat) -> CGFloat {
        let height = label.height(width - 26)
        icon.frame = NSRect(x: 0, y: (min(height, 20) - 18) / 2, width: 18, height: 18)
        label.frame = NSRect(x: 26, y: 0, width: width - 26, height: height)
        return max(height, 18)
    }
}

/// Buttons in a row, trailing when they answer a question.
final class ButtonRow: FlippedView, Block {
    private let buttons: [Button]
    private let trailing: Bool

    init(_ buttons: [Button], trailing: Bool = false) {
        self.buttons = buttons
        self.trailing = trailing
        super.init(frame: .zero)
        buttons.forEach(addSubview)
    }
    required init?(coder: NSCoder) { nil }

    func fit(_ width: CGFloat) -> CGFloat {
        let widths = buttons.map { min($0.naturalSize.width, width) }
        var x = trailing ? max(0, width - widths.reduce(0, +) - 10 * CGFloat(buttons.count - 1)) : 0
        for (button, wide) in zip(buttons, widths) {
            button.frame = NSRect(x: x, y: 0, width: wide, height: 32)
            x += wide + 10
        }
        return 32
    }
}

/// A question that must be answered on its own. It is part of the window, not
/// a sheet or alert, so it can never hold the keyboard against an approval.
final class ConfirmationBox: Column {
    let cancel: Button

    init(_ confirmation: Confirmation, cancel title: String, onCancel: @escaping () -> Void,
         onConfirm: @escaping () -> Void) {
        cancel = Button(title, onCancel)
        super.init(frame: .zero)
        insets = NSEdgeInsets(top: 16, left: 18, bottom: 16, right: 18)
        add(Heading(confirmation.title, symbol: "exclamationmark.triangle", size: 14))
        add(Label(confirmation.message, .systemFont(ofSize: 13), Palette.muted, wraps: true), gap: 6)
        add(ButtonRow([cancel, Button(confirmation.confirm, kind: .danger, onConfirm)], trailing: true), gap: 14)
        setAccessibilityElement(true)
        setAccessibilityRole(.group)
        setAccessibilityLabel(confirmation.title)
    }
    required init?(coder: NSCoder) { nil }

    override func draw(_ dirtyRect: NSRect) {
        roundedBox(bounds, 11, fill: Palette.inset, stroke: Palette.control)
    }
}

/// A setting's name and explanation beside its control.
final class SettingRow: FlippedView, Block {
    private let label: Label
    private let help: Label
    private let control: NSView

    init(label value: String, help explanation: String, control: NSView) {
        label = Label(value, .systemFont(ofSize: 13, weight: .semibold), Palette.ink, wraps: true)
        help = Label(explanation, .systemFont(ofSize: 12), Palette.muted, wraps: true)
        self.control = control
        super.init(frame: .zero)
        [label, help, control].forEach(addSubview)
    }
    required init?(coder: NSCoder) { nil }

    func fit(_ width: CGFloat) -> CGFloat {
        let size: NSSize
        if let button = control as? Button {
            size = button.naturalSize
        } else if control is Switch {
            size = NSSize(width: 38, height: 22)
        } else {
            size = NSSize(width: 104, height: 26)
        }
        let copy = max(width - size.width - 24, 1)
        let labelHeight = label.height(copy)
        let helpHeight = help.height(copy)
        label.frame = NSRect(x: 0, y: 14, width: copy, height: labelHeight)
        help.frame = NSRect(x: 0, y: 14 + labelHeight + 3, width: copy, height: helpHeight)
        control.frame = NSRect(x: width - size.width, y: 14, width: size.width, height: size.height)
        return 14 + max(labelHeight + 3 + helpHeight, size.height) + 14
    }
}

/// Scrolls a column and can be scrolled from the keyboard.
final class ScrollPane: NSScrollView {
    private let column: Column
    private let maximumWidth: CGFloat

    init(_ column: Column, label: String, maximumWidth: CGFloat = .greatestFiniteMagnitude) {
        self.column = column
        self.maximumWidth = maximumWidth
        super.init(frame: .zero)
        drawsBackground = false
        hasVerticalScroller = true
        autohidesScrollers = true
        borderType = .noBorder
        focusRingType = .none
        documentView = column
        setAccessibilityLabel(label)
    }
    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        let width = contentSize.width
        let height = column.fit(min(width, maximumWidth))
        column.frame = NSRect(x: 0, y: 0, width: width, height: max(height, contentSize.height))
    }

    override var acceptsFirstResponder: Bool { true }
    // NSScrollView passes the keyboard to its document, which here has no use
    // for it.
    override func becomeFirstResponder() -> Bool {
        focusRingType = (window as? LedgerWindow)?.isNavigatingByKeyboard == true ? .exterior : .none
        return true
    }
    override var canBecomeKeyView: Bool { !isHiddenOrHasHiddenAncestor }
    override func drawFocusRingMask() { focusRingMaskBounds.fill() }
    override var focusRingMaskBounds: NSRect {
        // AppKit extends the exterior ring beyond its mask. Leave room for it
        // inside the viewport, including when the pane meets the window edge.
        let inset: CGFloat = 6
        guard bounds.width > 2 * inset, bounds.height > 2 * inset else { return .zero }
        return bounds.insetBy(dx: inset, dy: inset)
    }

    override func keyDown(with event: NSEvent) {
        let page = contentSize.height - 40
        let top = contentView.bounds.minY
        switch event.specialKey {
        case .upArrow?: scroll(to: top - 40)
        case .downArrow?: scroll(to: top + 40)
        case .pageUp?: scroll(to: top - page)
        case .pageDown?: scroll(to: top + page)
        case .home?: scroll(to: 0)
        case .end?: scroll(to: .greatestFiniteMagnitude)
        default:
            if event.charactersIgnoringModifiers == " " {
                scroll(to: event.modifierFlags.contains(.shift) ? top - page : top + page)
            } else {
                super.keyDown(with: event)
            }
        }
    }

    private func scroll(to y: CGFloat) {
        let limit = max(0, column.frame.height - contentSize.height)
        contentView.scroll(to: NSPoint(x: 0, y: min(max(0, y), limit)))
        reflectScrolledClipView(contentView)
    }
}

/// A centered symbol, message and buttons.
final class MessageView: FlippedView {
    private let icon: NSView
    private let title: Label
    private let message: Label
    private let actions: ButtonRow
    private let buttons: [Button]

    init(_ copy: Message, symbol: String, busy: Bool = false, buttons: [Button] = []) {
        if busy {
            let spinner = NSProgressIndicator()
            spinner.style = .spinning
            spinner.isIndeterminate = true
            spinner.startAnimation(nil)
            spinner.setAccessibilityElement(false)
            icon = spinner
        } else {
            icon = Icon(symbol, 30, Palette.muted, .light)
        }
        title = Label(copy.title, .systemFont(ofSize: 19, weight: .semibold), Palette.ink, wraps: true)
        message = Label(copy.message, .systemFont(ofSize: 13), Palette.muted, wraps: true)
        title.alignment = .center
        message.alignment = .center
        self.buttons = buttons
        actions = ButtonRow(buttons)
        super.init(frame: .zero)
        [icon, title, message, actions].forEach(addSubview)
    }
    required init?(coder: NSCoder) { nil }

    var firstButton: Button? { buttons.first }

    override func layout() {
        super.layout()
        let width = max(min(bounds.width - 48, 440), 1)
        let x = (bounds.width - width) / 2
        let titleHeight = title.height(width)
        let messageHeight = message.height(width)
        let buttonsWidth = buttons.map(\.naturalSize.width).reduce(0, +) + 10 * CGFloat(max(buttons.count - 1, 0))
        let total = 44 + 14 + titleHeight + 6 + messageHeight + (buttons.isEmpty ? 0 : 20 + 32)
        var y = max(16, (bounds.height - total) * 0.42)
        icon.frame = NSRect(x: (bounds.width - 44) / 2, y: y, width: 44, height: 44)
        if icon is NSProgressIndicator { icon.frame = icon.frame.insetBy(dx: 6, dy: 6) }
        y += 58
        title.frame = NSRect(x: x, y: y, width: width, height: titleHeight)
        y += titleHeight + 6
        message.frame = NSRect(x: x, y: y, width: width, height: messageHeight)
        y += messageHeight + 20
        let shown = min(buttonsWidth, bounds.width - 32)
        actions.frame = NSRect(x: (bounds.width - shown) / 2, y: y, width: shown, height: 32)
        _ = actions.fit(shown)
    }
}
