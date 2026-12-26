import AppKit

/// Shared by the Ledger cover and the terminal's panel.
final class HistoryTouchView: FlippedView {
    let heading = Label("Touch ID to open Oshioki", .systemFont(ofSize: 17, weight: .semibold), Palette.ink)
    let detail: Label
    let cancel: Button
    let sensorSlot = FlippedView()
    private let logo = NSImageView()
    private let terminal: Bool
    var stopSensor: (() -> Void)?

    init(logo: NSImage? = nil, terminal: Bool = false, preview: Bool = false,
         cancelTitle: String = "Cancel", cancel: @escaping () -> Void) {
        self.terminal = terminal
        detail = Label(terminal ? "Requested by oshioki-agent ui in a terminal.\nThis approves nothing."
                       : "This opens this Mac’s history and approves nothing.",
                       .systemFont(ofSize: 13), Palette.muted, wraps: true)
        self.cancel = Button(cancelTitle, cancel)
        super.init(frame: .zero)
        heading.alignment = .center
        detail.alignment = .center
        self.logo.image = logo
        self.logo.imageScaling = .scaleProportionallyUpOrDown
        self.logo.setAccessibilityElement(false)
        if terminal { addSubview(self.logo) }
        for view in [heading, detail, sensorSlot, self.cancel] { addSubview(view) }
        if preview { attach(Icon("touchid", 35, Palette.muted)) }
    }
    required init?(coder: NSCoder) { nil }

    func attach(_ sensor: NSView) {
        sensor.setAccessibilityRole(.image)
        sensor.setAccessibilityElement(true)
        sensor.setAccessibilityLabel("\(heading.stringValue). \(detail.stringValue.replacingOccurrences(of: "\n", with: " "))")
        sensorSlot.addSubview(sensor)
        needsLayout = true
    }

    func detach(_ sensor: NSView) {
        stopSensor = nil
        if terminal { cancel.onPress = {} }
        sensor.removeFromSuperview()
    }

    override func draw(_ dirtyRect: NSRect) {
        if terminal { roundedBox(bounds, 14, fill: Palette.surface, stroke: Palette.edge) }
    }

    override func layout() {
        super.layout()
        let width = min(bounds.width - 32, 370)
        let x = (bounds.width - width) / 2
        let detailHeight = detail.height(width)
        let size = sensorSlot.subviews.first?.fittingSize ?? .zero
        let sensorWidth = max(size.width, 46)
        let sensorHeight = max(size.height, 46)
        let total = (terminal ? 47 : 0) + 24 + 6 + detailHeight + 16 + sensorHeight + 16 + 32
        var y = max(12, (bounds.height - total) / 2)
        if terminal {
            logo.frame = NSRect(x: (bounds.width - 34) / 2, y: y, width: 34, height: 34)
            y += 47
        }
        heading.frame = NSRect(x: x, y: y, width: width, height: 24)
        y += 30
        detail.frame = NSRect(x: x, y: y, width: width, height: detailHeight)
        y += detailHeight + 16
        sensorSlot.frame = NSRect(x: (bounds.width - sensorWidth) / 2, y: y, width: sensorWidth, height: sensorHeight)
        sensorSlot.subviews.first?.frame = sensorSlot.bounds
        y += sensorHeight + 16
        let buttonWidth = cancel.naturalSize.width
        cancel.frame = NSRect(x: (bounds.width - buttonWidth) / 2, y: y, width: buttonWidth, height: 32)
    }
}

/// Holds the keyboard while its sensor is live, without activating Oshioki.
final class HistoryTouchPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    /// Esc and Ctrl-C stop the touch. Anything else typed here was meant for
    /// the terminal, so it does nothing.
    override func sendEvent(_ event: NSEvent) {
        guard event.type == .keyDown else { return super.sendEvent(event) }
        let interrupt = event.modifierFlags.contains(.control) && event.charactersIgnoringModifiers == "c"
        if event.keyCode == 53 || interrupt { (contentView as? HistoryTouchView)?.cancel.onPress() }
    }

    init(screen: NSScreen, logo: NSImage?, sensor: NSView, cancel: @escaping () -> Void) {
        let area = screen.visibleFrame
        let size = NSSize(width: 396, height: 242)
        super.init(contentRect: NSRect(x: area.midX - size.width / 2, y: area.midY - size.height / 2,
                                      width: size.width, height: size.height),
                   styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        title = "Touch ID to open Oshioki"
        level = .statusBar
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        animationBehavior = .none
        isExcludedFromWindowsMenu = true
        let view = HistoryTouchView(logo: logo, terminal: true, cancel: cancel)
        contentView = view
        view.attach(sensor)
        view.layoutSubtreeIfNeeded()
    }
}

@_cdecl("oshioki_history_host")
@MainActor func historyHost(_ rawSensor: UnsafeMutableRawPointer, _ rawScreen: UnsafeMutableRawPointer?,
                            _ bytes: UnsafePointer<UInt8>, _ count: Int, _ cancel: @escaping OshiokiHistoryCancel,
                            _ state: UnsafeMutableRawPointer) -> UnsafeMutableRawPointer? {
    let sensor = Unmanaged<NSView>.fromOpaque(rawSensor).takeUnretainedValue()
    let stop = { cancel(state) }
    if let rawScreen = rawScreen {
        let screen = Unmanaged<NSScreen>.fromOpaque(rawScreen).takeUnretainedValue()
        guard screen.visibleFrame.width >= 396, screen.visibleFrame.height >= 242 else { return nil }
        let panel = HistoryTouchPanel(screen: screen, logo: NSImage(data: Data(bytes: bytes, count: count)),
                                      sensor: sensor, cancel: stop)
        return Unmanaged.passRetained(panel).toOpaque()
    }
    guard let ledger = LedgerController.shared, ledger.attachHistorySensor(sensor, cancel: stop) else { return nil }
    return Unmanaged.passRetained(ledger.window).toOpaque()
}

@_cdecl("oshioki_history_detach")
@MainActor func historyDetach(_ rawSensor: UnsafeMutableRawPointer) {
    let sensor = Unmanaged<NSView>.fromOpaque(rawSensor).takeUnretainedValue()
    if let touch = sensor.superview?.superview as? HistoryTouchView {
        touch.detach(sensor)
    } else {
        sensor.removeFromSuperview()
    }
}

#if OSHIOKI_PROTOTYPE
@MainActor private var terminalTouchPreview: HistoryTouchPanel?

@_cdecl("oshioki_ledger_preview_history_touch")
@MainActor func previewHistoryTouch(_ terminal: Bool, _ bytes: UnsafePointer<UInt8>, _ count: Int) {
    if !terminal {
        LedgerController.shared?.previewsHistoryTouch = true
        return
    }
    guard let screen = NSScreen.main else { return }
    terminalTouchPreview?.close()
    let sensor = Icon("touchid", 35, Palette.muted)
    let panel = HistoryTouchPanel(screen: screen, logo: NSImage(data: Data(bytes: bytes, count: count)), sensor: sensor) {
        terminalTouchPreview?.close()
        terminalTouchPreview = nil
    }
    terminalTouchPreview = panel
    panel.orderFrontRegardless()
}
#endif
