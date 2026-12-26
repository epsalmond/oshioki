import AppKit

/// Simulates what happens outside the Ledger. It never takes the keyboard, so
/// pressing its buttons does not count as leaving the Ledger window.
@MainActor final class Controls: NSObject, NSWindowDelegate {
    static var shared: Controls?

    private let press: OshiokiPrototypePress
    let panel: NSPanel
    private let status = NSTextField(wrappingLabelWithString: "")
    private var buttons: [NSButton] = []
    private var items: [NSMenuItem] = []

    init(title: String, subtitle: String, buttons specs: [OshiokiPrototypeButton],
         press: @escaping OshiokiPrototypePress) {
        self.press = press
        panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 300, height: 100),
                        styleMask: [.titled, .closable, .utilityWindow, .nonactivatingPanel],
                        backing: .buffered, defer: true)
        super.init()
        panel.title = title
        panel.isReleasedWhenClosed = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.hidesOnDeactivate = false
        panel.isFloatingPanel = true
        panel.isRestorable = false
        panel.delegate = self

        let banner = NSTextField(wrappingLabelWithString: subtitle)
        banner.font = .systemFont(ofSize: 11, weight: .semibold)
        banner.textColor = .black
        banner.backgroundColor = .systemYellow
        banner.drawsBackground = true
        status.font = .systemFont(ofSize: 12)
        status.setAccessibilityLabel("Simulation status")
        var rows: [NSView] = [banner, status]
        // Two buttons to a row, so the panel fits a laptop screen.
        var pair: NSStackView?

        let menu = NSMenu(title: title)
        menu.autoenablesItems = false
        for (index, spec) in specs.enumerated() {
            if let group = spec.group {
                let heading = NSTextField(labelWithString: String(cString: group))
                heading.font = .systemFont(ofSize: 11, weight: .semibold)
                heading.textColor = .secondaryLabelColor
                rows.append(heading)
                pair = nil
                if index > 0 { menu.addItem(.separator()) }
            }
            let label = String(cString: spec.label)
            let key = String(cString: spec.key)
            let button = NSButton(title: "\(label)   ⌃⌘\(key.uppercased())", target: self, action: #selector(clicked))
            button.tag = index
            button.bezelStyle = .rounded
            button.controlSize = .small
            button.font = .systemFont(ofSize: 11)
            button.refusesFirstResponder = true
            if let open = pair {
                open.addArrangedSubview(button)
                pair = nil
            } else {
                let row = NSStackView(views: [button])
                row.spacing = 8
                rows.append(row)
                pair = row
            }
            button.widthAnchor.constraint(equalToConstant: 236).isActive = true
            buttons.append(button)
            let item = NSMenuItem(title: label, action: #selector(chosen), keyEquivalent: key)
            item.keyEquivalentModifierMask = [.control, .command]
            item.target = self
            item.tag = index
            menu.addItem(item)
            items.append(item)
        }
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit Prototype", action: #selector(quit), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
        // The app has no menu bar of its own; this only carries the shortcuts.
        let main = NSMenu()
        let holder = NSMenuItem()
        holder.submenu = menu
        main.addItem(holder)
        NSApp.mainMenu = main

        let stack = NSStackView(views: rows)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 5
        stack.edgeInsets = NSEdgeInsets(top: 10, left: 12, bottom: 12, right: 12)
        stack.translatesAutoresizingMaskIntoConstraints = false
        for (index, row) in rows.enumerated() {
            row.widthAnchor.constraint(equalToConstant: 480).isActive = true
            if index > 0, row is NSStackView == false { stack.setCustomSpacing(10, after: rows[index - 1]) }
        }
        // The status changes length; keep the buttons where they are.
        status.heightAnchor.constraint(equalToConstant: 32).isActive = true
        panel.contentView = stack
        panel.setContentSize(stack.fittingSize)
    }

    func show() {
        if let screen = NSScreen.main?.visibleFrame {
            panel.setFrameTopLeftPoint(NSPoint(x: screen.maxX - panel.frame.width - 16, y: screen.maxY - 16))
        }
        panel.orderFrontRegardless()
    }

    func update(_ message: String, _ enabled: [Bool]) {
        status.stringValue = message
        for (index, isEnabled) in enabled.enumerated() where buttons.indices.contains(index) {
            buttons[index].isEnabled = isEnabled
            items[index].isEnabled = isEnabled
        }
    }

    @objc private func clicked(_ sender: NSButton) { press(Int32(sender.tag)) }
    @objc private func chosen(_ sender: NSMenuItem) { press(Int32(sender.tag)) }
    @objc private func quit() { press(-1) }
    func windowWillClose(_ notification: Notification) { press(-1) }
}

@_cdecl("oshioki_prototype_open")
@MainActor public func openControls(_ title: UnsafePointer<CChar>, _ subtitle: UnsafePointer<CChar>,
                                    _ buttons: UnsafePointer<OshiokiPrototypeButton>, _ count: Int,
                                    _ press: @escaping OshiokiPrototypePress) {
    _ = NSApplication.shared
    Controls.shared = Controls(title: String(cString: title), subtitle: String(cString: subtitle),
                               buttons: Array(UnsafeBufferPointer(start: buttons, count: count)), press: press)
    // Without a running event loop this is the offscreen renderer.
    if NSApp.isRunning { Controls.shared?.show() }
}

@_cdecl("oshioki_prototype_update")
@MainActor public func updateControls(_ status: UnsafePointer<CChar>, _ enabled: UnsafePointer<Bool>, _ count: Int) {
    Controls.shared?.update(String(cString: status), Array(UnsafeBufferPointer(start: enabled, count: count)))
}

@_cdecl("oshioki_prototype_render")
@MainActor public func renderControls(_ path: UnsafePointer<CChar>, _ dark: Bool) -> Bool {
    guard let panel = Controls.shared?.panel, let view = panel.contentView?.superview else { return false }
    panel.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
    view.layoutSubtreeIfNeeded()
    guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(view.bounds.width * 2),
                                        pixelsHigh: Int(view.bounds.height * 2), bitsPerSample: 8,
                                        samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)
    else { return false }
    bitmap.size = view.bounds.size
    view.cacheDisplay(in: view.bounds, to: bitmap)
    let url = URL(fileURLWithPath: String(cString: path))
    return (try? bitmap.representation(using: .png, properties: [:])?.write(to: url)) != nil
}

@MainActor private func everyView() -> [NSView] {
    func below(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(below) }
    return NSApp.windows.compactMap(\.contentView).flatMap(below)
}

@_cdecl("oshioki_prototype_click")
@MainActor public func click(_ title: UnsafePointer<CChar>) -> Bool {
    let title = String(cString: title)
    let button = everyView().compactMap { $0 as? NSButton }.first { $0.title == title && $0.isEnabled }
    button?.performClick(nil)
    return button != nil
}

@_cdecl("oshioki_prototype_shows")
@MainActor public func shows(_ text: UnsafePointer<CChar>) -> Bool {
    let text = String(cString: text)
    return everyView().contains { ($0 as? NSTextField)?.stringValue.contains(text) == true }
}

@_cdecl("oshioki_prototype_anything_on_screen")
@MainActor public func anythingOnScreen() -> Bool { NSApp.windows.contains { $0.isVisible } }
