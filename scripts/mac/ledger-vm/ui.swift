import AppKit
import ApplicationServices
import Foundation
import Vision

func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
    var result: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, name as CFString, &result) == .success else { return nil }
    return result
}

func description(_ element: AXUIElement) -> [String: String] {
    let names = ["AXRole", "AXTitle", "AXDescription", "AXIdentifier", "AXValue", "AXHelp"]
    var description: [String: String] = names.reduce(into: [:]) { values, name in
        if let value = attribute(element, name) as? String, !value.isEmpty { values[name] = value }
        if let value = attribute(element, name) as? NSNumber { values[name] = value.stringValue }
    }
    if let location = point(element) { description["point"] = "\(location.x),\(location.y)" }
    return description
}

func roots(_ pid: pid_t, _ scope: String) -> [AXUIElement] {
    let app = AXUIElementCreateApplication(pid)
    AXUIElementSetMessagingTimeout(app, 0.6)
    if scope == "menu" {
        var result: [AXUIElement] = []
        for name in ["AXExtrasMenuBar", "AXMenuBar"] {
            if let bar = attribute(app, name) { result.append(bar as! AXUIElement) }
        }
        return result
    }
    let windows = attribute(app, "AXWindows") as? [AXUIElement] ?? []
    if scope == "close" {
        return windows.compactMap { window in
            guard description(window)["AXTitle"] == "Oshioki",
                  let close = attribute(window, "AXCloseButton") else { return nil }
            return (close as! AXUIElement)
        }
    }
    return windows
}

func walk(_ element: AXUIElement, _ depth: Int, _ visit: (AXUIElement, [String: String]) -> Bool) -> Bool {
    if visit(element, description(element)) { return true }
    guard depth > 0 else { return false }
    let children = attribute(element, "AXChildren") as? [AXUIElement] ?? []
    return children.prefix(150).contains { walk($0, depth - 1, visit) }
}

func point(_ element: AXUIElement) -> CGPoint? {
    guard let position = attribute(element, "AXPosition"), let size = attribute(element, "AXSize") else { return nil }
    var origin = CGPoint.zero
    var bounds = CGSize.zero
    guard AXValueGetValue(position as! AXValue, .cgPoint, &origin),
          AXValueGetValue(size as! AXValue, .cgSize, &bounds) else { return nil }
    return CGPoint(x: origin.x + bounds.width / 2, y: origin.y + bounds.height / 2)
}

func click(_ point: CGPoint) {
    CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: point, mouseButton: .left)?.post(tap: .cghidEventTap)
    for kind in [CGEventType.leftMouseDown, .leftMouseUp] {
        let event = CGEvent(mouseEventSource: nil, mouseType: kind, mouseCursorPosition: point, mouseButton: .left)
        event?.flags = []  // A Ctrl left over from an earlier key would make this a right click.
        event?.setIntegerValueField(.mouseEventClickState, value: 1)
        event?.post(tap: .cghidEventTap)
        Thread.sleep(forTimeInterval: 0.03)
    }
}

/// Apple's unlock sheet belongs to another process. When it closes, macOS has
/// been seen to pass over a menu bar app and bring the ordinary app behind it
/// to the front, even though the sheet was shown for the menu bar app.
func nextInFront(after kind: String, _ previous: NSRunningApplication?) -> NSRunningApplication? {
    guard kind == "Ledger", previous?.activationPolicy == .accessory,
          let directory = ProcessInfo.processInfo.environment["OSHIOKI_VM_TOUCH_DIR"],
          !FileManager.default.fileExists(atPath: directory + "/sheet-returns-focus") else { return previous }
    return NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.finder").first ?? previous
}

func panel(_ kind: String, owner: pid_t, ready: String, hold: String?) {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let previous = NSWorkspace.shared.frontmostApplication
    let view = NSTextField(labelWithString: "Simulated Touch ID for \(kind)")
    view.font = .systemFont(ofSize: 20, weight: .semibold)
    view.alignment = .center
    let window = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 350, height: 120),
                         styleMask: [.titled], backing: .buffered, defer: false)
    window.title = "VM Touch ID"
    window.contentView = view
    window.center()
    window.level = .modalPanel
    if let hold = hold {
        let limit = ProcessInfo.processInfo.systemUptime + 3
        while FileManager.default.fileExists(atPath: hold) {
            if kill(owner, 0) != 0 || ProcessInfo.processInfo.systemUptime >= limit { exit(1) }
            Thread.sleep(forTimeInterval: 0.01)
        }
    }
    window.makeKeyAndOrderFront(nil)
    app.activate(ignoringOtherApps: true)
    signal(SIGTERM, SIG_IGN)
    let interrupt = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
    interrupt.setEventHandler {
        let front = NSWorkspace.shared.frontmostApplication?.processIdentifier
        window.orderOut(nil)
        if front == getpid() { nextInFront(after: kind, previous)?.activate(options: []) }
        exit(0)
    }
    interrupt.resume()
    let watchdog = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { _ in
        if kill(owner, 0) != 0 { exit(0) }
    }
    let announce = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { timer in
        if window.isVisible && app.isActive {
            FileManager.default.createFile(atPath: ready, contents: Data())
            timer.invalidate()
        }
    }
    withExtendedLifetime((window, interrupt, watchdog, announce)) { app.run() }
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

let args = Array(CommandLine.arguments.dropFirst())
switch args.first {
case "touch-panel":
    panel(args[1], owner: pid_t(args[2])!, ready: args[3], hold: args.count > 4 ? args[4] : nil)
case "move-pointer":
    let point = CGPoint(x: Double(args[1])!, y: Double(args[2])!)
    CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: point, mouseButton: .left)?.post(tap: .cghidEventTap)
case "click":
    click(CGPoint(x: Double(args[1])!, y: Double(args[2])!))
case "tint-screen":
    // Like a brightness or color tool: over everything, and clicks pass through.
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let tint = NSPanel(contentRect: NSScreen.screens.first!.frame,
                       styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
    tint.backgroundColor = NSColor.systemOrange.withAlphaComponent(0.1)
    tint.isOpaque = false
    tint.ignoresMouseEvents = true
    tint.level = .screenSaver
    tint.orderFrontRegardless()
    let shown = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { timer in
        if tint.occlusionState.contains(.visible) {
            FileManager.default.createFile(atPath: args[1], contents: Data())
            timer.invalidate()
        }
    }
    withExtendedLifetime((tint, shown)) { app.run() }
case "cover-history":
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let x = Double(args[1])!
    let y = NSScreen.screens.first!.frame.maxY - Double(args[2])!
    let window = NSPanel(contentRect: NSRect(x: x - 65, y: y - 65, width: 130, height: 130),
                         styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
    window.backgroundColor = .systemBlue
    window.isOpaque = true
    window.level = .screenSaver
    window.orderFrontRegardless()
    let announce = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { timer in
        if window.occlusionState.contains(.visible) {
            FileManager.default.createFile(atPath: args[3], contents: Data())
            timer.invalidate()
        }
    }
    withExtendedLifetime((window, announce)) { app.run() }
case "cover-rect":
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let cx = Double(args[1])!
    let cy = NSScreen.screens.first!.frame.maxY - Double(args[2])!
    let width = Double(args[3])!
    let height = Double(args[4])!
    let mode = args[5]
    let ready = args[6]
    let fakeText = args.count > 7 ? args[7] : nil
    let window = NSPanel(contentRect: NSRect(x: cx - width / 2, y: cy - height / 2, width: width, height: height),
                         styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
    if mode == "nonopaque" {
        window.isOpaque = false
        window.ignoresMouseEvents = true
        window.backgroundColor = .clear
        let label = NSTextField(labelWithString: fakeText ?? "/usr/bin/true")
        label.font = .monospacedSystemFont(ofSize: 15, weight: .regular)
        label.textColor = .labelColor
        label.drawsBackground = true
        label.backgroundColor = .windowBackgroundColor
        label.frame = NSRect(x: 0, y: 0, width: width, height: height)
        window.contentView = label
        window.level = .screenSaver
    } else if mode == "cursor" {
        window.isOpaque = true
        window.backgroundColor = .systemBlue
        window.level = NSWindow.Level(rawValue: Int(CGWindowLevelForKey(.cursorWindow)))
    } else {
        window.isOpaque = true
        window.backgroundColor = .systemBlue
        window.level = .screenSaver
    }
    window.orderFrontRegardless()
    let announce = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { timer in
        if window.occlusionState.contains(.visible) {
            FileManager.default.createFile(atPath: ready, contents: Data())
            timer.invalidate()
        }
    }
    withExtendedLifetime((window, announce)) { app.run() }
case "display-asleep":
    print(CGDisplayIsAsleep(CGMainDisplayID()))
case "screen-locked":
    let session = CGSessionCopyCurrentDictionary() as? [String: Any] ?? [:]
    print((session["CGSSessionScreenIsLocked"] as? Bool) == true ? 1 : 0)
case "lock-screen":
    click(CGPoint(x: 14, y: 12))
    Thread.sleep(forTimeInterval: 0.25)
    let workspace = NSWorkspace.shared
    let apps = [workspace.frontmostApplication].compactMap { $0 } +
        NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.Terminal") +
        NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.finder")
    let chosen = apps.contains { app in
        roots(app.processIdentifier, "menu").contains { menu in
            walk(menu, 6) { item, fields in
                guard fields["AXTitle"] == "Lock Screen", fields["AXRole"] == "AXMenuItem" else { return false }
                return AXUIElementPerformAction(item, kAXPressAction as CFString) == .success
            }
        }
    }
    if !chosen { fail("the Apple menu did not expose Lock Screen") }
case "recognize":
    let recognition = VNRecognizeTextRequest()
    let handler = VNImageRequestHandler(url: URL(fileURLWithPath: args[1]))
    try handler.perform([recognition])
    for line in recognition.results ?? [] { print(line.topCandidates(1).first?.string ?? "") }
case "clear-tart-capture-notice":
    let recognition = VNRecognizeTextRequest()
    try VNImageRequestHandler(url: URL(fileURLWithPath: args[1])).perform([recognition])
    let lines = (recognition.results ?? []).compactMap { line in
        line.topCandidates(1).first.map { ($0.string, line.boundingBox) }
    }
    guard let notice = lines.first(where: { $0.0.contains("tart-guest-agent") && $0.0.contains("requesting") }),
          lines.contains(where: { $0.0.contains("bypass the system private") }) else {
        print("absent")
        break
    }
    guard let allow = lines.first(where: { $0.0 == "Allow" && abs($0.1.midX - notice.1.midX) < 0.1 &&
        $0.1.midY < notice.1.midY && $0.1.midY > notice.1.midY - 0.4 }) else {
        fail("Tart capture notice did not expose its Allow button")
    }
    let display = CGDisplayBounds(CGMainDisplayID())
    click(CGPoint(x: display.minX + allow.1.midX * display.width,
                  y: display.minY + (1 - allow.1.midY) * display.height))
    print("allowed")
case "frontmost-app":
    print(NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? "")
case "window-info":
    let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)
        as? [[String: Any]] ?? []
    let pid = Int(args[1])!
    guard let window = windows.first(where: {
        $0[kCGWindowOwnerPID as String] as? Int == pid && $0[kCGWindowLayer as String] as? Int == 0
    }), let id = window[kCGWindowNumber as String] as? Int,
        let sharing = window[kCGWindowSharingState as String] as? Int else { fail("Ledger window not found") }
    print("[\(id), \(sharing)]")
case "trusted":
    if !AXIsProcessTrusted() { fail("VM driver has no Accessibility permission") }
case "key", "terminal-key":
    let key = CGKeyCode(args[1])!
    let source = CGEventSource(stateID: .hidSystemState)
    for down in [true, false] {
        let event = CGEvent(keyboardEventSource: source, virtualKey: key, keyDown: down)
        if args.count > 2 { event?.flags = CGEventFlags(rawValue: UInt64(args[2])!) }
        if args[0] == "terminal-key" {
            guard let pid = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.Terminal").first?.processIdentifier else {
                fail("Terminal is not running")
            }
            event?.postToPid(pid)
        } else {
            event?.post(tap: .cghidEventTap)
        }
        Thread.sleep(forTimeInterval: 0.03)
    }
case "raise":
    let pid = pid_t(args[1])!
    NSRunningApplication(processIdentifier: pid)?.activate(options: [])
    guard let window = roots(pid, "window").first(where: { description($0)["AXTitle"] == args[2] }),
          AXUIElementPerformAction(window, kAXRaiseAction as CFString) == .success else {
        fail("window could not be raised")
    }
case "dump", "press", "focus", "set-text", "choose":
    let items = roots(pid_t(args[1])!, args[2])
    var values: [[String: String]] = []
    let found = items.contains { item in
        walk(item, 20) { element, attrs in
            if args[0] == "dump" {
                values.append(attrs)
                return false
            }
            let name = args[3]
            let roleOK = args.count < 5 || attrs["AXRole"] == args[4]
            let matches = name.hasPrefix("~")
                ? attrs["AXValue"]?.contains(String(name.dropFirst())) == true
                : ["AXTitle", "AXDescription", "AXIdentifier", "AXHelp"].contains { attrs[$0] == name }
            guard roleOK, name == "*" || matches else {
                return false
            }
            if args[0] == "choose" {
                AXUIElementSetMessagingTimeout(element, 0.4)
                _ = AXUIElementPerformAction(element, kAXPressAction as CFString)
                Thread.sleep(forTimeInterval: 0.2)
                return walk(element, 5) { option, fields in
                    guard fields["AXRole"] == "AXMenuItem", fields["AXTitle"] == args[5] else { return false }
                    return AXUIElementPerformAction(option, kAXPressAction as CFString) == .success
                }
            } else if args[0] == "set-text" {
                return AXUIElementSetAttributeValue(element, kAXValueAttribute as CFString, args[5] as CFString) == .success
            } else if args[0] == "focus" {
                if AXUIElementSetAttributeValue(element, kAXFocusedAttribute as CFString, kCFBooleanTrue) == .success {
                    return true
                }
            } else if AXUIElementPerformAction(element, kAXPressAction as CFString) == .success {
                return true
            }
            guard let location = point(element) else { return false }
            click(location)
            return true
        }
    }
    if args[0] == "dump" {
        print(String(decoding: try JSONSerialization.data(withJSONObject: values), as: UTF8.self))
    } else if !found {
        fail("No actionable control named \(args[3]) in \(args[2])")
    }
default:
    fail("unknown VM UI driver operation")
}
