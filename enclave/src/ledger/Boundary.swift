import AppKit

// The functions declared in boundary.h. Rust calls them on the main thread;
// anything else is ignored, because a trap here would take approvals down too.

@_cdecl("oshioki_ledger_install")
@MainActor public func install(_ copy: UnsafePointer<OshiokiLedgerCopy>?, _ callbacks: OshiokiLedgerCallbacks,
                               _ onScreen: Bool) -> Bool {
    guard Thread.isMainThread, let copy = copy, LedgerController.shared == nil else { return false }
    let controller = LedgerController(copy: Copy(copy.pointee), callbacks: callbacks)
    LedgerController.shared = controller
    controller.configureWindow()
    if onScreen && !controller.addMenuBarItem() {
        remove()
        return false
    }
    return true
}

@_cdecl("oshioki_ledger_retire")
@MainActor public func retire() {
    guard Thread.isMainThread, let controller = LedgerController.shared else { return }
    LedgerController.shared = nil
    controller.retire()
}

@_cdecl("oshioki_ledger_remove")
@MainActor public func remove() {
    guard Thread.isMainThread else { return }
    LedgerController.shared?.remove()
    LedgerController.shared = nil
}

@_cdecl("oshioki_ledger_apply")
@MainActor public func apply(_ screen: UnsafePointer<OshiokiLedgerScreen>?) {
    guard Thread.isMainThread, let screen = screen else { return }
    // The pool frees AppKit's temporary copies now, not at the next event.
    autoreleasepool { LedgerController.shared?.apply(screen.pointee) }
}

@_cdecl("oshioki_ledger_open")
@MainActor public func open() {
    guard Thread.isMainThread else { return }
    LedgerController.shared?.open()
}

@_cdecl("oshioki_ledger_open_ready")
@MainActor public func openReady() {
    guard Thread.isMainThread else { return }
    LedgerController.shared?.readyAfterOpening()
}

@_cdecl("oshioki_ledger_sheet_ended")
@MainActor public func sheetEnded(_ touched: Bool) {
    guard Thread.isMainThread else { return }
    LedgerController.shared?.sheetEnded(touched: touched)
}

@_cdecl("oshioki_ledger_approval_waiting")
@MainActor public func approvalWaiting() {
    guard Thread.isMainThread else { return }
    LedgerController.shared?.approvalWillShow()
}

@_cdecl("oshioki_ledger_approval_closed")
@MainActor public func approvalClosed(_ hasViewer: Bool) {
    guard Thread.isMainThread else { return }
    LedgerController.shared?.approvalDidClose(hasViewer: hasViewer)
}

@_cdecl("oshioki_ledger_restore_detached")
@MainActor public func restoreDetached() {
    guard Thread.isMainThread else { return }
    LedgerController.shared?.restoreDetachedCover()
}

@_cdecl("oshioki_ledger_lock")
@MainActor public func lock(_ controller: UnsafeMutableRawPointer?, _ reason: Int32) {
    guard Thread.isMainThread, let controller = controller else { return }
    Unmanaged<LedgerController>.fromOpaque(controller).takeUnretainedValue().performLock(Int(reason))
}

@_cdecl("oshioki_ledger_render")
@MainActor public func render(_ copy: UnsafePointer<OshiokiLedgerCopy>?, _ callbacks: OshiokiLedgerCallbacks,
                              _ screen: UnsafePointer<OshiokiLedgerScreen>?, _ options: OshiokiLedgerRender,
                              _ path: UnsafePointer<CChar>?) -> Bool {
    guard Thread.isMainThread, let copy = copy, let screen = screen, let path = path else { return false }
    return autoreleasepool {
        _ = NSApplication.shared
        let controller = LedgerController(copy: Copy(copy.pointee), callbacks: callbacks)
        controller.configureWindow()
        controller.forcesReducedMotion = options.reduce_motion
        controller.window.appearance = NSAppearance(named: options.dark ? .darkAqua : .aqua)
        controller.window.setContentSize(NSSize(width: options.width, height: options.height))
        controller.apply(screen.pointee)
        controller.prepare(options)
        // The frame view includes the title bar and its buttons.
        let view = controller.window.contentView?.superview ?? controller.root
        view.layoutSubtreeIfNeeded()
        let written = write(view, to: String(cString: path))
        controller.remove()
        return written
    }
}

@_cdecl("oshioki_ledger_render_menu_bar")
@MainActor public func renderMenuBar(_ path: UnsafePointer<CChar>?, _ dark: Bool) -> Bool {
    guard Thread.isMainThread, let path = path else { return false }
    _ = NSApplication.shared
    let view = NSImageView(frame: NSRect(x: 0, y: 0, width: 40, height: 24))
    view.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
    view.image = menuBarImage().tinted(dark ? .white : .black)
    return write(view, to: String(cString: path))
}

@MainActor private func write(_ view: NSView, to path: String) -> Bool {
    let size = view.bounds.size
    guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * 2),
                                        pixelsHigh: Int(size.height * 2), bitsPerSample: 8, samplesPerPixel: 4,
                                        hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                        bytesPerRow: 0, bitsPerPixel: 0) else { return false }
    bitmap.size = size
    view.cacheDisplay(in: view.bounds, to: bitmap)
    guard let png = bitmap.representation(using: .png, properties: [:]) else { return false }
    return (try? png.write(to: URL(fileURLWithPath: path), options: .atomic)) != nil
}
