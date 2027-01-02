import AppKit

/// The approval window's class. While one is on screen the Ledger must not
/// take the keyboard, even if the owner has not reported the request yet.
@MainActor private func approvalIsOnScreen() -> Bool {
    guard let approval = NSClassFromString("OshiokiSealPanel") else { return false }
    return NSApp.windows.contains { $0.isKind(of: approval) && $0.isVisible }
}

@objc(OshiokiLedgerWindow) final class LedgerWindow: NSWindow {
    weak var controller: LedgerController?
    private(set) var isNavigatingByKeyboard = false

    override var canBecomeKey: Bool { controller?.mayTakeKeyboard ?? false }
    override var canBecomeMain: Bool { canBecomeKey }
    override var undoManager: UndoManager? { nil }

    override func sendEvent(_ event: NSEvent) {
        if event.type == .leftMouseDown { controller?.recordMouseDown(event.timestamp) }
        if event.type == .leftMouseDown || event.type == .rightMouseDown {
            (firstResponder as? ScrollPane)?.focusRingType = .none
        }
        switch event.type {
        case .keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel: controller?.userIsActive()
        default: break
        }
        if event.type == .keyDown && (event.keyCode == 48 || event.charactersIgnoringModifiers == "\t") {
            withKeyboardNavigation { super.sendEvent(event) }
        } else {
            super.sendEvent(event)
        }
    }

    func withKeyboardNavigation(_ action: () -> Void) {
        let previous = isNavigatingByKeyboard
        isNavigatingByKeyboard = true
        defer { isNavigatingByKeyboard = previous }
        action()
    }

    override func selectNextKeyView(_ sender: Any?) {
        withKeyboardNavigation { super.selectNextKeyView(sender) }
    }

    override func selectPreviousKeyView(_ sender: Any?) {
        withKeyboardNavigation { super.selectPreviousKeyView(sender) }
    }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if isKeyWindow, controller?.shortcut(event) == true { return true }
        return super.performKeyEquivalent(with: event)
    }

    override func cancelOperation(_ sender: Any?) { controller?.escape() }
}

/// The sidebar, header and whatever pane the state calls for.
final class RootView: FlippedView {
    let side = Fill(Palette.side)
    let sideRule = Fill(Palette.edge)
    let logo = NSImageView()
    let name = Label("Oshioki", .systemFont(ofSize: 15, weight: .semibold), Palette.ink)
    let tabs = FlippedView()
    var tabButtons: [Button] = []
    let heading = Label("", .systemFont(ofSize: 16, weight: .semibold), Palette.ink)
    let headerRule = Fill(Palette.edge)
    var lock: Button
    var body: NSView? {
        didSet {
            oldValue?.removeFromSuperview()
            if let body = body { addSubview(body) }
            needsLayout = true
        }
    }

    init(lock: Button) {
        self.lock = lock
        super.init(frame: .zero)
        for view in [side, sideRule, logo, name, tabs, heading, headerRule, lock] { addSubview(view) }
        logo.imageScaling = .scaleProportionallyUpOrDown
        logo.setAccessibilityElement(false)
        tabs.setAccessibilityElement(true)
        tabs.setAccessibilityRole(.radioGroup)
        tabs.setAccessibilityLabel("Sections")
        heading.setAccessibilityRole(.staticText)
    }
    required init?(coder: NSCoder) { nil }

    override func draw(_ dirtyRect: NSRect) {
        Palette.surface.setFill()
        bounds.fill()
    }

    override func layout() {
        super.layout()
        let width = bounds.width
        let height = bounds.height
        let wide = width >= 760
        let sideWidth: CGFloat = wide ? 168 : 78
        side.frame = NSRect(x: 0, y: 0, width: sideWidth, height: height)
        sideRule.frame = NSRect(x: sideWidth, y: 0, width: 1, height: height)
        logo.frame = NSRect(x: wide ? 16 : (sideWidth - 34) / 2, y: 46, width: 34, height: 34)
        name.isHidden = !wide
        name.frame = NSRect(x: 59, y: 53, width: sideWidth - 67, height: 20)
        tabs.frame = NSRect(x: 0, y: 98, width: sideWidth, height: CGFloat(tabButtons.count) * 38)
        for (index, button) in tabButtons.enumerated() {
            button.showsTitle = wide
            button.toolTip = wide ? nil : button.title
            button.frame = NSRect(x: wide ? 10 : 18, y: CGFloat(index) * 38, width: sideWidth - (wide ? 20 : 36), height: 34)
        }
        let x = sideWidth + 1
        let lockWidth = lock.naturalSize.width
        lock.frame = NSRect(x: width - lockWidth - 14, y: 10, width: lockWidth, height: 32)
        heading.frame = NSRect(x: x + 16, y: 16, width: max(width - x - lockWidth - 46, 1), height: 22)
        headerRule.frame = NSRect(x: x, y: 52, width: width - x, height: 1)
        body?.frame = NSRect(x: x, y: 53, width: max(width - x, 1), height: max(height - 53, 1))
    }
}

/// Owns the window and menu bar item. It shows the state it is given and asks
/// for everything else. It cannot unlock itself: only `apply` brings contents,
/// and every other path here removes them.
@MainActor final class LedgerController: NSObject, NSWindowDelegate {
    static var shared: LedgerController?

    let copy: Copy
    let callbacks: OshiokiLedgerCallbacks
    let window: LedgerWindow
    let root: RootView
    private var statusItem: NSStatusItem?

    private(set) var phase = Phase.locked
    private(set) var contents: Contents?
    private(set) var section = 0
    private(set) var search = Search()
    private(set) var selected: UInt64?
    private(set) var editingSafetyFilter = false
    private var safetyFilterView: SafetyFilterView?
    private var confirmation: Confirmation?
    private var confirmed: (() -> Void)?
    private var cover: Message
    private var action: String?
    private var editor: PrivateFieldEditor?
    /// Set between asking for an unlock and hearing back, so one press asks once.
    private var hasAsked = false
    /// Contents that arrived while the window did not have the keyboard, and
    /// so would not notice the user leaving. The cover stays until it does.
    private var held: Contents?
    /// Counts holds, so an old deadline cannot end a newer one.
    private var holds = 0
    /// True once the window can really be on screen. Offscreen it never gets
    /// the keyboard.
    var needsKeyboard = false
    private var lastActive: TimeInterval = 0
    private var handoff: UInt64?
    private var handoffSince: TimeInterval = 0
    private var handoffGeneration: UInt64 = 0
    private var panelVisible = false
    private var panelCover: (phase: Phase, message: Message, action: String?)?
    private var mouseDown: TimeInterval = 0
    private var isOpen = false
    private var openingPending = false
    private var deferredOpenActivation = false
    /// When another app last came to the front.
    private var otherAppSince = -TimeInterval.infinity
    /// Until then, another app coming to the front is the sheet closing.
    private var sheetClosingUntil = -TimeInterval.infinity
    private var embeddedUnlock = false
    var previewsHistoryTouch = false

    init(copy: Copy, callbacks: OshiokiLedgerCallbacks) {
        self.copy = copy
        self.callbacks = callbacks
        cover = copy.lockedMessage
        action = copy.unlock
        var pressLock: () -> Void = {}
        root = RootView(lock: Button(copy.lock, symbol: "lock") { pressLock() })
        window = LedgerWindow(contentRect: NSRect(x: 0, y: 0, width: 940, height: 600),
                              styleMask: [.titled, .closable, .resizable, .fullSizeContentView],
                              backing: .buffered, defer: true)
        super.init()
        pressLock = { [weak self] in self?.lockNow(OSHIOKI_LEDGER_LOCK_BUTTON) }
        root.logo.image = NSImage(data: copy.logo)
        let symbols = ["clock", "link", "gearshape"]
        for (index, title) in copy.sections.enumerated() {
            let button = Button(title, symbol: symbols[index], kind: .tab) { [weak self] in self?.show(section: index) }
            button.onKeyboardPress = { [weak self] in self?.show(section: index, keyboard: true) }
            button.onArrow = { [weak self] step in self?.moveTab(from: index, by: step) }
            root.tabs.addSubview(button)
            root.tabButtons.append(button)
        }
    }

    func configureWindow() {
        window.controller = self
        window.delegate = self
        window.contentView = root
        window.title = copy.title
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isReleasedWhenClosed = false
        window.contentMinSize = NSSize(width: 460, height: 380)
        window.backgroundColor = Palette.surface
        window.animationBehavior = .none
        window.tabbingMode = .disallowed
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenNone]
        window.autorecalculatesKeyViewLoop = true
        // Leave nothing behind: no restored window or saved snapshot, no saved
        // frame, and no picture for another process where macOS honours that.
        // Without a minimize button the Dock never holds a thumbnail.
        window.isRestorable = false
        window.restorationClass = nil
        window.disableSnapshotRestoration()
        window.setFrameAutosaveName("")
        window.sharingType = .none
        #if OSHIOKI_SIMULATED_TOUCH
        if let directory = ProcessInfo.processInfo.environment["OSHIOKI_VM_TOUCH_DIR"],
           FileManager.default.fileExists(atPath: directory + "/capture-ledger-window") {
            window.sharingType = .readOnly
        }
        #endif
        window.isExcludedFromWindowsMenu = true
        window.standardWindowButton(.miniaturizeButton)?.isEnabled = false
        rebuild()
    }

    func addMenuBarItem() -> Bool {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem = item
        guard let button = item.button else { return false }
        button.image = menuBarImage()
        button.toolTip = window.title
        button.setAccessibilityLabel(window.title)
        button.target = self
        button.action = #selector(openFromMenu)
        needsKeyboard = true
        observeSession()
        return true
    }

    private func observeSession() {
        let workspace = NSWorkspace.shared.notificationCenter
        workspace.addObserver(self, selector: #selector(otherAppActivated(_:)),
                              name: NSWorkspace.didActivateApplicationNotification, object: nil)
        workspace.addObserver(self, selector: #selector(sleep(_:)),
                              name: NSWorkspace.willSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(displaySleep(_:)),
                              name: NSWorkspace.screensDidSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(userSwitch(_:)),
                              name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(didBecomeActive(_:)),
                                               name: NSApplication.didBecomeActiveNotification, object: nil)
        workspace.addObserver(self, selector: #selector(didBecomeActive(_:)),
                              name: NSWorkspace.screensDidWakeNotification, object: nil)
        workspace.addObserver(self, selector: #selector(didBecomeActive(_:)),
                              name: NSWorkspace.sessionDidBecomeActiveNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(shutdown(_:)),
                                               name: NSApplication.willTerminateNotification, object: nil)
        DistributedNotificationCenter.default().addObserver(self, selector: #selector(screenLocked(_:)),
            name: Notification.Name("com.apple.screenIsLocked"), object: nil)
        DistributedNotificationCenter.default().addObserver(self, selector: #selector(didBecomeActive(_:)),
            name: Notification.Name("com.apple.screenIsUnlocked"), object: nil)
    }

    @objc func didBecomeActive(_ notice: Notification) {
        refreshFocus()
        consumeOpening()
    }

    private func refreshFocus() {
        ask(OSHIOKI_LEDGER_FOCUS, NSApp.isActive && window.isKeyWindow && window.isVisible ? 1 : 0)
    }

    func readyAfterOpening() {
        guard !editingSafetyFilter else {
            openingPending = false
            deferredOpenActivation = false
            return
        }
        openingPending = isOpen && mayTakeKeyboard && retryAvailable
        let activate = deferredOpenActivation && openingPending
        deferredOpenActivation = false
        if activate {
            // A closed window may still have the old approval cover. Only
            // retry activation for the original menu click, after its owner
            // has supplied the current screen.
            bringForward()
        }
        consumeOpening()
    }

    private func consumeOpening() {
        guard openingPending, !needsKeyboard || (NSApp.isActive && window.isKeyWindow) else { return }
        openingPending = false
        askAfterOpening()
    }

    @objc func otherAppActivated(_ notice: Notification) {
        guard let app = notice.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
              app.processIdentifier != ProcessInfo.processInfo.processIdentifier else { return }
        otherAppCameForward()
    }

    func otherAppCameForward(at now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        otherAppSince = now
        if now < sheetClosingUntil {
            sheetClosingUntil = -.infinity
            if takeFrontBack() { return }
        }
        lostApplicationFocus()
    }

    /// The system's touch sheet belongs to another process. When it closes,
    /// macOS can bring forward whichever ordinary app was last in use instead
    /// of this one, just before or just after the unlock reports its result.
    /// A touch says the user wants the Ledger. Without one, an app that came
    /// forward earlier than that is one the user chose, so leave it alone.
    func sheetEnded(touched: Bool, at now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        let limit = 0.5
        guard touched || NSApp.isActive || now - otherAppSince < limit else { return }
        sheetClosingUntil = now + limit
        if !NSApp.isActive || !window.isKeyWindow { _ = takeFrontBack() }
    }

    private func takeFrontBack() -> Bool {
        guard needsKeyboard, isOpen, window.isVisible, !panelVisible, mayTakeKeyboard else { return false }
        bringForward()
        return true
    }

    private func bringForward() {
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        refreshFocus()
    }

    func lostApplicationFocus() {
        openingPending = false
        deferredOpenActivation = false
        if (phase == .unlocking && !embeddedUnlock) || phase == .handoff {
            // The shared session decides when focus loss during a handoff
            // counts as leaving. The cancelled system sheet can take focus.
            ask(OSHIOKI_LEDGER_FOCUS, 0)
        } else {
            lockNow(OSHIOKI_LEDGER_LOCK_FOCUS)
        }
    }

    @objc func sleep(_ notice: Notification) { lockNow(OSHIOKI_LEDGER_LOCK_SLEEP) }
    @objc func displaySleep(_ notice: Notification) { lockNow(OSHIOKI_LEDGER_LOCK_DISPLAY_SLEEP) }
    @objc func userSwitch(_ notice: Notification) { lockNow(OSHIOKI_LEDGER_LOCK_USER_SWITCH) }
    @objc func screenLocked(_ notice: Notification) { lockNow(OSHIOKI_LEDGER_LOCK_SCREEN) }
    @objc func shutdown(_ notice: Notification) { lockNow(OSHIOKI_LEDGER_LOCK_SHUTDOWN) }

    func recordMouseDown(_ timestamp: TimeInterval) { mouseDown = timestamp }

    func handoffAction(_ token: UInt64, skip: Bool, timestamp: TimeInterval, mouse: Bool) {
        guard handoff == token, timestamp > handoffSince,
              !mouse || mouseDown > handoffSince else { return }
        let low = Int32(bitPattern: UInt32(truncatingIfNeeded: token))
        let high = Int32(bitPattern: UInt32(truncatingIfNeeded: token >> 32))
        callbacks.request(Int32(skip ? OSHIOKI_LEDGER_REQUEST_SKIP : OSHIOKI_LEDGER_REQUEST_REVIEW), low, high)
    }

    private func pressHandoff(_ token: UInt64, skip: Bool) {
        guard let event = NSApp.currentEvent else { return }
        if event.type == .keyDown && event.isARepeat { return }
        switch event.type {
        case .leftMouseDown, .leftMouseUp:
            handoffAction(token, skip: skip, timestamp: event.timestamp, mouse: true)
        case .keyDown, .keyUp:
            handoffAction(token, skip: skip, timestamp: event.timestamp, mouse: false)
        default: break
        }
    }

    func remove() {
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        NotificationCenter.default.removeObserver(self)
        DistributedNotificationCenter.default().removeObserver(self)
        ask(OSHIOKI_LEDGER_FOCUS, 0)
        clear()
        phase = .locked
        window.delegate = nil
        window.orderOut(nil)
        window.close()
        if let item = statusItem { NSStatusBar.system.removeStatusItem(item) }
        statusItem = nil
    }

    /// The AppKit boundary is already closed to any further Ledger calls.
    func retire() {
        (root.body as? HistoryTouchView)?.stopSensor?()
        let item = statusItem
        statusItem = nil
        contents = nil
        held = nil
        search = Search()
        editor = nil
        confirmed = nil
        window.controller = nil
        withExtendedLifetime(item) {
            oshioki_ledger_destroy_window(Unmanaged.passUnretained(window).toOpaque(),
                                          item.map { Unmanaged.passUnretained($0).toOpaque() },
                                          Unmanaged.passUnretained(self).toOpaque())
        }
        ask(OSHIOKI_LEDGER_INSTALL_FAILED)
    }

    // MARK: State

    var mayTakeKeyboard: Bool { phase != .approval && !approvalIsOnScreen() }

    func apply(_ raw: OshiokiLedgerScreen) {
        let next = Phase(raw.state, hasContents: raw.contents != nil)
        let previous = phase
        if panelVisible || (needsKeyboard && approvalIsOnScreen() && next != .approval) { return }
        if next == .unlocking && previous == .unlocking && embeddedUnlock { return }
        panelCover = nil
        hasAsked = false
        if next == .unlocked, let new = raw.contents {
            guard phase == .unlocked || !needsKeyboard || window.isKeyWindow else { return hold(Contents(new.pointee)) }
            held = nil
            contents = Contents(new.pointee)
            if previous != .unlocked {
                section = 0
                discardSafetyFilter()
            }
            confirmation = nil
            confirmed = nil
        } else if next == .locked && editingSafetyFilter && !panelVisible {
            // Private history locked in the background (for example when the
            // user switched to a password manager to copy an API key or Touch
            // ID signed Save). Keep the non-private Safety Filter form open.
            clearPrivateLedgerState()
            cover = raw.message.title == nil ? copy.lockedMessage : Message(raw.message)
            action = optionalText(raw.action)
            phase = .locked
            openingPending = false
            updateSafetyFilterChrome()
            return
        } else {
            clear()
            cover = raw.message.title == nil ? copy.lockedMessage : Message(raw.message)
            action = optionalText(raw.action)
            if next == .handoff {
                handoff = raw.handoff
                handoffGeneration &+= 1
                handoffSince = .infinity
            }
        }
        phase = next
        if next != .locked && next != .refused { openingPending = false }
        rebuild()
        if next == .handoff { handoffSince = ProcessInfo.processInfo.systemUptime }
        if previous != next { announce() }
    }

    /// The system's unlock sheet gives the keyboard back when it closes. If
    /// that does not happen soon, the user has moved on.
    private func hold(_ contents: Contents) {
        let isRefresh = held != nil
        held = contents
        // A refresh does not extend the deadline.
        guard !isRefresh else { return }
        holds += 1
        let hold = holds
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
            guard let self = self, self.held != nil, self.holds == hold else { return }
            self.lockNow(OSHIOKI_LEDGER_LOCK_FOCUS)
        }
    }

    func windowDidBecomeKey(_ notification: Notification) {
        if needsKeyboard {
            refreshFocus()
            consumeOpening()
        }
        guard let ready = held else { return }
        held = nil
        contents = ready
        phase = .unlocked
        rebuild()
        announce()
    }

    /// Clears private Ledger state (receipts, connections, search) while
    /// leaving an active Safety Filter editor mounted when focus moves away.
    private func clearPrivateLedgerState() {
        (root.body as? HistoryTouchView)?.stopSensor?()
        embeddedUnlock = false
        handoff = nil
        contents = nil
        held = nil
        search = Search()
        selected = nil
        confirmation = nil
        confirmed = nil
        editor?.inputContext?.discardMarkedText()
        editor?.string = ""
        editor = nil
    }

    private func discardSafetyFilter() {
        safetyFilterView?.clearSecrets()
        safetyFilterView = nil
        editingSafetyFilter = false
    }

    /// Removes every receipt, search and selection from the views and from
    /// this object. It runs before any state but unlocked is shown.
    private func clear() {
        clearPrivateLedgerState()
        discardSafetyFilter()
        section = 0
        (root.body as? ActivityPane)?.clear()
        settingsMenus().forEach { $0.menu?.cancelTrackingWithoutAnimation() }
        // Ends editing, so the shared editor lets go of the search field.
        window.makeFirstResponder(nil)
        let old = root.body
        root.body = nil
        clearPrivateText(old)
    }

    /// Locks what is on screen first, then says so. The owner decides what
    /// comes next.
    func lockNow(_ reason: Int) {
        _ = oshioki_ledger_lock_safely(Unmanaged.passUnretained(self).toOpaque(), Int32(reason))
    }

    func performLock(_ reason: Int) {
        openingPending = false
        deferredOpenActivation = false
        if needsKeyboard && reason != OSHIOKI_LEDGER_LOCK_BUTTON {
            ask(OSHIOKI_LEDGER_FOCUS, 0)
        }
        if editingSafetyFilter && reason == OSHIOKI_LEDGER_LOCK_FOCUS {
            let sensitive = phase == .unlocked || phase == .unlocking || hasAsked || held != nil
            if sensitive {
                clearPrivateLedgerState()
                phase = .locked
                hasAsked = false
                cover = copy.lockedMessage
                action = copy.unlock
                updateSafetyFilterChrome()
            }
            if sensitive || isOpen {
                ask(OSHIOKI_LEDGER_REQUEST_LOCK, reason)
            }
            return
        }
        let sensitive = phase == .unlocked || phase == .unlocking || hasAsked || held != nil
        if sensitive || editingSafetyFilter {
            clear()
            phase = .locked
            hasAsked = false
            cover = copy.lockedMessage
            action = copy.unlock
            rebuild()
            announce()
        }
        if sensitive || (isOpen && reason != OSHIOKI_LEDGER_LOCK_BUTTON) {
            ask(OSHIOKI_LEDGER_REQUEST_LOCK, reason)
        }
        if reason == OSHIOKI_LEDGER_LOCK_CLOSED || reason == OSHIOKI_LEDGER_LOCK_SHUTDOWN {
            isOpen = false
        }
    }

    /// The Seal panel calls this before taking focus, including when the
    /// agent's asynchronous cover has not reached the window yet.
    func approvalWillShow() {
        panelVisible = true
        if panelCover == nil {
            if phase == .locked || phase == .refused || phase == .unreadable {
                panelCover = (phase, cover, action)
            } else {
                panelCover = (.locked, copy.lockedMessage, copy.unlock)
            }
        }
        clear()
        phase = .approval
        openingPending = false
        deferredOpenActivation = false
        hasAsked = false
        cover = copy.approvalWaiting
        action = nil
        rebuild()
    }

    func approvalDidClose(hasViewer: Bool = false) {
        panelVisible = false
        if !hasViewer { restoreDetachedCover() }
    }

    func restoreDetachedCover() {
        guard !panelVisible, let previous = panelCover else { return }
        panelCover = nil
        phase = previous.phase
        cover = previous.message
        action = previous.action
        rebuild()
    }

    private var retryAvailable: Bool { phase == .locked || (phase == .refused && action != nil) }

    private func ask(_ kind: Int, _ a: Int = 0, _ b: Int = 0) {
        callbacks.request(Int32(kind), Int32(clamping: a), Int32(clamping: b))
    }

    private func askToUnlock() {
        guard !hasAsked, held == nil, phase == .locked || phase == .refused || phase == .unreadable else { return }
        hasAsked = true
        if needsKeyboard { refreshFocus() }
        ask(OSHIOKI_LEDGER_REQUEST_UNLOCK)
    }

    func userIsActive() {
        let now = ProcessInfo.processInfo.systemUptime
        guard phase == .unlocked, now - lastActive >= 1 else { return }
        lastActive = now
        ask(OSHIOKI_LEDGER_REQUEST_ACTIVE)
    }

    // MARK: Opening and closing

    /// The user's own click, so this may take the keyboard, but never from an
    /// approval. Opening a locked Ledger goes straight to the unlock.
    @objc private func openFromMenu() {
        _ = oshioki_ledger_open_safely()
    }

    func beginOpening() {
        sheetClosingUntil = -.infinity
        isOpen = true
        deferredOpenActivation = false
    }

    func open() {
        guard statusItem != nil else { return }
        beginOpening()
        if !window.isVisible { window.center() }
        guard mayTakeKeyboard else {
            // Say why without taking the keyboard from a live approval.
            deferredOpenActivation = !approvalIsOnScreen()
            window.orderFront(nil)
            ask(OSHIOKI_LEDGER_REQUEST_OPEN)
            return
        }
        if editingSafetyFilter {
            // Reopening from the menu bar while configuring Safety Filters
            // returns directly to the editor without triggering a Touch ID
            // unlock that would discard unsaved fields.
            bringForward()
            return
        }
        bringForward()
        ask(OSHIOKI_LEDGER_REQUEST_OPEN)
    }

    func askAfterOpening() {
        guard !editingSafetyFilter else { return }
        if mayTakeKeyboard && retryAvailable { askToUnlock() }
    }

    func windowWillClose(_ notification: Notification) { lockNow(OSHIOKI_LEDGER_LOCK_CLOSED) }

    func windowDidMiniaturize(_ notification: Notification) { lockNow(OSHIOKI_LEDGER_LOCK_CLOSED) }

    func windowDidChangeOcclusionState(_ notification: Notification) {
        guard isOpen else { return }
        if phase == .handoff {
            if window.occlusionState.contains(.visible) { refreshFocus() }
            else { lostApplicationFocus() }
        } else if (phase == .unlocked || embeddedUnlock) && !window.occlusionState.contains(.visible) {
            lockNow(OSHIOKI_LEDGER_LOCK_FOCUS)
        }
    }

    func windowDidResignKey(_ notification: Notification) {
        if needsKeyboard { ask(OSHIOKI_LEDGER_FOCUS, 0) }
        if phase == .unlocked || embeddedUnlock { lockNow(OSHIOKI_LEDGER_LOCK_FOCUS) }
    }

    func windowWillReturnFieldEditor(_ sender: NSWindow, to client: Any?) -> Any? {
        guard client is NSSearchField else { return nil }
        if editor == nil { editor = PrivateFieldEditor.make() }
        return editor
    }

    // MARK: Keyboard

    func shortcut(_ event: NSEvent) -> Bool {
        if editingSafetyFilter && handleEditableShortcut(event, in: window) {
            return true
        }
        guard event.modifierFlags.intersection([.command, .option, .control, .shift]) == .command else { return false }
        switch event.charactersIgnoringModifiers {
        case "w": window.performClose(nil)
        case "l": lockNow(OSHIOKI_LEDGER_LOCK_BUTTON)
        case "1" where phase == .unlocked: show(section: 0, keyboard: true)
        case "2" where phase == .unlocked: show(section: 1, keyboard: true)
        case "3" where phase == .unlocked: show(section: 2, keyboard: true)
        case "f" where phase == .unlocked:
            show(section: 0)
            if let pane = root.body as? ActivityPane {
                pane.stopReading()
                window.makeFirstResponder(pane.field)
            }
        // Without a main menu the editor has no other way to get these. Copy
        // and cut stay off.
        case "a": return edit(#selector(NSText.selectAll(_:)))
        case "v": return edit(#selector(NSTextView.pasteAsPlainText(_:)))
        default: return false
        }
        return true
    }

    private func edit(_ action: Selector) -> Bool {
        guard let editor = window.firstResponder as? PrivateFieldEditor else { return false }
        return NSApp.sendAction(action, to: editor, from: nil)
    }

    /// Escape leaves the innermost thing. It never closes the window, and does
    /// nothing at all while a request is waiting.
    func escape() {
        switch phase {
        case .approval: return
        case .unlocking: lockNow(OSHIOKI_LEDGER_LOCK_BUTTON)
        case _ where hasAsked || held != nil: lockNow(OSHIOKI_LEDGER_LOCK_BUTTON)
        case _ where confirmation != nil: dismissConfirmation()
        case _ where editingSafetyFilter:
            if window.firstResponder is NSText {
                window.makeFirstResponder(safetyFilterView)
            } else {
                closeSafetyFilter()
            }
        default:
            guard let pane = root.body as? ActivityPane else { return }
            if !pane.stopReading() { _ = pane.clearSearch() }
        }
    }

    private func moveTab(from index: Int, by step: Int) {
        let next = min(max(index + step, 0), root.tabButtons.count - 1)
        guard next != index else { return }
        show(section: next)
        window.makeFirstResponder(root.tabButtons[next])
    }

    // MARK: Panes

    func openSafetyFilter(preview: Int32 = 0) {
        guard !panelVisible && phase != .approval else { return }
        confirmation = nil
        confirmed = nil
        section = 2
        editingSafetyFilter = true
        let editorView = safetyFilterView ?? SafetyFilterView(showsBackButton: true, backTitle: phase == .unlocked ? copy.sections[2] : "Back")
        editorView.onBack = { [weak self] in self?.closeSafetyFilter() }
        editorView.onSaveFinished = { [weak self] touched in
            guard let self = self, self.editingSafetyFilter, !self.panelVisible, !approvalIsOnScreen() else { return }
            if self.needsKeyboard && self.window.isVisible {
                self.sheetEnded(touched: touched)
            }
        }
        safetyFilterView = editorView
        if preview != 0 {
            editorView.applyPreview(preview)
        } else {
            editorView.reloadFromHost()
        }
        rebuild()
    }

    func closeSafetyFilter() {
        guard editingSafetyFilter else { return }
        discardSafetyFilter()
        rebuild()
    }

    private func updateSafetyFilterChrome() {
        let unlocked = phase == .unlocked
        root.heading.stringValue = "Safety filter & openers"
        root.lock.title = unlocked ? copy.lock : copy.locked
        root.lock.setAccessibilityLabel(root.lock.title)
        root.lock.isEnabled = unlocked
        for (index, button) in root.tabButtons.enumerated() {
            button.isEnabled = unlocked
            button.isCurrent = index == 2
        }
        safetyFilterView?.setBackTitle(unlocked ? copy.sections[2] : "Back")
        root.needsLayout = true
    }

    func show(section index: Int, keyboard: Bool = false) {
        guard phase == .unlocked, copy.sections.indices.contains(index) else { return }
        confirmation = nil
        confirmed = nil
        discardSafetyFilter()
        section = index
        if keyboard { window.withKeyboardNavigation { rebuild() } }
        else { rebuild() }
    }

    private func rebuild() {
        if editingSafetyFilter, let safetyView = safetyFilterView {
            let old = root.body
            (old as? ActivityPane)?.clear()
            updateSafetyFilterChrome()
            if root.body !== safetyView {
                root.body = safetyView
                clearPrivateText(old)
            }
            root.layoutSubtreeIfNeeded()
            window.recalculateKeyViewLoop()
            return
        }
        let unlocked = phase == .unlocked
        let focused = (window.firstResponder as? NSView)?.identifier
        let editing = (window.firstResponder as? NSText)?.isFieldEditor == true
        let caret = editor?.selectedRange()
        // The sidebar and the title already name a locked window.
        root.heading.stringValue = unlocked ? copy.sections[section] : ""
        root.lock.title = unlocked ? copy.lock : copy.locked
        root.lock.setAccessibilityLabel(root.lock.title)
        root.lock.isEnabled = unlocked
        for (index, button) in root.tabButtons.enumerated() {
            button.isEnabled = unlocked
            button.isCurrent = unlocked && index == section
        }
        let old = root.body
        (old as? ActivityPane)?.clear()
        root.body = unlocked ? pane() : coverView()
        clearPrivateText(old)
        root.layoutSubtreeIfNeeded()
        window.recalculateKeyViewLoop()
        restoreFocus(focused, editing ? caret : nil)
    }

    private func pane() -> NSView? {
        guard let contents = contents else { return nil }
        switch section {
        case 1: return ScrollPane(connections(contents), label: copy.sections[1])
        case 2: return ScrollPane(settings(contents), label: copy.sections[2])
        default:
            let matches = callbacks.matches
            return ActivityPane(contents, copy: copy, search: search, selected: selected,
                                matches: { index, search in
                                    search.isEmpty || search.text.withCString { matches?(index, $0, search.outcome, search.service) ?? false }
                                },
                                onSearch: { [weak self] in self?.search = $0 },
                                onSelect: { [weak self] in self?.selected = $0 })
        }
    }

    private func coverView() -> NSView {
        if let confirmation = confirmation {
            let column = Column()
            column.insets = NSEdgeInsets(top: 40, left: 24, bottom: 24, right: 24)
            column.add(box(confirmation))
            return ScrollPane(column, label: copy.title, maximumWidth: 560)
        }
        if phase == .unlocking {
            return HistoryTouchView(preview: previewsHistoryTouch, cancelTitle: copy.cancel) { [weak self] in
                self?.lockNow(OSHIOKI_LEDGER_LOCK_BUTTON)
            }
        }
        var buttons: [Button] = []
        if let handoff = handoff, phase == .handoff {
            buttons.append(handoffButton("Review request", token: handoff, skip: false))
            buttons.append(handoffButton("Skip on this Mac", token: handoff, skip: true))
        } else if let action = action, phase != .approval {
            let button = Button(action, kind: .primary) { [weak self] in
                guard let self = self else { return }
                if self.phase == .unreadable {
                    self.askFirst(self.copy.resetConfirmation) { self.ask(OSHIOKI_LEDGER_REQUEST_RESET) }
                } else {
                    self.askToUnlock()
                }
            }
            buttons.append(button)
        }
        let symbols: [Phase: String] = [.approval: "hand.raised", .handoff: "hand.raised", .unreadable: "exclamationmark.triangle"]
        return MessageView(cover, symbol: symbols[phase] ?? "lock", buttons: buttons)
    }

    func attachHistorySensor(_ sensor: NSView, cancel: @escaping () -> Void) -> Bool {
        guard phase == .unlocking, let touch = root.body as? HistoryTouchView, touch.stopSensor == nil else { return false }
        embeddedUnlock = true
        touch.stopSensor = cancel
        touch.attach(sensor)
        root.layoutSubtreeIfNeeded()
        return true
    }

    private func handoffButton(_ title: String, token: UInt64, skip: Bool) -> Button {
        let generation = handoffGeneration
        let button = Button(title, kind: skip ? .normal : .primary) { [weak self] in
            guard let self = self, self.handoffGeneration == generation else { return }
            self.pressHandoff(token, skip: skip)
        }
        // VoiceOver addresses this specific element. Accept presses only
        // from the current cover, even if a redraw used the same token.
        button.accessibilityPress = { [weak self] in
            guard let self = self, self.handoffGeneration == generation, self.handoff == token,
                  ProcessInfo.processInfo.systemUptime > self.handoffSince else { return false }
            self.handoffAction(token, skip: skip, timestamp: ProcessInfo.processInfo.systemUptime, mouse: false)
            return true
        }
        return button
    }

    private func connections(_ contents: Contents) -> Column {
        let column = page()
        for (index, card) in contents.cards.enumerated() {
            if index > 0 { column.add(Rule(), gap: 20) }
            column.add(Heading(card.title, symbol: card.symbol, size: 15), gap: index > 0 ? 20 : 0)
            for group in card.groups {
                if let title = group.title {
                    column.add(Label(title, .systemFont(ofSize: 12, weight: .medium), Palette.muted, wraps: true), gap: 12)
                }
                for (row, item) in group.rows.enumerated() { column.add(FieldRow(item), gap: row == 0 ? 4 : 0) }
                if let note = group.note {
                    column.add(Label(note, .systemFont(ofSize: 12), Palette.muted, wraps: true), gap: 6)
                }
            }
        }
        if !contents.noConnections.title.isEmpty {
            column.add(Rule(), gap: 20)
            column.add(Label(contents.noConnections.title, .systemFont(ofSize: 15, weight: .semibold), Palette.ink, wraps: true), gap: 20)
            column.add(Label(contents.noConnections.message, .systemFont(ofSize: 13), Palette.muted, wraps: true), gap: 4)
        }
        column.add(Rule(), gap: 20)
        column.add(Label(contents.connectionsNote, .systemFont(ofSize: 12), Palette.muted, wraps: true), gap: 14)
        return column
    }

    private func settings(_ contents: Contents) -> Column {
        let column = page()
        column.insets.top = 8
        for notice in contents.notices { column.add(Notice(notice), gap: 10) }
        if !contents.notices.isEmpty { column.add(Rule(), gap: 12) }
        for (index, setting) in contents.settings.enumerated() {
            if index > 0 { column.add(Rule()) }
            let control: NSView
            if setting.choices.isEmpty {
                control = Switch(setting.label, help: setting.help, on: setting.value != 0) { [weak self] on in
                    self?.ask(OSHIOKI_LEDGER_REQUEST_CHANGE, index, on ? 1 : 0)
                }
            } else {
                let current = setting.choices.firstIndex { $0.value == setting.value } ?? 0
                control = Popup(setting.label, setting.choices.map(\.label), selected: current) { [weak self] picked in
                    guard let self = self, setting.choices.indices.contains(picked), picked != current else { return }
                    let choice = setting.choices[picked]
                    let change = { self.ask(OSHIOKI_LEDGER_REQUEST_CHANGE, index, Int(choice.value)) }
                    guard choice.confirmation != nil else { return change() }
                    self.askFirst(choice.confirmation, change)
                }
                control.setAccessibilityHelp(setting.help)
            }
            control.identifier = .init("setting-\(index)")
            column.add(SettingRow(label: setting.label, help: setting.help, control: control))
        }
        column.add(Rule())
        let prefs = Button("Configure", symbol: "slider.horizontal.3") { [weak self] in
            self?.openSafetyFilter()
        }
        prefs.identifier = .init("preferences")
        column.add(SettingRow(
            label: "Safety filter & openers",
            help: "Configure Jev or CLI safety filters, per-host policies, and session openers.",
            control: prefs
        ))
        column.add(Rule())
        if let confirmation = confirmation {
            column.add(box(confirmation), gap: 16)
        } else {
            let delete = Button(copy.deleteLabel, symbol: "trash", kind: .danger) { [weak self] in
                guard let self = self else { return }
                self.askFirst(self.copy.deleteConfirmation) { self.ask(OSHIOKI_LEDGER_REQUEST_DELETE) }
            }
            delete.identifier = .init("delete")
            column.add(ButtonRow([delete]), gap: 16)
            column.add(Label(copy.deleteHelp, .systemFont(ofSize: 12), Palette.muted, wraps: true), gap: 8)
        }
        return column
    }

    private func page() -> Column {
        let column = Column()
        column.insets = NSEdgeInsets(top: 20, left: 24, bottom: 28, right: 24)
        return column
    }

    private func settingsMenus() -> [NSPopUpButton] {
        func popups(_ view: NSView) -> [NSPopUpButton] {
            view.subviews.flatMap { ($0 as? NSPopUpButton).map { [$0] } ?? popups($0) }
        }
        return root.body.map(popups) ?? []
    }

    // MARK: Confirmation

    private func askFirst(_ question: Confirmation?, _ then: @escaping () -> Void) {
        guard let question = question else { return }
        confirmation = question
        confirmed = then
        rebuild()
    }

    func openFirstConfirmation() {
        if phase == .unreadable {
            askFirst(copy.resetConfirmation) {}
        } else if section == 2 {
            askFirst(copy.deleteConfirmation) {}
        }
    }

    private func box(_ confirmation: Confirmation) -> ConfirmationBox {
        ConfirmationBox(confirmation, cancel: copy.cancel, onCancel: { [weak self] in self?.dismissConfirmation() },
                        onConfirm: { [weak self] in
                            let then = self?.confirmed
                            self?.dismissConfirmation()
                            then?()
                        })
    }

    private func dismissConfirmation() {
        confirmation = nil
        confirmed = nil
        rebuild()
    }

    // MARK: Focus and speech

    private func restoreFocus(_ identifier: NSUserInterfaceItemIdentifier?, _ caret: NSRange?) {
        func find<Found: NSView>(_ view: NSView?, _ matching: (NSView) -> Bool) -> Found? {
            guard let view = view else { return nil }
            if matching(view), let found = view as? Found { return found }
            for child in view.subviews {
                if let found: Found = find(child, matching) { return found }
            }
            return nil
        }
        let target: NSView?
        if let box: ConfirmationBox = find(root.body, { $0 is ConfirmationBox }) {
            // Return and Space answer "Cancel" until the user moves on.
            box.scrollToVisible(box.bounds)
            target = box.cancel
        } else if let identifier = identifier, let same: NSView = find(root.body, { $0.identifier == identifier }) {
            target = same
        } else if let pane = root.body as? ActivityPane {
            target = caret == nil || pane.field.isHidden ? pane.table : pane.field
        } else if let message = root.body as? MessageView {
            target = message.firstButton
        } else if let touch = root.body as? HistoryTouchView {
            target = touch.cancel
        } else {
            target = root.body
        }
        window.makeFirstResponder(target)
        if let caret = caret, let editor = editor, target is NSSearchField,
           NSMaxRange(caret) <= (editor.string as NSString).length { editor.setSelectedRange(caret) }
    }

    /// Speaks only states, never anything from a receipt.
    private func announce() {
        guard window.isKeyWindow else { return }
        let words: String
        if let touch = root.body as? HistoryTouchView {
            words = "\(touch.heading.stringValue). \(touch.detail.stringValue)"
        } else {
            words = phase == .unlocked ? copy.sections[section] : "\(cover.title). \(cover.message)"
        }
        NSAccessibility.post(element: window, notification: .announcementRequested,
                             userInfo: [.announcement: words, .priority: NSAccessibilityPriorityLevel.medium.rawValue])
    }

    // MARK: Offscreen

    func prepare(_ options: OshiokiLedgerRender) {
        if let contents = contents, contents.receipts.indices.contains(options.selected) {
            selected = contents.receipts[options.selected].id
        }
        search = Search(text: text(options.search), outcome: options.outcome, service: 0)
        section = phase == .unlocked && copy.sections.indices.contains(Int(options.section)) ? Int(options.section) : 0
        if options.preferences_preview != 0 {
            openSafetyFilter(preview: options.preferences_preview)
            return
        }
        rebuild()
        if options.confirming { openFirstConfirmation() }
        if options.reading { (root.body as? ActivityPane)?.startReading() }
    }
}

/// The mark from the logo, as a template that follows the menu bar's color.
func menuBarImage() -> NSImage {
    let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
        // The logo's own proportions: stems lean 14 degrees, and the lower
        // bar sits slightly to the left of the upper one.
        NSColor.black.setStroke()
        func stroke(_ from: NSPoint, _ to: NSPoint, width: CGFloat) {
            let line = NSBezierPath()
            line.move(to: from)
            line.line(to: to)
            line.lineWidth = width
            line.lineCapStyle = .round
            line.stroke()
        }
        for x in [6.9, 11.1] as [CGFloat] {
            stroke(NSPoint(x: x - 1.45, y: 3.1), NSPoint(x: x + 1.45, y: 14.9), width: 2)
        }
        for (x, y) in [(8.63, 6.6), (9.37, 11.4)] as [(CGFloat, CGFloat)] {
            stroke(NSPoint(x: x - 4.6, y: y), NSPoint(x: x + 4.6, y: y), width: 1.9)
        }
        return true
    }
    image.isTemplate = true
    return image
}
