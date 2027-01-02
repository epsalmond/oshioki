// Compiled together with the shipping Ledger sources, so it drives the real
// window. Nothing is ever ordered onto the screen, and no key, touch or agent
// is involved. Run it with scripts/test-mac-ledger-window.
import AppKit

private let canary = "canary-7f3a"
@MainActor private var requests: [[Int32]] = []
@MainActor private var checks = 0

@MainActor private func require(_ condition: Bool, _ message: String, line: UInt = #line) {
    checks += 1
    guard !condition else { return }
    FileHandle.standardError.write(Data("ledger window: line \(line): \(message)\n".utf8))
    exit(1)
}

/// Stands in for the approval window, which is written in Objective-C.
@objc(OshiokiSealPanel) private final class FakeApproval: NSPanel {
    var pretendsToBeVisible = false
    override var isVisible: Bool { pretendsToBeVisible }
}

private final class ThrowingCoverResponder: NSView {
    var throwOnResign = false
    override var acceptsFirstResponder: Bool { true }
    override func resignFirstResponder() -> Bool {
        if throwOnResign {
            throwOnResign = false
            NSException(name: .internalInconsistencyException, reason: "test cover", userInfo: nil).raise()
        }
        return super.resignFirstResponder()
    }
}

/// Keeps every C string of a fixture alive while the window copies it.
private final class Strings {
    private var kept: [UnsafeMutablePointer<CChar>] = []
    func callAsFunction(_ value: String) -> UnsafePointer<CChar> {
        let pointer = strdup(value)!
        kept.append(pointer)
        return UnsafePointer(pointer)
    }
    deinit { kept.forEach { free($0) } }
}

private func withArray<T, R>(_ items: [T], _ body: (UnsafePointer<T>?, Int) -> R) -> R {
    items.withUnsafeBufferPointer { body($0.baseAddress, $0.count) }
}

@MainActor private func makeController(benchmark: Bool = false) -> LedgerController {
    let s = Strings()
    let copy: Copy = withArray([s("All outcomes"), s("Signed here")] as [UnsafePointer<CChar>?]) { outcomes, outcomeCount in
        withArray([s("All services"), s("Sudo command")] as [UnsafePointer<CChar>?]) { services, serviceCount in
            var raw = OshiokiLedgerCopy()
            raw.title = s("Oshioki")
            raw.sections = (s("Activity"), s("Connections"), s("Settings"))
            raw.lock = s("Lock")
            raw.locked = s("Locked")
            raw.cancel = s("Cancel")
            raw.search = s("Search activity")
            raw.outcomes = outcomes
            raw.outcome_count = outcomeCount
            raw.services = services
            raw.service_count = serviceCount
            raw.no_matches = OshiokiLedgerMessage(title: s("No matches"), message: s("Try again"))
            raw.locked_message = OshiokiLedgerMessage(title: s("Oshioki is locked"), message: s("Unlock"))
            raw.approval_waiting = OshiokiLedgerMessage(title: s("Approval waiting"), message: s("Answer first"))
            raw.unlock = s("Unlock with Touch ID")
            raw.delete_label = s("Delete history…")
            raw.delete_help = s("Deletes everything")
            raw.delete_confirmation = OshiokiLedgerConfirmation(title: s("Delete?"), message: s("Gone"), confirm: s("Delete history"))
            raw.reset_confirmation = OshiokiLedgerConfirmation(title: s("Reset?"), message: s("Gone"), confirm: s("Reset history"))
            return Copy(raw)
        }
    }
    var callbacks = OshiokiLedgerCallbacks(
        request: { kind, a, b in
            MainActor.assumeIsolated {
                if kind != Int32(OSHIOKI_LEDGER_FOCUS) { requests.append([kind, a, b]) }
            }
        },
        matches: { index, text, outcome, _ in
            let typed = String(cString: text!)
            return (typed.isEmpty || typed == "\(index)") && outcome == 0
        })
    if benchmark {
        callbacks.matches = { index, text, _, _ in
            MainActor.assumeIsolated {
                let query = String(cString: text!).lowercased()
                return performanceReceipts[index].searchable.map { $0.lowercased() }.contains { $0.contains(query) }
            }
        }
    }
    let controller = LedgerController(copy: copy, callbacks: callbacks)
    controller.configureWindow()
    return controller
}

private struct PerformanceReceipt {
    let host: String
    let day: String
    let time: String
    let command: String
    let metadata: [(String, String)]

    var summary: String { "\(host) · rsync" }
    var title: String { "Sudo command on \(host)" }
    var searchable: [String] { ["Signed here", summary, title, command, day, time] + metadata.map(\.1) }

    init(_ index: Int, day: String) {
        host = index.isMultiple(of: 4) ? "build-\(index % 18)" : "build-x\(index % 18)"
        self.day = day
        time = String(format: "%02d:%02d", 18 - index % 8, 59 - index % 60)
        let filter = index == 0 || index % 5 == 1
            ? (0..<96).map { "--filter='- build/targets/packages/shared-\($0)/cache/'" }.joined(separator: " ") + " "
            : ""
        command = "/opt/homebrew/bin/rsync -a --checksum \(filter)releases/ /srv/backup/releases/"
        metadata = [
            ("Host", host), ("Requested by", "operator (UID 501)"),
            ("Target account", "root (UID 0)"), ("Working folder", "/Users/operator/projects/deployment"),
            ("Service", "Sudo command"), ("Time", "\(day) \(time) UTC"),
            ("Decision", "Approve"), ("Delivery", "Sent"), ("Received over", "Local socket"),
        ]
    }
}

private let performanceReceipts = (0..<1_000).map { index in
    let days = ["Fri 25", "Thu 24", "Wed 23", "Tue 22", "Mon 21", "Sun 20", "Sat 19"]
    return PerformanceReceipt(index, day: "\(days[index / 150]) Dec 2026")
}

/// Every private string contains the canary, so one left anywhere is found.
@MainActor private func unlock(_ controller: LedgerController, receipts count: Int = 3, long: Bool = false,
                               benchmark: Bool = false, measure: ((Double) -> Void)? = nil) {
    let s = Strings()
    let tail = long ? String(repeating: "Wمx-", count: 900) : ""
    let row = OshiokiLedgerRow(label: s("Host"), value: s("\(canary) host\(tail)"), note: s("\(canary) note"), symbol: s("display"))
    let receiptRows = benchmark ? performanceReceipts.prefix(count).flatMap { fixture in
        fixture.metadata.map { OshiokiLedgerRow(label: s($0.0), value: s($0.1), note: nil, symbol: nil) }
    } : []
    withArray(receiptRows + [row]) { rows, rowCount in
        let receipts: [OshiokiLedgerReceipt] = (0..<count).map { index in
            var raw = OshiokiLedgerReceipt()
            raw.id = UInt64(index + 1)
            raw.day = s("\(canary) day \(index / 2)")
            raw.time = s("09:4\(index % 10)")
            raw.row_title = s("\(canary) outcome \(index)")
            raw.row_summary = s("\(canary) summary\(tail)")
            raw.title = s("\(canary) title\(tail)")
            raw.statement = s("\(canary) statement")
            raw.command_label = s("Command")
            raw.command = s("\(canary) command\(tail)")
            raw.symbol = s("checkmark.circle")
            raw.rows = rows?.advanced(by: rowCount - 1)
            raw.row_count = 1
            if benchmark {
                let fixture = performanceReceipts[index]
                raw.day = s(fixture.day)
                raw.time = s(fixture.time)
                raw.row_title = s("Signed here")
                raw.row_summary = s(fixture.summary)
                raw.title = s(fixture.title)
                raw.statement = s("This Mac signed a decision for this request.")
                raw.command = s(fixture.command)
                raw.rows = rows?.advanced(by: index * fixture.metadata.count)
                raw.row_count = fixture.metadata.count
            }
            return raw
        }
        let group = OshiokiLedgerGroup(title: s("\(canary) group"), note: s("\(canary) note"),
                                     rows: rows?.advanced(by: rowCount - 1), row_count: 1)
        let shorter = OshiokiLedgerChoice(label: s("1 day"), confirmation: OshiokiLedgerConfirmation(title: s("Shorten?"), message: s("Gone"), confirm: s("Delete older")), value: 1)
        let current = OshiokiLedgerChoice(label: s("7 days"), confirmation: OshiokiLedgerConfirmation(), value: 7)
        let longer = OshiokiLedgerChoice(label: s("30 days"), confirmation: OshiokiLedgerConfirmation(), value: 30)
        withArray([group]) { groups, groupCount in
            withArray([OshiokiLedgerCard(title: s("\(canary) card\(tail)"), symbol: s("display"), groups: groups, group_count: groupCount)]) { cards, cardCount in
                withArray([shorter, current, longer]) { choices, choiceCount in
                    let settings = [
                        OshiokiLedgerSetting(label: s("Save receipts"), help: s("Help"), choices: nil, choice_count: 0, value: 1),
                        OshiokiLedgerSetting(label: s("Keep for"), help: s("Help"), choices: choices, choice_count: choiceCount, value: 7),
                    ]
                    withArray(settings) { settings, settingCount in
                        withArray([s("\(canary) notice")] as [UnsafePointer<CChar>?]) { notices, noticeCount in
                            withArray(receipts) { receipts, receiptCount in
                                var raw = OshiokiLedgerContents()
                                raw.notices = notices
                                raw.notice_count = noticeCount
                                raw.receipts = receipts
                                raw.receipt_count = receiptCount
                                raw.cards = cards
                                raw.card_count = cardCount
                                raw.connections_note = s("\(canary) footnote")
                                raw.settings = settings
                                raw.setting_count = settingCount
                                withUnsafePointer(to: &raw) { contents in
                                    var screen = OshiokiLedgerScreen()
                                    screen.state = Int32(OSHIOKI_LEDGER_UNLOCKED)
                                    screen.contents = contents
                                    let start = DispatchTime.now().uptimeNanoseconds
                                    autoreleasepool { controller.apply(screen) }
                                    if let measure = measure {
                                        controller.root.layoutSubtreeIfNeeded()
                                        measure(Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@MainActor private func cover(_ controller: LedgerController, _ state: Int, action: String? = nil) {
    let s = Strings()
    controller.apply(OshiokiLedgerScreen(state: Int32(state), message: OshiokiLedgerMessage(title: s("Cover"), message: s("Words")),
                                         action: action.map { s($0) }, contents: nil, handoff: 0))
}

@MainActor private func views(_ root: NSView?) -> [NSView] {
    guard let root = root else { return [] }
    return [root] + root.subviews.flatMap { views($0) }
}

/// Everything a view shows, says to VoiceOver or keeps as a tool tip.
@MainActor private func words(_ controller: LedgerController) -> String {
    let frame = controller.window.contentView?.superview
    return views(frame).flatMap { view -> [String] in
        var found = [view.toolTip, view.accessibilityLabel(), view.accessibilityHelp(),
                     view.accessibilityValue() as? String].compactMap { $0 }
        if let field = view as? NSTextField { found += [field.stringValue, field.placeholderString ?? ""] }
        if let button = view as? NSButton { found.append(button.title) }
        if let editor = view as? NSText { found.append(editor.string) }
        return found
    }.joined(separator: "\n") + controller.window.title
}

@MainActor private func press(_ controller: LedgerController, _ title: String, line: UInt = #line) {
    let button = views(controller.root).compactMap { $0 as? NSButton }.first { $0.title == title }
    require(button != nil, "no button named \(title)", line: line)
    button?.performClick(nil)
}

@MainActor private func key(_ characters: String, code: UInt16 = 0, flags: NSEvent.ModifierFlags = [],
                            _ window: NSWindow) -> NSEvent {
    NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: flags, timestamp: 0,
                     windowNumber: window.windowNumber, context: nil, characters: characters,
                     charactersIgnoringModifiers: characters, isARepeat: false, keyCode: code)!
}

private let lockRequest = Int32(OSHIOKI_LEDGER_REQUEST_LOCK)

@MainActor private func everyOtherStateClears() {
    let states = [OSHIOKI_LEDGER_LOCKED, OSHIOKI_LEDGER_UNLOCKING, OSHIOKI_LEDGER_APPROVAL,
                  OSHIOKI_LEDGER_REFUSED, OSHIOKI_LEDGER_UNREADABLE, 99]
    for section in 0..<3 {
        for state in states {
            let controller = makeController()
            weak var oldPane: NSView?
            weak var oldEditor: NSText?
            autoreleasepool {
                unlock(controller)
                controller.show(section: section)
                if section < 2 { require(words(controller).contains(canary), "the fixture is not shown") }
                if section == 0, let pane = controller.root.body as? ActivityPane {
                    require(controller.selected == 1, "the newest receipt is not selected")
                    controller.window.makeFirstResponder(pane.field)
                    pane.field.currentEditor()?.insertText("2 \(canary)")
                    require(controller.search.text.contains(canary), "typing did not search")
                    oldEditor = pane.field.currentEditor()
                    require(oldEditor is PrivateFieldEditor, "search uses the shared field editor")
                }
                oldPane = controller.root.body
                cover(controller, state, action: "Unlock with Touch ID")
            }
            require(controller.contents == nil, "state \(state) kept the contents")
            require(controller.search.isEmpty && controller.selected == nil, "state \(state) kept the search or selection")
            require(!words(controller).contains(canary), "state \(state) still shows private text")
            // Let AppKit's deferred work release what it holds.
            autoreleasepool { _ = RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.02)) }
            require(oldPane == nil, "state \(state) kept section \(section)'s views alive")
            require(oldEditor?.string.contains(canary) != true, "the field editor kept the search")
            require(controller.window.undoManager == nil, "the window has an undo history")
            controller.remove()
        }
    }
}

@MainActor private func lockingItselfClearsFirst() {
    for (reason, act) in [
        (OSHIOKI_LEDGER_LOCK_BUTTON, { press($0, "Lock") }),
        (OSHIOKI_LEDGER_LOCK_CLOSED, { $0.windowWillClose(Notification(name: NSWindow.willCloseNotification)) }),
        (OSHIOKI_LEDGER_LOCK_FOCUS, { $0.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification)) }),
    ] as [(Int, (LedgerController) -> Void)] {
        let controller = makeController()
        unlock(controller)
        requests = []
        act(controller)
        require(requests == [[lockRequest, Int32(reason), 0]], "lock was not reported once")
        require(controller.phase == .locked && controller.contents == nil, "the window waited to be told to lock")
        require(!words(controller).contains(canary), "a lock left private text")
        controller.lockNow(reason)
        require(requests.count == 1, "a second lock was reported")
        controller.remove()
    }
}

/// The user may have moved to another app during the unlock.
@MainActor private func contentsWaitForTheKeyboard() {
    let controller = makeController()
    controller.needsKeyboard = true
    let wait = { (seconds: TimeInterval) in
        let end = Date(timeIntervalSinceNow: seconds)
        while Date() < end { _ = RunLoop.main.run(mode: .default, before: end) }
    }
    requests = []
    unlock(controller)
    require(controller.phase != .unlocked && !words(controller).contains(canary), "contents did not wait")
    press(controller, "Unlock with Touch ID")
    require(requests.isEmpty, "a second unlock was asked for")
    controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification))
    require(controller.phase == .unlocked && words(controller).contains(canary), "contents never appeared")
    wait(1.1)
    require(controller.phase == .unlocked && requests.isEmpty, "an old deadline locked the window")

    cover(controller, OSHIOKI_LEDGER_LOCKED)
    unlock(controller)
    cover(controller, OSHIOKI_LEDGER_APPROVAL)
    controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification))
    require(controller.contents == nil && !words(controller).contains(canary), "a request left contents waiting")

    cover(controller, OSHIOKI_LEDGER_LOCKED)
    unlock(controller)
    wait(0.6)
    unlock(controller) // A refresh does not extend the wait.
    wait(0.6)
    require(requests == [[lockRequest, Int32(OSHIOKI_LEDGER_LOCK_FOCUS), 0]], "nobody looked, but it did not lock")
    controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification))
    require(controller.phase == .locked && !words(controller).contains(canary), "contents outlived the deadline")
    controller.remove()
}

@MainActor private func theWindowOnlyAsks() {
    let controller = makeController()
    requests = []
    press(controller, "Unlock with Touch ID")
    press(controller, "Unlock with Touch ID")
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_UNLOCK), 0, 0]], "one unlock was not asked for once")
    require(controller.phase == .locked, "asking changed the state")
    // Closing before the owner answers still withdraws the request.
    controller.windowWillClose(Notification(name: NSWindow.willCloseNotification))
    require(requests.last == [lockRequest, Int32(OSHIOKI_LEDGER_LOCK_CLOSED), 0], "closing left an unlock wanted")

    unlock(controller)
    controller.show(section: 2)
    requests = []
    let toggle = views(controller.root).compactMap { $0 as? Switch }.first!
    toggle.performClick(nil)
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_CHANGE), 0, 0]], "the switch did not ask to turn off")
    require(toggle.accessibilityValue() as? Int == 1, "the switch showed a value it was not given")
    requests = []
    require(toggle.accessibilityPerformPress(), "the switch refused Accessibility press")
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_CHANGE), 0, 0]], "Accessibility press did not ask to turn off")

    requests = []
    let pick = { (index: Int) in
        let popup = views(controller.root).compactMap { $0 as? Popup }.first!
        popup.selectItem(at: index)
        _ = popup.sendAction(popup.action, to: popup.target)
    }
    pick(2)
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_CHANGE), 1, 30]], "longer retention did not ask at once")
    requests = []
    pick(0)
    require(requests.isEmpty, "shorter retention skipped its confirmation")
    require((controller.window.firstResponder as? Button)?.title == "Cancel", "Cancel is not the default answer")
    press(controller, "Cancel")
    require(requests.isEmpty, "Cancel changed something")
    pick(0)
    press(controller, "Delete older")
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_CHANGE), 1, 1]], "the confirmed change was not sent")

    requests = []
    press(controller, "Delete history…")
    require(requests.isEmpty, "deletion skipped its confirmation")
    controller.window.cancelOperation(nil)
    require(!views(controller.root).contains { $0 is ConfirmationBox }, "Escape did not cancel deletion")
    press(controller, "Delete history…")
    press(controller, "Delete history")
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_DELETE), 0, 0]], "deletion was not sent once")

    cover(controller, OSHIOKI_LEDGER_UNREADABLE, action: "Reset history…")
    requests = []
    press(controller, "Reset history…")
    require(requests.isEmpty, "reset skipped its confirmation")
    press(controller, "Reset history")
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_RESET), 0, 0]], "reset was not sent once")
    controller.remove()
}

@MainActor private func accessibilitySearchFiltersReceipts() {
    let controller = makeController()
    unlock(controller)
    guard let activity = controller.root.body as? ActivityPane else {
        require(false, "Ledger did not show Activity")
        return
    }
    activity.field.setAccessibilityValue("no matching receipt")
    require(activity.search.text == "no matching receipt" && activity.table.numberOfRows == 0,
            "Accessibility changed the field without applying its search")
    controller.remove()
}

@MainActor private func searchTextClearsTheButtons() {
    let controller = makeController()
    unlock(controller)
    let window = controller.window
    let pane = controller.root.body as! ActivityPane
    let field = pane.field
    controller.root.layoutSubtreeIfNeeded()
    field.stringValue = "example"
    let clear = field.cancelButtonBounds
    require(field.searchButtonBounds.width > 0 && clear.width > 0, "the search buttons have no geometry")

    func requireRoom(_ rect: NSRect, _ state: String) {
        let icon = field.searchButtonBounds
        let currentClear = field.cancelButtonBounds
        let trailing = currentClear.isEmpty ? clear : currentClear
        require(rect.width > 0 && rect.minX >= icon.maxX && rect.maxX <= trailing.minX,
                "\(state) overlaps the search or clear button: \(rect), buttons \(icon) and \(trailing)")
    }

    func requireEditorRoom(_ state: String) {
        let editor = field.currentEditor() as! NSTextView
        let viewport = (editor.superview as? NSClipView) ?? editor
        requireRoom(field.convert(viewport.bounds, from: viewport), state)
    }

    for value in ["", "example"] {
        field.stringValue = value
        requireRoom(field.searchTextBounds, value.isEmpty ? "placeholder" : "displayed text")
        require(window.makeFirstResponder(field), "search refuses keyboard focus")
        requireEditorRoom("field editor")
        let editor = field.currentEditor() as! NSTextView
        let typed = "long typed search " + String(repeating: "text ", count: 40)
        editor.insertText(typed, replacementRange: editor.selectedRange())
        require(editor.string.contains(typed), "the field editor did not accept the long search")
        requireEditorRoom("field editor after typing")
        window.makeFirstResponder(pane.table)
    }
    controller.remove()
}

@MainActor private func scrollPaneFitsItsFocusAndTakesPageKeys() {
    let controller = makeController()
    let window = controller.window
    let column = Column()
    column.add(Rule())
    column.insets = NSEdgeInsets(top: 1_000, left: 0, bottom: 0, right: 0)
    let pane = ScrollPane(column, label: "Details")
    controller.root.body = pane
    controller.root.layoutSubtreeIfNeeded()

    let mask = pane.focusRingMaskBounds
    require(!mask.isEmpty && pane.bounds.insetBy(dx: 5, dy: 5).contains(mask),
            "the exterior focus ring has no room inside the pane")
    require(window.makeFirstResponder(pane) && window.firstResponder === pane,
            "the scroll pane refuses the keyboard")
    pane.keyDown(with: key("\u{f72d}", code: 121, flags: [.function], window))
    require(pane.contentView.bounds.minY > 0, "Page Down did not scroll the focused pane")
    pane.keyDown(with: key("\u{f729}", code: 115, flags: [.function], window))
    require(pane.contentView.bounds.minY == 0, "Home did not scroll the focused pane back")
    controller.remove()
}

@MainActor private func onlyKeyboardNavigationShowsThePaneOutline() {
    let controller = makeController()
    unlock(controller)
    controller.show(section: 1)
    let opened = controller.root.body as! ScrollPane
    require(controller.window.firstResponder === opened, "Connections must be able to scroll")
    require(opened.focusRingType == .none, "a section opened without a key drew a pane outline")
    controller.root.tabButtons[2].performClick(nil)
    require((controller.root.body as? ScrollPane)?.focusRingType == NSFocusRingType.none, "a click drew a pane outline")
    require(controller.shortcut(key("2", flags: .command, controller.window)), "Command-2 did not open Connections")
    let pane = controller.root.body as! ScrollPane
    require(pane.focusRingType == .exterior, "a keyboard-selected section lacks its pane outline")
    let window = controller.window
    require(window.makeFirstResponder(pane.previousValidKeyView), "could not focus the view before the pane")
    window.selectNextKeyView(nil)
    require(window.firstResponder === pane && pane.focusRingType == .exterior, "Tab into the pane lacks its outline")
    require(window.makeFirstResponder(pane.nextValidKeyView), "could not focus the view after the pane")
    window.selectPreviousKeyView(nil)
    require(window.firstResponder === pane && pane.focusRingType == .exterior, "Shift-Tab into the pane lacks its outline")
    controller.remove()
}

@MainActor private func touchSheetFocusLossDoesNotLeaveANewHandoff() {
    let controller = makeController()
    controller.beginOpening()
    cover(controller, OSHIOKI_LEDGER_HANDOFF)
    requests = []
    controller.lostApplicationFocus()
    controller.windowDidChangeOcclusionState(Notification(name: NSWindow.didChangeOcclusionStateNotification))
    require(requests.isEmpty, "a touch sheet arriving during a new handoff locked Ledger")
    controller.remove()
}

@MainActor private func reopeningAfterARefusalAsksOnce() {
    let controller = makeController()
    let unlockRequest = [Int32(OSHIOKI_LEDGER_REQUEST_UNLOCK), 0, 0]
    for phase in [OSHIOKI_LEDGER_LOCKED, OSHIOKI_LEDGER_REFUSED] {
        requests = []
        cover(controller, phase, action: "Unlock with Touch ID")
        controller.beginOpening()
        controller.readyAfterOpening()
        controller.readyAfterOpening()
        require(requests == [unlockRequest], "reopening did not ask once")
    }
    for phase in [OSHIOKI_LEDGER_UNREADABLE, OSHIOKI_LEDGER_APPROVAL] {
        requests = []
        cover(controller, phase)
        controller.askAfterOpening()
        require(requests.isEmpty, "reopening asked for an unavailable unlock")
    }
    controller.remove()
}

@MainActor private func approvalCloseRestoresThePreviousCover() {
    let controller = makeController()
    let s = Strings()
    controller.apply(OshiokiLedgerScreen(state: Int32(OSHIOKI_LEDGER_REFUSED),
        message: OshiokiLedgerMessage(title: s("Oshioki is open in a terminal"), message: s("Quit it there first.")),
        action: s("Unlock with Touch ID"), contents: nil, handoff: 0))
    controller.approvalWillShow()
    require(controller.phase == .approval, "approval did not take over Ledger")
    cover(controller, OSHIOKI_LEDGER_LOCKED)
    require(controller.phase == .approval, "an update displaced the live approval cover")
    controller.approvalDidClose()
    require(controller.phase == .refused && words(controller).contains("Oshioki is open in a terminal"),
            "lost the previous terminal-owner refusal")
    controller.approvalWillShow()
    controller.approvalDidClose(hasViewer: true)
    require(controller.phase == .approval, "a fallback displaced the active viewer's approval cover")
    cover(controller, OSHIOKI_LEDGER_LOCKED)
    require(controller.phase == .locked, "the resync did not replace the forced cover")
    controller.beginOpening()
    requests = []
    controller.readyAfterOpening()
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_UNLOCK), 0, 0]], "the restored menu action did not ask")
    controller.remove()
}

@MainActor private func touchSheetCanTakeFocusWithoutCancellingUnlock() {
    let controller = makeController()
    cover(controller, OSHIOKI_LEDGER_UNLOCKING)
    requests = []
    controller.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification))
    require(controller.phase == .unlocking && requests.isEmpty, "focus loss cancelled an in-flight touch")
    controller.remove()
}

@MainActor private func handoffNeedsFreshInputAndTheCurrentToken() {
    let controller = makeController()
    let strings = Strings()
    let copy = OshiokiLedgerMessage(title: strings("2 requests waiting"), message: strings("Skip ends these requests"))
    let earlier = ProcessInfo.processInfo.systemUptime - 1
    controller.recordMouseDown(earlier)
    controller.apply(OshiokiLedgerScreen(state: Int32(OSHIOKI_LEDGER_HANDOFF), message: copy,
                                         action: nil, contents: nil, handoff: 8))
    requests = []
    let later = ProcessInfo.processInfo.systemUptime + 1
    controller.handoffAction(8, skip: true, timestamp: earlier, mouse: false)
    controller.handoffAction(8, skip: true, timestamp: later, mouse: true)
    controller.handoffAction(7, skip: true, timestamp: later, mouse: false)
    require(requests.isEmpty, "an old key, mouse-down or handoff could skip a request")
    require(views(controller.root.body).contains { ($0 as? NSButton)?.title == "Review request" }, "review button missing")
    require(views(controller.root.body).contains { ($0 as? NSButton)?.title == "Skip on this Mac" }, "skip button missing")
    controller.handoffAction(8, skip: false, timestamp: later, mouse: false)
    controller.recordMouseDown(later)
    controller.handoffAction(8, skip: true, timestamp: later, mouse: true)
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_REVIEW), 8, 0],
                         [Int32(OSHIOKI_LEDGER_REQUEST_SKIP), 8, 0]], "fresh actions lost their token")
    let old = views(controller.root.body).compactMap { $0 as? Button }.first { $0.title == "Skip on this Mac" }!
    controller.apply(OshiokiLedgerScreen(state: Int32(OSHIOKI_LEDGER_HANDOFF), message: copy,
                                         action: nil, contents: nil, handoff: 8))
    let buttons = views(controller.root.body).compactMap { $0 as? Button }
    requests = []
    require(!old.accessibilityPerformPress(), "a queued VoiceOver action skipped a redrawn cover")
    require(buttons.first { $0.title == "Review request" }!.accessibilityPerformPress(), "VoiceOver review failed")
    require(buttons.first { $0.title == "Skip on this Mac" }!.accessibilityPerformPress(), "VoiceOver skip failed")
    require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_REVIEW), 8, 0],
                         [Int32(OSHIOKI_LEDGER_REQUEST_SKIP), 8, 0]], "VoiceOver did not send the current token")
    controller.remove()
}

@MainActor private func sessionNotificationsWipeAndReportTheirReason() {
    let controller = makeController()
    let notice = Notification(name: Notification.Name("test"))
    let cases: [(Int, (Notification) -> Void)] = [
        (OSHIOKI_LEDGER_LOCK_SCREEN, controller.screenLocked),
        (OSHIOKI_LEDGER_LOCK_SLEEP, controller.sleep),
        (OSHIOKI_LEDGER_LOCK_DISPLAY_SLEEP, controller.displaySleep),
        (OSHIOKI_LEDGER_LOCK_USER_SWITCH, controller.userSwitch),
        (OSHIOKI_LEDGER_LOCK_SHUTDOWN, controller.shutdown),
    ]
    for (reason, send) in cases {
        unlock(controller)
        requests = []
        send(notice)
        require(controller.phase == .locked && controller.contents == nil, "a session change kept receipts")
        require(requests == [[Int32(OSHIOKI_LEDGER_REQUEST_LOCK), Int32(reason), 0]], "wrong lock reason")
    }
    unlock(controller)
    controller.approvalWillShow()
    require(controller.phase == .approval && controller.contents == nil && !controller.window.canBecomeKey,
            "the Seal cover did not clear receipts and give up focus")
    controller.remove()
}

@MainActor private func approvalsKeepTheKeyboard() {
    let controller = makeController()
    unlock(controller)
    controller.show(section: 2)
    press(controller, "Delete history…")
    require(controller.window.canBecomeKey, "an unlocked window cannot take the keyboard")
    requests = []
    cover(controller, OSHIOKI_LEDGER_APPROVAL, action: "Unlock with Touch ID")
    require(!controller.window.canBecomeKey && !controller.window.canBecomeMain, "the window can take an approval's keyboard")
    require(!views(controller.root).contains { $0 is ConfirmationBox }, "a confirmation outlived the request")
    require(!views(controller.root.body).contains { $0 is NSButton }, "an approval offers a button here")
    controller.window.cancelOperation(nil)
    require(requests.isEmpty, "Escape did something during an approval")

    // Even before the state arrives, an approval on screen is enough.
    cover(controller, OSHIOKI_LEDGER_LOCKED)
    let approval = FakeApproval(contentRect: NSRect(x: 0, y: 0, width: 10, height: 10), styleMask: .borderless,
                                backing: .buffered, defer: true)
    require(controller.window.canBecomeKey, "a hidden approval blocks the window")
    approval.pretendsToBeVisible = true
    require(!controller.window.canBecomeKey, "the window ignores a visible approval")
    approval.pretendsToBeVisible = false
    require(controller.window.level == .normal, "the window can cover an approval")
    controller.remove()
}

@MainActor private func nothingIsKept() {
    let controller = makeController()
    let window = controller.window
    require(!window.isRestorable && window.restorationClass == nil, "the window can be restored")
    require(window.frameAutosaveName.isEmpty, "the window saves its frame")
    require(window.sharingType == .none, "the window can be captured")
    require(!window.styleMask.contains(.miniaturizable), "the Dock can keep a thumbnail")
    require(window.tabbingMode == .disallowed && window.isExcludedFromWindowsMenu, "the window is listed elsewhere")
    unlock(controller)
    let pane = controller.root.body as! ActivityPane
    require(pane.field.recentsAutosaveName == nil && pane.field.maximumRecents == 0 && pane.field.searchMenuTemplate == nil,
            "the search field keeps recent searches")
    require(pane.table.autosaveName == nil, "the list saves its state")
    window.makeFirstResponder(pane.field)
    let editor = pane.field.currentEditor() as! PrivateFieldEditor
    require(!editor.allowsUndo && editor.undoManager == nil, "search has an undo history")
    require(!editor.isContinuousSpellCheckingEnabled && !editor.isGrammarCheckingEnabled &&
            !editor.isAutomaticSpellingCorrectionEnabled && !editor.isAutomaticTextCompletionEnabled &&
            !editor.isAutomaticTextReplacementEnabled && editor.enabledTextCheckingTypes == 0, "search is spell checked")
    require(editor.validRequestor(forSendType: .string, returnType: nil) == nil, "search offers services")
    require(editor.menu(for: key("a", window)) == nil, "search has a context menu")
    let pasteboard = NSPasteboard.general.changeCount
    editor.string = canary
    editor.selectAll(nil)
    editor.copy(nil)
    editor.cut(nil)
    for delete in [#selector(NSResponder.deleteToEndOfLine(_:)), #selector(NSResponder.deleteToBeginningOfLine(_:)),
                   #selector(NSResponder.deleteToEndOfParagraph(_:)), #selector(NSResponder.deleteToBeginningOfParagraph(_:))] {
        editor.string = canary
        editor.selectAll(nil)
        editor.doCommand(by: delete)
        require(editor.string.isEmpty, "\(delete) deleted nothing")
        editor.doCommand(by: #selector(NSResponder.yank(_:)))
        require(editor.string.isEmpty, "\(delete) kept the search in the kill buffer")
        let other = NSTextView(frame: NSRect(x: 0, y: 0, width: 100, height: 20))
        other.yank(nil)
        require(!other.string.contains(canary), "\(delete) shared the search with another view")
    }
    require(NSPasteboard.general.changeCount == pasteboard, "search reached the clipboard")
    require(!views(controller.root).contains { ($0 as? NSTextField)?.isSelectable == true && !($0 is NSSearchField) },
            "receipt text can be selected")
    controller.remove()
}

@MainActor private func theKeyboardReachesEverything() {
    let controller = makeController()
    let window = controller.window
    window.setContentSize(NSSize(width: 940, height: 600))
    unlock(controller, receipts: 5)
    let pane = controller.root.body as! ActivityPane
    require(window.firstResponder === pane.table, "the list does not start with the keyboard")
    pane.table.keyDown(with: key("\u{f701}", code: 125, flags: [.function, .numericPad], window))
    require(controller.selected == 2, "Down did not select the next receipt")
    pane.table.keyDown(with: key("\u{f701}", code: 125, flags: [.function, .numericPad], window))
    require(controller.selected == 3, "Down did not step over a date")

    for section in 0..<3 {
        controller.show(section: section)
        window.recalculateKeyViewLoop()
        let controls = views(controller.root).filter { view in
            !view.isHiddenOrHasHiddenAncestor && (view is Button || view is Popup || view is Switch ||
                view is NSSearchField || view is ReceiptTable || view is ScrollPane) && view.canBecomeKeyView
        }
        var reached: [NSView] = []
        var next: NSView? = controls.first
        while let view = next, !reached.contains(view) {
            reached.append(view)
            next = view.nextValidKeyView
        }
        for control in controls {
            if !(control is NSSearchField) {
                require(window.makeFirstResponder(control) && window.firstResponder === control,
                        "\(type(of: control)) in section \(section) refuses the keyboard")
            }
            require(reached.contains(control), "Tab cannot reach \(type(of: control)) in section \(section)")
            let label = control.accessibilityLabel() ?? ""
            require(!label.isEmpty, "\(type(of: control)) in section \(section) has no VoiceOver label")
        }
    }

    require(controller.shortcut(key("1", flags: .command, window)) && controller.section == 0, "Command-1")
    require(controller.shortcut(key("f", flags: .command, window)), "Command-F")
    require(window.firstResponder is PrivateFieldEditor, "Command-F did not reach search")
    (window.firstResponder as? NSText)?.insertText("nothing")
    require(controller.selected == nil, "a search without matches kept a receipt")
    window.firstResponder?.doCommand(by: #selector(NSResponder.cancelOperation(_:)))
    require(controller.search.isEmpty && controller.selected != nil, "Escape did not clear the search")
    require(!controller.shortcut(key("c", flags: .command, window)), "Command-C is handled")

    // Narrow: Return opens the receipt and Escape goes back.
    window.setContentSize(NSSize(width: 480, height: 400))
    controller.root.layoutSubtreeIfNeeded()
    let narrow = controller.root.body as! ActivityPane
    window.makeFirstResponder(narrow.table)
    narrow.table.keyDown(with: key("\r", code: 36, window))
    require(narrow.isReading && window.firstResponder is ScrollPane, "Return did not open the receipt")
    window.cancelOperation(nil)
    require(!narrow.isReading && window.firstResponder === narrow.table, "Escape did not go back")
    requests = []
    require(controller.shortcut(key("l", flags: .command, window)), "Command-L")
    require(controller.phase == .locked && requests.count == 1, "Command-L did not lock")
    require(!controller.shortcut(key("2", flags: .command, window)), "a section opened while locked")
    controller.remove()
}

@MainActor private func hostileTextFitsEverySize() {
    let controller = makeController()
    unlock(controller, receipts: 40, long: true)
    for size in [(460, 380), (560, 420), (759, 500), (760, 500), (940, 600), (2400, 1300)] {
        controller.window.setContentSize(NSSize(width: size.0, height: size.1))
        for section in 0..<3 {
            controller.show(section: section)
            controller.root.layoutSubtreeIfNeeded()
            let root = controller.root
            for view in views(root.body) where view is Label || view is Button || view is Popup || view is Switch {
                guard !view.isHiddenOrHasHiddenAncestor, let parent = view.superview, view.frame.width > 1 else { continue }
                require(view.frame.minX >= -0.5 && view.frame.maxX <= parent.bounds.width + 0.5,
                        "\(type(of: view)) is wider than its parent at \(size), section \(section)")
            }
            let lock = root.lock.convert(root.lock.bounds, to: root)
            require(!root.lock.isHidden && root.bounds.contains(lock), "Lock is not visible at \(size)")
        }
    }
    cover(controller, OSHIOKI_LEDGER_UNLOCKING)
    require(!views(controller.root).contains { $0 is NSProgressIndicator }, "history touch shows a spinner")
    require(!controller.root.lock.isHidden, "Lock is hidden while unlocking")
    controller.remove()
}

@MainActor private func historyTouchFitsAndCancels() {
    for mode in [NSAppearance.Name.aqua, .darkAqua] {
        let controller = makeController()
        controller.window.appearance = NSAppearance(named: mode)
        controller.window.setContentSize(controller.window.contentMinSize)
        for action in ["Cancel", "Escape", "Switch", "Close"] {
            cover(controller, OSHIOKI_LEDGER_UNLOCKING)
            let touch = controller.root.body as! HistoryTouchView
            let sensor = Icon("touchid", 46, Palette.muted)
            var stopped = 0
            require(controller.attachHistorySensor(sensor) {
                stopped += 1
                sensor.removeFromSuperview()
            }, "sensor could not attach")
            controller.root.layoutSubtreeIfNeeded()
            touch.layoutSubtreeIfNeeded()
            require(touch.effectiveAppearance.bestMatch(from: [.aqua, .darkAqua]) == mode, "sensor has wrong appearance")
            require(sensor.accessibilityLabel() == "Touch ID to open Oshioki. This opens this Mac’s history and approves nothing.",
                    "sensor has the wrong VoiceOver label")
            let parts = [touch.heading, touch.detail, touch.sensorSlot, touch.cancel] as [NSView]
            for view in parts {
                require(!view.frame.isEmpty && touch.bounds.contains(view.frame), "a history touch control was clipped")
            }
            for (first, second) in zip(parts, parts.dropFirst()) {
                require(first.frame.maxY <= second.frame.minY, "history touch controls overlapped")
            }
            require(touch.detail.frame.height >= touch.detail.height(touch.detail.frame.width), "history copy was clipped")
            require(touch.cancel.accessibilityLabel() == "Cancel", "Cancel has no VoiceOver label")
            require(controller.window.firstResponder === touch.cancel, "Cancel does not have keyboard focus")
            requests = []
            let reason: Int
            switch action {
            case "Cancel":
                press(controller, action)
                reason = OSHIOKI_LEDGER_LOCK_BUTTON
            case "Escape":
                controller.escape()
                reason = OSHIOKI_LEDGER_LOCK_BUTTON
            case "Switch":
                controller.otherAppCameForward()
                reason = OSHIOKI_LEDGER_LOCK_FOCUS
            default:
                controller.windowWillClose(Notification(name: NSWindow.willCloseNotification))
                reason = OSHIOKI_LEDGER_LOCK_CLOSED
            }
            require(stopped == 1 && sensor.superview == nil, "\(action) left the history sensor attached")
            require(controller.phase == .locked && requests == [[lockRequest, Int32(reason), 0]],
                    "\(action) did not lock the active unlock")
        }
        controller.remove()

        if let screen = NSScreen.main {
            var cancelled = false
            let panel = HistoryTouchPanel(screen: screen, logo: nil, sensor: Icon("touchid", 46, Palette.muted)) {
                cancelled = true
            }
            panel.appearance = NSAppearance(named: mode)
            let touch = panel.contentView as! HistoryTouchView
            touch.layoutSubtreeIfNeeded()
            require(panel.canBecomeKey && !panel.canBecomeMain && panel.styleMask.contains(.nonactivatingPanel),
                    "terminal panel cannot hold the keyboard for its sensor, or activates Oshioki")
            for (code, characters, modifiers, stops) in [
                (UInt16(53), "\u{1b}", NSEvent.ModifierFlags(), true), (8, "c", .control, true),
                (8, "c", [], false), (36, "\r", [], false), (49, " ", [], false),
            ] {
                cancelled = false
                panel.sendEvent(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: modifiers, timestamp: 0,
                                                 windowNumber: panel.windowNumber, context: nil, characters: characters,
                                                 charactersIgnoringModifiers: characters, isARepeat: false, keyCode: code)!)
                require(cancelled == stops, "key \(code) \(stops ? "did not stop" : "stopped") the terminal touch")
            }
            cancelled = false
            require(panel.level == .statusBar && panel.collectionBehavior.contains(.fullScreenAuxiliary),
                    "terminal panel would sit below a full-screen terminal")
            require(touch.bounds.contains(touch.cancel.frame) && touch.sensorSlot.frame.maxY <= touch.cancel.frame.minY,
                    "terminal panel clipped or overlapped Cancel")
            require(touch.sensorSlot.subviews.first?.accessibilityLabel()?.contains("This approves nothing.") == true,
                    "terminal sensor did not explain the touch to VoiceOver")
            touch.cancel.performClick(nil)
            require(cancelled, "terminal panel did not pass on Cancel")
            panel.close()
        }
    }
}

@MainActor private func measureReceiptUpdates() -> String {
    func elapsed(_ operation: () -> Void) -> Double {
        let start = DispatchTime.now().uptimeNanoseconds
        operation()
        return Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000
    }
    func describe(_ name: String, _ samples: [Double]) -> String {
        let sorted = samples.sorted()
        return String(format: "%@ %.2f/%.2f", name, sorted[sorted.count / 2], sorted.last!)
    }
    let report = [100, 500, 1_000].map { rows -> String in
        let controller = makeController(benchmark: true)
        var apply: [Double] = []
        var search: [Double] = []
        var clear: [Double] = []
        for run in 0...11 {
            autoreleasepool {
                unlock(controller, receipts: rows, benchmark: true) { if run > 0 { apply.append($0) } }
                if let pane = controller.root.body as? ActivityPane {
                    let typed = elapsed {
                        pane.field.stringValue = "x"
                        pane.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: pane.field))
                        controller.root.layoutSubtreeIfNeeded()
                    }
                    require(controller.search.text == "x", "the keystroke did not invoke the search")
                    if run > 0 { search.append(typed) }
                    _ = pane.clearSearch()
                } else {
                    require(false, "applying benchmark receipts did not show Activity")
                }
                let cleared = elapsed {
                    controller.approvalWillShow()
                    controller.root.layoutSubtreeIfNeeded()
                }
                require(controller.contents == nil, "the benchmark cover did not clear the receipts")
                if run > 0 { clear.append(cleared) }
                controller.approvalDidClose()
            }
        }
        controller.remove()
        let times = [describe("apply", apply), describe("cover", clear), describe("search", search)].joined(separator: ", ")
        return "\(rows) rows: \(times)"
    }
    return report.joined(separator: ", ")
}

@MainActor private func menuBarMarkIsALeaningHash() {
    let image = menuBarImage()
    require(image.isTemplate && image.size == NSSize(width: 18, height: 18), "menu mark has the wrong template size")
    for scale in [1, 2] {
        let size = 18 * scale
        let pixels = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0,
                               space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        pixels.scaleBy(x: CGFloat(scale), y: CGFloat(scale))
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(cgContext: pixels, flipped: false)
        image.draw(in: NSRect(origin: .zero, size: image.size))
        NSGraphicsContext.restoreGraphicsState()
        let bitmap = NSBitmapImageRep(cgImage: pixels.makeImage()!)
        func alpha(_ x: Int, _ y: Int) -> CGFloat { bitmap.colorAt(x: x * scale, y: y * scale)?.alphaComponent ?? 0 }
        // Rows count from the top, so the stems start right and end left.
        for (x, y) in [(8, 3), (12, 3), (5, 14), (9, 14), (5, 6), (13, 6), (4, 11), (12, 11)] {
            require(alpha(x, y) >= 0.9, "hash stroke missing at \(scale)x (\(x), \(y))")
        }
        for (x, y) in [(5, 3), (12, 14), (9, 9), (2, 9), (15, 9), (0, 0)] {
            require(alpha(x, y) <= 0.1, "menu mark lost its lean or open spaces at \(scale)x (\(x), \(y))")
        }
    }
}

@MainActor private func aBrokenLedgerStaysGoneDuringApproval() {
    let controller = makeController()
    LedgerController.shared = controller
    unlock(controller)
    let responder = ThrowingCoverResponder(frame: .zero)
    controller.root.body?.addSubview(responder)
    let window = controller.window
    require(window.makeFirstResponder(responder), "could not set up the cover fault")
    responder.throwOnResign = true
    requests = []
    require(!oshioki_ledger_approval_waiting_safely(), "the real cover did not throw")
    require(window.contentView == nil && window.controller == nil, "the broken window kept its view or controller")
    require(LedgerController.shared == nil, "the broken controller is still installed")
    require(requests == [[Int32(OSHIOKI_LEDGER_INSTALL_FAILED), 0, 0]], "viewer loss was not reported once")
    require(!oshioki_ledger_open_safely() && !window.isVisible, "the broken window could reopen")
    var copy = OshiokiLedgerCopy()
    require(!oshioki_ledger_install_safely(&copy, controller.callbacks, false), "Ledger could be reinstalled after the fault")
    oshioki_test_approval_after_ledger_failure()
}

private final class RecordingTextView: NSTextView {
    var actions: [String] = []
    override func selectAll(_ sender: Any?) { actions.append("selectAll"); super.selectAll(sender) }
    override func copy(_ sender: Any?) { actions.append("copy") }
    override func cut(_ sender: Any?) { actions.append("cut") }
    override func paste(_ sender: Any?) { actions.append("paste") }
    override func pasteAsPlainText(_ sender: Any?) { actions.append("pasteAsPlainText") }
}

private var mockSaveResult = "Saved and signed safety filter & openers configuration."
private var mockTestResult = "Routine (120 ms): Scoped command consistent with stated intent."
private var mockLoadedKeyRef = "keychain:oshioki-filter-jev"
private var mockLoadedKeyStored = false

private let mockPrefsLoad: OshiokiPrefsLoad = {
    let json = #"{"provider_code":0,"default_policy_code":2,"name":"jev","endpoint":"https://api.typesafe.ai/v1/systemone","model":"jev-latest","api_key_ref":""# + mockLoadedKeyRef + #"","api_key_stored":"# + (mockLoadedKeyStored ? "true" : "false") + #","command_line":"","timeout_ms_text":"4000","block_deny_text":"0.75","injection_deny_text":"0.70","reason_mismatch_deny_text":"0.20","prompt":"","hosts_text":"prod-api = auto_deny, prod-api-ssh","openers_enabled":true,"rex_status":"Built-in Rex opener: detected (/opt/homebrew/bin/rex)","openers_json":"{}"}"#
    return strdup(json)!
}

private let mockPrefsSave: OshiokiPrefsSave = { _, apiKey in
    if mockSaveResult.hasPrefix("Saved"), let apiKey = apiKey, strlen(apiKey) > 0 {
        mockLoadedKeyRef = "keychain:oshioki-filter-auto"
        mockLoadedKeyStored = true
    }
    return strdup(mockSaveResult)!
}

private let mockPrefsTest: OshiokiPrefsTest = { _, _ in
    strdup(mockTestResult)!
}

private let mockPrefsFree: OshiokiPrefsFree = { ptr in
    if let ptr = ptr { free(ptr) }
}

@MainActor private func pumpMainRunLoop(until condition: () -> Bool) {
    let deadline = Date(timeIntervalSinceNow: 2.0)
    while !condition() && Date() < deadline {
        _ = RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.01))
    }
}

@MainActor private func safetyFilterStaysNativeAndWorks() {
    mockLoadedKeyRef = "keychain:oshioki-filter-jev"
    mockLoadedKeyStored = false
    oshiokiPreferencesInstall(mockPrefsLoad, mockPrefsSave, mockPrefsTest, mockPrefsFree)
    let controller = makeController()
    let window = controller.window
    window.setContentSize(NSSize(width: 940, height: 700))

    // 1. Clicking Configure inside Settings opens natively without locking.
    unlock(controller)
    controller.show(section: 2)
    requests = []
    press(controller, "Configure")
    require(controller.phase == .unlocked, "opening Safety filter & openers locked Oshioki")
    require(requests.isEmpty, "opening Safety filter & openers sent an unexpected request: \(requests)")
    require(controller.editingSafetyFilter, "editingSafetyFilter was not set")
    guard let editor = controller.root.body as? SafetyFilterView else {
        require(false, "root.body is not SafetyFilterView")
        return
    }
    require(editor.hostsArea.text.contains("prod-api = auto_deny"), "hosts text did not load")
    require(editor.openersEnabled, "openers_enabled did not load")

    // 2. Focus loss locks private Ledger history cleanly while keeping the form & unsaved edits open.
    editor.apiKeyInput.secret = "ts_live_unsaved_key"
    editor.hostsArea.text = "prod-api = auto_deny, prod-api-ssh\ndb-01 = annotate"
    requests = []
    controller.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification))
    require(controller.phase == .locked && controller.contents == nil,
            "focus loss while editing did not lock private Ledger contents")
    require(!words(controller).contains(canary), "focus loss while editing leaked private Ledger text")
    require(requests == [[lockRequest, Int32(OSHIOKI_LEDGER_LOCK_FOCUS), 0]],
            "focus loss while editing did not notify Rust to lock history")
    require(controller.editingSafetyFilter && controller.root.body === editor,
            "focus loss tore down the Safety Filter editor")
    require(editor.apiKeyInput.secret == "ts_live_unsaved_key", "focus loss wiped unsaved API key")
    // Rust sending Screen::Locked back must also keep the editor mounted.
    cover(controller, OSHIOKI_LEDGER_LOCKED)
    require(controller.editingSafetyFilter && controller.root.body === editor,
            "Screen::Locked tore down the Safety Filter editor")
    // Reopening via menu bar while editing must NOT trigger an unlock that wipes unsaved edits.
    requests = []
    controller.readyAfterOpening()
    controller.askAfterOpening()
    require(requests.isEmpty, "reopening while editing requested an unlock: \(requests)")
    require(controller.editingSafetyFilter && editor.apiKeyInput.secret == "ts_live_unsaved_key",
            "reopening while editing lost the unsaved API key")

    // 3. Clipboard, editing, and local undo shortcuts work in Safety Filter inputs.
    let recorder = RecordingTextView(frame: NSRect(x: 0, y: 0, width: 120, height: 24))
    recorder.string = "hello"
    editor.addSubview(recorder)
    require(window.makeFirstResponder(recorder), "recorder refused first responder")
    require(controller.shortcut(key("a", flags: .command, window)), "Cmd+A failed in safety filter")
    require(controller.shortcut(key("c", flags: .command, window)), "Cmd+C failed in safety filter")
    require(controller.shortcut(key("x", flags: .command, window)), "Cmd+X failed in safety filter")
    require(controller.shortcut(key("v", flags: .command, window)), "Cmd+V failed in safety filter")
    require(recorder.actions == ["selectAll", "copy", "cut", "pasteAsPlainText"],
            "unexpected shortcut dispatch: \(recorder.actions)")
    recorder.removeFromSuperview()

    // Local undo/redo works inside TextArea while LedgerWindow.undoManager stays nil.
    require(window.undoManager == nil, "LedgerWindow gained a window undo manager")
    require(window.makeFirstResponder(editor.hostsArea.textView), "hosts TextArea refused focus")
    let beforeUndo = editor.hostsArea.text
    editor.hostsArea.textView.insertText("\nadded-host = off", replacementRange: NSRange(location: (beforeUndo as NSString).length, length: 0))
    require(editor.hostsArea.text.contains("added-host"), "insertText did not modify hosts TextArea")
    require(controller.shortcut(key("z", flags: .command, window)), "Cmd+Z failed in hosts TextArea")
    require(editor.hostsArea.text == beforeUndo, "Cmd+Z did not undo in hosts TextArea")
    require(controller.shortcut(key("z", flags: [.command, .shift], window)), "Shift+Cmd+Z failed in hosts TextArea")
    require(editor.hostsArea.text.contains("added-host"), "Shift+Cmd+Z did not redo in hosts TextArea")

    require(window.makeFirstResponder(editor.apiKeyInput.field), "API key field refused first responder")
    require(controller.shortcut(key("a", flags: .command, window)), "Cmd+A failed in API key field")
    if let fieldEditor = editor.apiKeyInput.field.currentEditor() {
        require(fieldEditor.selectedRange.length == "ts_live_unsaved_key".count,
                "Cmd+A did not select all in API key field")
    }

    // 4. Progressive disclosure shows only provider-relevant fields and never leaks credentials or endpoints across switches.
    require(editor.endpointInput.superview != nil && editor.promptArea.superview == nil && editor.commandInput.superview == nil,
            "Jev mode showed CLI-only fields")
    // Jev with env: ref + unsaved typed key -> Custom HTTP must clear both key, ref, and Jev endpoint.
    editor.apiKeyRefInput.text = "env:TYPESAFE_API_KEY"
    editor.apiKeyInput.secret = "ts_live_unsaved_key"
    editor.selectProvider(3)
    require(editor.endpointInput.superview != nil && editor.commandInput.superview == nil && editor.promptArea.superview == nil,
            "Custom HTTP mode did not swap fields")
    require(editor.apiKeyInput.secret.isEmpty, "switching provider carried over unsaved typed API key")
    require(editor.apiKeyRefInput.text.isEmpty, "switching from Jev (env:) to Custom HTTP leaked key ref")
    require(editor.endpointInput.text.isEmpty, "switching from Jev to Custom HTTP leaked Jev endpoint")
    // Custom HTTP with saved key + custom endpoint -> Claude -> Jev must not leak HTTP key or custom endpoint.
    editor.endpointInput.text = "https://custom.example/filter"
    editor.apiKeyRefInput.text = "keychain:oshioki-filter-http"
    editor.selectProvider(1)
    require(editor.promptArea.superview != nil && editor.commandInput.superview != nil && editor.endpointInput.superview == nil,
            "Claude CLI mode did not swap fields")
    require(editor.apiKeyRefInput.text.isEmpty, "switching from Custom HTTP to Claude leaked HTTP key ref")
    // Claude with saved key -> Custom HTTP must not leak Claude key ref.
    editor.apiKeyRefInput.text = "keychain:oshioki-filter-claude"
    editor.selectProvider(3)
    require(editor.apiKeyRefInput.text.isEmpty, "switching from Claude to Custom HTTP leaked Claude key ref")
    // Custom HTTP -> Claude -> Jev must reset endpoint to Jev default and ref to Jev default.
    editor.endpointInput.text = "https://custom.example/filter"
    editor.selectProvider(1)
    // Blank hidden Jev threshold must not break Claude payload.
    editor.blockThresholdInput.text = ""
    require(editor.collectFormJson().contains("\"block_deny_text\":\"0.75\""),
            "blank hidden Jev threshold leaked into Claude form payload")
    editor.blockThresholdInput.text = "0.75"
    editor.selectProvider(0)
    require(editor.endpointInput.text == "https://api.typesafe.ai/v1/systemone",
            "switching Custom HTTP -> Claude -> Jev leaked custom endpoint")
    require(editor.apiKeyRefInput.text == "keychain:oshioki-filter-jev",
            "switching back to Jev did not restore Jev key ref")
    // Custom HTTP with saved key -> direct Jev must not send HTTP key to Jev.
    editor.selectProvider(3)
    editor.apiKeyRefInput.text = "keychain:oshioki-filter-http"
    editor.selectProvider(0)
    require(editor.apiKeyRefInput.text == "keychain:oshioki-filter-jev",
            "switching Custom HTTP -> Jev kept HTTP key ref")
    editor.selectProvider(2)
    require(editor.commandInput.superview != nil && editor.promptArea.superview == nil && editor.endpointInput.superview == nil,
            "Custom command mode did not swap fields")
    require(editor.apiKeyRefInput.text.isEmpty, "switching to Custom command leaked key ref")
    editor.selectProvider(0)
    editor.apiKeyInput.secret = "ts_live_unsaved_key"

    // 5. Failed Save keeps typed API key; successful Save clears it and reloads generated key ref.
    mockSaveResult = "Save failed: Touch ID cancelled"
    editor.runSave()
    pumpMainRunLoop { editor.saveButton.isEnabled }
    require(editor.statusBanner.text.contains("Touch ID cancelled") && editor.statusBanner.kind == .error,
            "failed Save status not shown as error")
    require(editor.apiKeyInput.secret == "ts_live_unsaved_key", "failed Save wiped the user's API key")
    require(!editor.apiKeyStored, "failed Save marked API key as stored")

    mockSaveResult = "Saved and signed safety filter & openers configuration."
    editor.apiKeyRefInput.text = ""
    editor.runSave()
    pumpMainRunLoop { editor.saveButton.isEnabled }
    require(editor.statusBanner.text.contains("Saved and signed") && editor.statusBanner.kind == .good,
            "successful Save status not shown as good")
    require(editor.apiKeyInput.secret.isEmpty, "successful Save did not clear API key field")
    require(editor.apiKeyStored, "successful Save did not mark API key as stored")
    require(editor.apiKeyRefInput.text == "keychain:oshioki-filter-auto",
            "successful Save did not reload auto-created api_key_ref")

    // Verify status banner classification for real FilterVerdict::label() and unsigned saves.
    require(SafetyFilterView.classifyReply("Routine (120 ms): ok") == .good, "Routine verdict not classified as good")
    require(SafetyFilterView.classifyReply("Caution (120 ms): warn") == .caution, "Caution verdict not classified as caution")
    require(SafetyFilterView.classifyReply("Denied (120 ms): block") == .error, "Denied verdict not classified as error")
    require(SafetyFilterView.classifyReply("Saved configuration (unsigned — pair this device first).") == .caution,
            "unsigned save not classified as caution")

    // Test sample shows full wrapped verdict with good tone.
    editor.runTest()
    pumpMainRunLoop { editor.testButton.isEnabled }
    require(editor.statusBanner.text.contains("Routine (120 ms)") && editor.statusBanner.kind == .good,
            "Test sample status not shown as good")

    // 6. Responsive layout fits every window size and preview mode without clipping.
    for mode: Int32 in [1, 2, 3, 4] {
        editor.applyPreview(mode)
        for size in [(460, 380), (560, 500), (940, 720), (1600, 1000)] {
            window.setContentSize(NSSize(width: size.0, height: size.1))
            controller.root.layoutSubtreeIfNeeded()
            for view in views(controller.root.body) where view is Label || view is Button || view is Popup || view is Switch {
                guard !view.isHiddenOrHasHiddenAncestor, let parent = view.superview, view.frame.width > 1 else { continue }
                require(view.frame.minX >= -0.5 && view.frame.maxX <= parent.bounds.width + 0.5,
                        "safety filter \(type(of: view)) overflowed at \(size), mode \(mode)")
            }
        }
    }

    // 7. Live approvals and sleep/button locks close the editor and wipe secrets.
    editor.apiKeyInput.secret = "secret_before_approval"
    controller.approvalWillShow()
    require(!controller.editingSafetyFilter && controller.phase == .approval && !window.canBecomeKey,
            "approval did not cover Safety Filter editor")
    require(editor.apiKeyInput.secret.isEmpty, "approval did not wipe unsaved API key")
    controller.approvalDidClose()

    unlock(controller)
    controller.show(section: 2)
    press(controller, "Configure")
    let editor2 = controller.root.body as! SafetyFilterView
    editor2.apiKeyInput.secret = "secret_before_sleep"
    controller.sleep(Notification(name: NSWorkspace.willSleepNotification))
    require(!controller.editingSafetyFilter && controller.phase == .locked,
            "sleep did not close Safety Filter editor")
    require(editor2.apiKeyInput.secret.isEmpty, "sleep did not wipe unsaved API key")

    controller.remove()
    oshiokiPreferencesInstall(nil, nil, nil, nil)
}

@main struct LedgerWindowTest {
    @MainActor static func main() {
        // Never activated and never given a Dock icon or a visible window.
        NSApplication.shared.setActivationPolicy(.prohibited)
        everyOtherStateClears()
        lockingItselfClearsFirst()
        contentsWaitForTheKeyboard()
        theWindowOnlyAsks()
        accessibilitySearchFiltersReceipts()
        searchTextClearsTheButtons()
        scrollPaneFitsItsFocusAndTakesPageKeys()
        onlyKeyboardNavigationShowsThePaneOutline()
        touchSheetFocusLossDoesNotLeaveANewHandoff()
        reopeningAfterARefusalAsksOnce()
        approvalCloseRestoresThePreviousCover()
        touchSheetCanTakeFocusWithoutCancellingUnlock()
        handoffNeedsFreshInputAndTheCurrentToken()
        sessionNotificationsWipeAndReportTheirReason()
        approvalsKeepTheKeyboard()
        nothingIsKept()
        theKeyboardReachesEverything()
        hostileTextFitsEverySize()
        historyTouchFitsAndCancels()
        menuBarMarkIsALeaningHash()
        safetyFilterStaysNativeAndWorks()
        require(!NSApp.windows.contains { $0.isVisible }, "a window reached the screen")
        let timings = measureReceiptUpdates()
        aBrokenLedgerStaysGoneDuringApproval()
        print("ledger window: \(checks) checks passed. Offscreen median/max of 11 (ms): \(timings)")
    }
}
