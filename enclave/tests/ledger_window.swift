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

@MainActor private func makeController() -> LedgerController {
    let s = Strings()
    let copy: Copy = withArray([s("All outcomes"), s("Signed here")] as [UnsafePointer<CChar>?]) { outcomes, outcomeCount in
        withArray([s("All services"), s("Sudo command")] as [UnsafePointer<CChar>?]) { services, serviceCount in
            var raw = OshiokiLedgerCopy()
            raw.title = s("Ledger")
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
            raw.locked_message = OshiokiLedgerMessage(title: s("Ledger is locked"), message: s("Unlock"))
            raw.approval_waiting = OshiokiLedgerMessage(title: s("Approval waiting"), message: s("Answer first"))
            raw.unlock = s("Unlock with Touch ID")
            raw.delete_label = s("Delete history…")
            raw.delete_help = s("Deletes everything")
            raw.delete_confirmation = OshiokiLedgerConfirmation(title: s("Delete?"), message: s("Gone"), confirm: s("Delete history"))
            raw.reset_confirmation = OshiokiLedgerConfirmation(title: s("Reset?"), message: s("Gone"), confirm: s("Reset history"))
            return Copy(raw)
        }
    }
    let callbacks = OshiokiLedgerCallbacks(
        request: { kind, a, b in
            MainActor.assumeIsolated {
                if kind != Int32(OSHIOKI_LEDGER_FOCUS) { requests.append([kind, a, b]) }
            }
        },
        matches: { index, text, outcome, _ in
            let typed = String(cString: text!)
            return (typed.isEmpty || typed == "\(index)") && outcome == 0
        })
    return LedgerController(copy: copy, callbacks: callbacks)
}

/// Every private string contains the canary, so one left anywhere is found.
@MainActor private func unlock(_ controller: LedgerController, receipts count: Int = 3, long: Bool = false, measure: ((Double) -> Void)? = nil) {
    let s = Strings()
    let tail = long ? String(repeating: "Wمx-", count: 900) : ""
    let row = OshiokiLedgerRow(label: s("Host"), value: s("\(canary) host\(tail)"), note: s("\(canary) note"), symbol: s("display"))
    withArray([row]) { rows, rowCount in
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
            raw.rows = rows
            raw.row_count = rowCount
            return raw
        }
        let group = OshiokiLedgerGroup(title: s("\(canary) group"), note: s("\(canary) note"), rows: rows, row_count: rowCount)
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
                                    controller.apply(screen)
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
        message: OshiokiLedgerMessage(title: s("Ledger is open in a terminal"), message: s("Quit it there first.")),
        action: s("Unlock with Touch ID"), contents: nil, handoff: 0))
    controller.approvalWillShow()
    require(controller.phase == .approval, "approval did not take over Ledger")
    cover(controller, OSHIOKI_LEDGER_LOCKED)
    require(controller.phase == .approval, "an update displaced the live approval cover")
    controller.approvalDidClose()
    require(controller.phase == .refused && words(controller).contains("Ledger is open in a terminal"),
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
    controller.forcesReducedMotion = true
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
    require(!views(controller.root).contains { $0 is NSProgressIndicator }, "Reduce Motion still shows a spinner")
    require(!controller.root.lock.isHidden, "Lock is hidden while unlocking")
    controller.remove()
}

@MainActor private func measureReceiptUpdates() -> String {
    let report = [100, 500, 1_000].map { rows -> String in
        let controller = makeController()
        unlock(controller, receipts: rows) { _ in }
        var samples: [Double] = []
        for _ in 0..<11 {
            cover(controller, OSHIOKI_LEDGER_LOCKED)
            autoreleasepool { unlock(controller, receipts: rows) { samples.append($0) } }
        }
        controller.remove()
        samples.sort()
        return String(format: "%d rows %.2f/%.2f ms", rows, samples[samples.count / 2], samples.last!)
    }
    return report.joined(separator: ", ")
}

@main struct LedgerWindowTest {
    @MainActor static func main() {
        // Never activated and never given a Dock icon or a visible window.
        NSApplication.shared.setActivationPolicy(.prohibited)
        everyOtherStateClears()
        lockingItselfClearsFirst()
        contentsWaitForTheKeyboard()
        theWindowOnlyAsks()
        reopeningAfterARefusalAsksOnce()
        require(oshioki_ledger_catches_test_exception(), "an AppKit exception escaped the Ledger boundary")
        approvalCloseRestoresThePreviousCover()
        touchSheetCanTakeFocusWithoutCancellingUnlock()
        handoffNeedsFreshInputAndTheCurrentToken()
        sessionNotificationsWipeAndReportTheirReason()
        approvalsKeepTheKeyboard()
        nothingIsKept()
        theKeyboardReachesEverything()
        hostileTextFitsEverySize()
        require(!NSApp.windows.contains { $0.isVisible }, "a window reached the screen")
        let timings = measureReceiptUpdates()
        print("ledger window: \(checks) checks passed. Offscreen apply + layout, median/max of 11: \(timings)")
    }
}
