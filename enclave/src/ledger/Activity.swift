import AppKit

/// What the user typed and picked in Activity.
struct Search {
    var text = ""
    var outcome = 0
    var service = 0
    var isEmpty: Bool { text.isEmpty && outcome == 0 && service == 0 }
}

/// The search field's editor. Nothing typed in it reaches spelling, services,
/// text replacement, prediction, undo or the clipboard.
final class PrivateFieldEditor: NSTextView {
    static func make() -> PrivateFieldEditor {
        let editor = PrivateFieldEditor(frame: .zero)
        editor.isFieldEditor = true
        editor.isRichText = false
        editor.importsGraphics = false
        editor.allowsUndo = false
        editor.usesFontPanel = false
        editor.usesFindBar = false
        editor.usesFindPanel = false
        editor.isIncrementalSearchingEnabled = false
        editor.isContinuousSpellCheckingEnabled = false
        editor.isGrammarCheckingEnabled = false
        editor.isAutomaticSpellingCorrectionEnabled = false
        editor.isAutomaticTextReplacementEnabled = false
        editor.isAutomaticTextCompletionEnabled = false
        editor.isAutomaticQuoteSubstitutionEnabled = false
        editor.isAutomaticDashSubstitutionEnabled = false
        editor.isAutomaticLinkDetectionEnabled = false
        editor.isAutomaticDataDetectionEnabled = false
        editor.enabledTextCheckingTypes = 0
        editor.smartInsertDeleteEnabled = false
        editor.displaysLinkToolTips = false
        editor.allowsCharacterPickerTouchBarItem = false
        // An SDK too old to know these builds an app that cannot have them on.
        #if compiler(>=5.9)
        if #available(macOS 14.0, *) { editor.inlinePredictionType = .no }
        #endif
        #if compiler(>=6.0)
        if #available(macOS 15.0, *) { editor.writingToolsBehavior = .none }
        #endif
        return editor
    }

    override var undoManager: UndoManager? { nil }
    override func menu(for event: NSEvent) -> NSMenu? { nil }
    override func validRequestor(forSendType sendType: NSPasteboard.PasteboardType?,
                                 returnType: NSPasteboard.PasteboardType?) -> Any? { nil }
    override func copy(_ sender: Any?) {}
    override func cut(_ sender: Any?) {}
    // Control-K and its relatives keep what they delete in a buffer the whole
    // process shares, and Control-Y brings it back. Delete without keeping it.
    override func yank(_ sender: Any?) {}
    override func deleteToEndOfLine(_ sender: Any?) { discard { $0.moveToEndOfLineAndModifySelection(nil) } }
    override func deleteToBeginningOfLine(_ sender: Any?) { discard { $0.moveToBeginningOfLineAndModifySelection(nil) } }
    override func deleteToEndOfParagraph(_ sender: Any?) { discard { $0.moveToEndOfParagraphAndModifySelection(nil) } }
    override func deleteToBeginningOfParagraph(_ sender: Any?) { discard { $0.moveToBeginningOfParagraphAndModifySelection(nil) } }
    override func deleteToMark(_ sender: Any?) {}
    private func discard(_ select: (NSTextView) -> Void) {
        if selectedRange().length == 0 { select(self) }
        if selectedRange().length > 0 { insertText("", replacementRange: selectedRange()) }
    }
    override func checkTextInDocument(_ sender: Any?) {}
    override func quickLook(with event: NSEvent) {}
    override func dragSelection(with event: NSEvent, offset mouseOffset: NSSize, slideBack: Bool) -> Bool { false }
    override func makeTouchBar() -> NSTouchBar? { nil }
}

final class ActivityRow: NSTableRowView {
    override func drawBackground(in dirtyRect: NSRect) {
        Palette.surface.setFill()
        bounds.fill()
        guard isSelected else { return }
        Palette.selected.setFill()
        bounds.fill()
        // The rule marks the selection without relying on its color, and
        // turns red while the list has the keyboard. A window that is not key
        // is locked, so an unfocused one here is only ever an offscreen one.
        (isEmphasized || window?.isKeyWindow != true ? Palette.accent : Palette.control).setFill()
        NSRect(x: 0, y: 0, width: 3, height: bounds.height).fill()
    }
    override func drawSelection(in dirtyRect: NSRect) {}
    override func drawSeparator(in dirtyRect: NSRect) {}
    override var isSelected: Bool { didSet { needsDisplay = true } }
    override var isEmphasized: Bool { didSet { needsDisplay = true } }
    override var interiorBackgroundStyle: NSView.BackgroundStyle { .normal }
}

final class ReceiptCell: FlippedView {
    private let icon: Icon
    private let title: Label
    private let time: Label
    private let summary: Label

    init(_ receipt: Receipt) {
        icon = Icon(receipt.symbol, 15, receipt.tone.color, .medium)
        title = Label(receipt.rowTitle, .systemFont(ofSize: 13, weight: .semibold), Palette.ink)
        time = Label(receipt.time, .monospacedDigitSystemFont(ofSize: 12, weight: .regular), Palette.muted)
        summary = Label(receipt.rowSummary, .systemFont(ofSize: 12), Palette.muted)
        summary.lineBreakMode = .byTruncatingMiddle
        time.alignment = .right
        super.init(frame: .zero)
        for view in [icon, title, time, summary] { addSubview(view) }
        [title, time, summary].forEach { $0.setAccessibilityElement(false) }
        setAccessibilityElement(true)
        setAccessibilityRole(.staticText)
        setAccessibilityValue("\(receipt.rowTitle), \(receipt.time), \(receipt.rowSummary)")
    }
    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        let width = bounds.width
        icon.frame = NSRect(x: 14, y: 9, width: 20, height: 20)
        time.frame = NSRect(x: width - 62, y: 10, width: 48, height: 17)
        title.frame = NSRect(x: 42, y: 9, width: max(width - 108, 1), height: 18)
        summary.frame = NSRect(x: 42, y: 28, width: max(width - 56, 1), height: 17)
    }

    override func draw(_ dirtyRect: NSRect) {
        Palette.edge.setFill()
        NSRect(x: 42, y: bounds.height - 1, width: bounds.width - 56, height: 1).fill()
    }
}

final class DayCell: FlippedView {
    private let label: Label

    init(_ day: String) {
        label = Label(day, .systemFont(ofSize: 11, weight: .semibold), Palette.muted)
        super.init(frame: .zero)
        addSubview(label)
    }
    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        label.frame = NSRect(x: 14, y: bounds.height - 21, width: max(bounds.width - 28, 1), height: 15)
    }

    // Opaque, because a date stays on top while its receipts scroll under it.
    override func draw(_ dirtyRect: NSRect) {
        Palette.surface.setFill()
        bounds.fill()
    }
}

final class ReceiptTable: NSTableView {
    var onReturn: (() -> Void)?

    override func keyDown(with event: NSEvent) {
        switch event.specialKey {
        case .carriageReturn?, .enter?: onReturn?()
        default: super.keyDown(with: event)
        }
    }
    override func menu(for event: NSEvent) -> NSMenu? { nil }
}

/// The search field in a box like the approval window's command box.
final class ActivitySearchField: NSSearchField {
    override class var cellClass: AnyClass? {
        get { ActivitySearchCell.self }
        set {}
    }

    override var searchTextBounds: NSRect {
        let text = super.searchTextBounds
        let search = searchButtonBounds
        let cancel = cancelButtonBounds
        // Keep the space for the clear button even before a search is typed.
        let reflectedSearchEdge = bounds.minX + bounds.maxX
        let searchOnLeft = search.midX <= bounds.midX
        let leftEdge = searchOnLeft ? search.maxX : (cancel.isEmpty ? reflectedSearchEdge - search.minX : cancel.maxX)
        let rightEdge = searchOnLeft ? (cancel.isEmpty ? reflectedSearchEdge - search.maxX : cancel.minX) : search.minX
        let left = max(text.minX, leftEdge + 4)
        let right = min(text.maxX, rightEdge - 4)
        return NSRect(x: left, y: text.minY, width: max(0, right - left), height: text.height)
    }

    override func layout() {
        super.layout()
        fitEditor()
    }

    func fitEditor(_ fieldEditor: NSText? = nil) {
        guard let editor = fieldEditor ?? currentEditor(), editor.isDescendant(of: self) else { return }
        let viewport = (editor.superview as? NSClipView) ?? editor
        guard let parent = viewport.superview else { return }
        let text = convert(searchTextBounds, to: parent)
        var frame = viewport.frame
        frame.origin.x = text.minX
        frame.size.width = text.width
        if viewport.frame != frame { viewport.frame = frame }
    }

    override func setAccessibilityValue(_ accessibilityValue: Any?) {
        guard let text = accessibilityValue as? String else {
            super.setAccessibilityValue(accessibilityValue)
            return
        }
        stringValue = text
        currentEditor()?.string = text
        delegate?.controlTextDidChange?(Notification(name: NSControl.textDidChangeNotification, object: self))
    }
}

private final class ActivitySearchCell: NSSearchFieldCell {
    // The borderless cell installs an editor across the full control. Fit its
    // viewport after AppKit sets it up for typing or for a mouse selection.
    override func edit(withFrame rect: NSRect, in controlView: NSView, editor: NSText,
                       delegate: Any?, event: NSEvent?) {
        super.edit(withFrame: rect, in: controlView, editor: editor, delegate: delegate, event: event)
        (controlView as? ActivitySearchField)?.fitEditor(editor)
    }

    override func select(withFrame rect: NSRect, in controlView: NSView, editor: NSText,
                         delegate: Any?, start: Int, length: Int) {
        super.select(withFrame: rect, in: controlView, editor: editor, delegate: delegate, start: start, length: length)
        (controlView as? ActivitySearchField)?.fitEditor(editor)
    }
}

final class SearchBox: FlippedView {
    let field = ActivitySearchField()

    init() {
        super.init(frame: .zero)
        field.isBezeled = false
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        addSubview(field)
    }
    required init?(coder: NSCoder) { nil }

    var hasKeyboard = false { didSet { needsDisplay = true } }

    override func layout() {
        super.layout()
        // Without a bezel the cell draws its text at the top, so center the field.
        let height = min(ceil(field.cell?.cellSize.height ?? 16), bounds.height)
        field.frame = NSRect(x: 6, y: floor((bounds.height - height) / 2), width: max(bounds.width - 12, 1), height: height)
    }

    override func draw(_ dirtyRect: NSRect) {
        roundedBox(bounds, 8, fill: Palette.inset, stroke: hasKeyboard ? Palette.accent : Palette.control)
    }
}

/// The list, its search and filters, and the selected receipt beside it. Below
/// a certain width the receipt takes the list's place.
final class ActivityPane: FlippedView, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate {
    private enum Entry {
        case day(String)
        case receipt(Int)
    }

    private let copy: Copy
    private var contents: Contents
    private let matches: (Int, Search) -> Bool
    private let onSearch: (Search) -> Void
    private let onSelect: (UInt64?) -> Void

    private(set) var search: Search
    private var selected: UInt64?
    private(set) var isReading = false
    private var entries: [Entry] = []

    private let searchBox = SearchBox()
    var field: ActivitySearchField { searchBox.field }
    private let outcomes: Popup
    private let services: Popup
    let table = ReceiptTable()
    private let list = NSScrollView()
    private let notices = Column()
    private let divider = Fill(Palette.edge)
    private let filterRule = Fill(Palette.edge)
    private let noticeRule = Fill(Palette.edge)
    /// The list has no height until its first layout, so scrolling waits.
    private var scrollsToSelection = true
    private var detail: ScrollPane?
    private var message: MessageView?
    private let back: Button

    var isWide: Bool { bounds.width >= 580 }

    init(_ contents: Contents, copy: Copy, search: Search, selected: UInt64?,
         matches: @escaping (Int, Search) -> Bool, onSearch: @escaping (Search) -> Void,
         onSelect: @escaping (UInt64?) -> Void) {
        self.contents = contents
        self.copy = copy
        self.search = search
        self.selected = selected
        self.matches = matches
        self.onSearch = onSearch
        self.onSelect = onSelect
        var pickOutcome: (Int) -> Void = { _ in }
        var pickService: (Int) -> Void = { _ in }
        outcomes = Popup("Outcome", copy.outcomes, selected: search.outcome) { pickOutcome($0) }
        services = Popup("Service", copy.services, selected: search.service) { pickService($0) }
        var goBack: () -> Void = {}
        back = Button(copy.sections[0], symbol: "chevron.left", kind: .plain) { goBack() }
        super.init(frame: .zero)
        pickOutcome = { [weak self] in self?.search.outcome = $0; self?.searchChanged() }
        pickService = { [weak self] in self?.search.service = $0; self?.searchChanged() }
        goBack = { [weak self] in self?.stopReading() }

        for notice in contents.notices { notices.add(Notice(notice), gap: 8) }
        notices.insets = NSEdgeInsets(top: 4, left: 16, bottom: 12, right: 16)

        field.placeholderString = copy.search
        field.stringValue = search.text
        field.recentsAutosaveName = nil
        field.maximumRecents = 0
        field.searchMenuTemplate = nil
        field.isAutomaticTextCompletionEnabled = false
        field.allowsCharacterPickerTouchBarItem = false
        field.sendsSearchStringImmediately = true
        // The cell passes its own undo setting on to any editor it uses.
        field.cell?.allowsUndo = false
        field.delegate = self
        field.font = .systemFont(ofSize: 13)
        field.setAccessibilityLabel(copy.search)

        let column = NSTableColumn(identifier: .init("receipt"))
        column.resizingMask = .autoresizingMask
        table.addTableColumn(column)
        table.headerView = nil
        table.style = .plain
        table.autosaveName = nil
        table.backgroundColor = Palette.surface
        table.intercellSpacing = .zero
        table.allowsTypeSelect = false
        table.allowsMultipleSelection = false
        table.floatsGroupRows = true
        table.focusRingType = .none
        table.setDraggingSourceOperationMask([], forLocal: false)
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.action = #selector(clicked)
        table.onReturn = { [weak self] in self?.startReading() }
        table.setAccessibilityLabel(copy.sections[0])
        list.documentView = table
        list.hasVerticalScroller = true
        list.autohidesScrollers = true
        list.borderType = .noBorder
        list.backgroundColor = Palette.surface

        for view in [notices, noticeRule, searchBox, outcomes, services, filterRule, list, divider, back] { addSubview(view) }
        reload()
    }
    required init?(coder: NSCoder) { nil }

    // MARK: Search

    func controlTextDidBeginEditing(_ notification: Notification) { searchBox.hasKeyboard = true }
    func controlTextDidEndEditing(_ notification: Notification) { searchBox.hasKeyboard = false }

    func controlTextDidChange(_ notification: Notification) {
        field.fitEditor()
        search.text = field.stringValue
        searchChanged()
    }

    /// Escape clears the search before it does anything else.
    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        switch selector {
        case #selector(NSResponder.cancelOperation(_:)):
            return clearSearch()
        case #selector(NSResponder.moveDown(_:)), #selector(NSResponder.insertNewline(_:)):
            window?.makeFirstResponder(table)
            return true
        default:
            return false
        }
    }

    func clearSearch() -> Bool {
        guard !search.isEmpty else { return false }
        search = Search()
        field.stringValue = ""
        field.currentEditor()?.string = ""
        outcomes.selectItem(at: 0)
        services.selectItem(at: 0)
        searchChanged()
        return true
    }

    private func searchChanged() {
        onSearch(search)
        reload()
    }

    // MARK: List

    private func reload() {
        entries = []
        var day: String?
        for (index, receipt) in contents.receipts.enumerated() where matches(index, search) {
            if receipt.day != day {
                entries.append(.day(receipt.day))
                day = receipt.day
            }
            entries.append(.receipt(index))
        }
        table.reloadData()
        // Keep the selection while it still matches; otherwise take the newest.
        let ids = entries.map { receipt($0)?.id }
        let row = ids.firstIndex { $0 != nil && $0 == selected } ?? ids.firstIndex { $0 != nil }
        if let row = row {
            table.selectRowIndexes([row], byExtendingSelection: false)
            scrollsToSelection = true
        }
        showSelection()
    }

    private func receipt(_ entry: Entry) -> Receipt? {
        guard case .receipt(let index) = entry, contents.receipts.indices.contains(index) else { return nil }
        return contents.receipts[index]
    }

    private func entry(_ row: Int) -> Entry? { entries.indices.contains(row) ? entries[row] : nil }

    func numberOfRows(in tableView: NSTableView) -> Int { entries.count }

    func tableView(_ tableView: NSTableView, isGroupRow row: Int) -> Bool {
        if case .day? = entry(row) { return true }
        return false
    }

    func tableView(_ tableView: NSTableView, shouldSelectRow row: Int) -> Bool {
        !self.tableView(tableView, isGroupRow: row)
    }

    func tableView(_ tableView: NSTableView, heightOfRow row: Int) -> CGFloat {
        self.tableView(tableView, isGroupRow: row) ? 30 : 54
    }

    func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? { ActivityRow() }

    // Cells are never reused, so no old receipt waits in a reuse queue.
    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        switch entry(row) {
        case .day(let day)?: return DayCell(day)
        case .receipt(let index)? where contents.receipts.indices.contains(index):
            return ReceiptCell(contents.receipts[index])
        default: return nil
        }
    }

    func tableViewSelectionDidChange(_ notification: Notification) { showSelection() }

    @objc private func clicked() {
        if let row = entry(table.clickedRow), receipt(row) != nil { startReading() }
    }

    // MARK: Receipt

    private func showSelection() {
        let receipt = entry(table.selectedRow).flatMap(receipt)
        selected = receipt?.id
        onSelect(selected)
        clearPrivateText(detail)
        clearPrivateText(message)
        detail?.removeFromSuperview()
        message?.removeFromSuperview()
        detail = nil
        message = nil
        if let receipt = receipt {
            let pane = ScrollPane(ActivityPane.receiptColumn(receipt), label: receipt.title)
            detail = pane
            addSubview(pane)
        } else {
            isReading = false
            let nothing = contents.receipts.isEmpty
            let view = MessageView(nothing ? contents.empty : copy.noMatches,
                                   symbol: nothing ? "tray" : "magnifyingglass")
            message = view
            addSubview(view)
        }
        needsLayout = true
    }

    private static func receiptColumn(_ receipt: Receipt) -> Column {
        let column = Column()
        column.insets = NSEdgeInsets(top: 18, left: 24, bottom: 24, right: 24)
        column.add(Heading(receipt.rowTitle, symbol: receipt.symbol, color: receipt.tone.color))
        column.add(Label(receipt.title, .systemFont(ofSize: 22, weight: .semibold), Palette.ink, wraps: true), gap: 8)
        column.add(Label(receipt.statement, .systemFont(ofSize: 13), Palette.muted, wraps: true), gap: 6)
        column.add(Label(receipt.commandLabel, .systemFont(ofSize: 12), Palette.muted, wraps: true), gap: 18)
        column.add(CommandBox(receipt.command, label: receipt.commandLabel), gap: 6)
        for (index, row) in receipt.rows.enumerated() { column.add(FieldRow(row), gap: index == 0 ? 12 : 0) }
        return column
    }

    func startReading() {
        guard !isWide else {
            if let detail = detail { window?.makeFirstResponder(detail) }
            return
        }
        guard detail != nil else { return }
        isReading = true
        needsLayout = true
        layoutSubtreeIfNeeded()
        window?.makeFirstResponder(detail)
    }

    @discardableResult
    func stopReading() -> Bool {
        guard isReading else { return false }
        isReading = false
        needsLayout = true
        layoutSubtreeIfNeeded()
        window?.makeFirstResponder(table)
        return true
    }

    func cancelMenus() {
        outcomes.menu?.cancelTrackingWithoutAnimation()
        services.menu?.cancelTrackingWithoutAnimation()
    }

    /// Drops every receipt and search this pane holds.
    func clear() {
        // First, so emptying the list is not mistaken for the user's choice.
        table.dataSource = nil
        table.delegate = nil
        field.delegate = nil
        cancelMenus()
        field.stringValue = ""
        search = Search()
        selected = nil
        entries = []
        contents = contents.cleared
        table.reloadData()
    }

    override func layout() {
        super.layout()
        let width = bounds.width
        var top: CGFloat = 0
        notices.isHidden = contents.notices.isEmpty
        noticeRule.isHidden = notices.isHidden
        if !notices.isHidden {
            let height = notices.fit(width)
            notices.frame = NSRect(x: 0, y: 0, width: width, height: height)
            noticeRule.frame = NSRect(x: 0, y: height, width: width, height: 1)
            top = height + 1
        }
        let height = max(bounds.height - top, 0)
        let hasList = !contents.receipts.isEmpty
        if !hasList {
            for view in [searchBox, outcomes, services, filterRule, list, divider, back] { view.isHidden = true }
            message?.frame = NSRect(x: 0, y: top, width: width, height: height)
            message?.isHidden = false
            return
        }
        let reading = isReading && !isWide
        let listWidth = isWide ? min(max(width * 0.38, 262), 330) : width
        for view in [searchBox, outcomes, services, filterRule, list] { view.isHidden = reading }
        searchBox.frame = NSRect(x: 14, y: top + 10, width: listWidth - 28, height: 30)
        let half = (listWidth - 28 - 8) / 2
        outcomes.frame = NSRect(x: 12, y: top + 46, width: half + 4, height: 24)
        services.frame = NSRect(x: 18 + half, y: top + 46, width: half + 4, height: 24)
        filterRule.frame = NSRect(x: 0, y: top + 80, width: listWidth, height: 1)
        list.frame = NSRect(x: 0, y: top + 81, width: listWidth, height: max(height - 81, 0))
        divider.isHidden = !isWide
        divider.frame = NSRect(x: listWidth, y: top, width: 1, height: height)
        back.isHidden = !reading
        back.frame = NSRect(x: 12, y: top + 8, width: back.naturalSize.width, height: 32)
        if isWide {
            let area = NSRect(x: listWidth + 1, y: top, width: max(width - listWidth - 1, 1), height: height)
            detail?.isHidden = false
            detail?.frame = area
            message?.frame = area
        } else {
            detail?.isHidden = !reading
            detail?.frame = NSRect(x: 0, y: top + 42, width: width, height: max(height - 42, 0))
            message?.frame = NSRect(x: 0, y: top + 81, width: width, height: max(height - 81, 0))
        }
        table.sizeLastColumnToFit()
        if scrollsToSelection, !list.isHidden, list.frame.height > 0 {
            scrollsToSelection = false
            list.layoutSubtreeIfNeeded()
            // Row 1 is the newest receipt; show the date above it as well.
            if table.selectedRow >= 0 { table.scrollRowToVisible(table.selectedRow <= 1 ? 0 : table.selectedRow) }
        }
    }
}

extension Contents {
    /// The same shape with nothing in it.
    var cleared: Contents { Contents(OshiokiLedgerContents()) }
}

/// Blanks text in views that are about to go, in case AppKit or an
/// accessibility client keeps one alive a little longer.
@MainActor func clearPrivateText(_ view: NSView?) {
    guard let view = view else { return }
    if let field = view as? NSTextField { field.stringValue = "" }
    if let button = view as? NSButton, !(button is NSPopUpButton) { button.title = "" }
    view.toolTip = nil
    view.setAccessibilityLabel(nil)
    view.setAccessibilityValue(nil)
    view.setAccessibilityHelp(nil)
    view.subviews.forEach { clearPrivateText($0) }
}
