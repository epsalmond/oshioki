import Foundation

// Swift copies of the C structs. They hold display copy only, and private ones
// live nowhere but in LedgerController.contents and the views built from it.

func text(_ pointer: UnsafePointer<CChar>?) -> String {
    pointer.map { String(cString: $0) } ?? ""
}

func optionalText(_ pointer: UnsafePointer<CChar>?) -> String? {
    pointer.map { String(cString: $0) }
}

private func list<Raw, Item>(_ start: UnsafePointer<Raw>?, _ count: Int, _ make: (Raw) -> Item) -> [Item] {
    UnsafeBufferPointer(start: start, count: start == nil ? 0 : count).map(make)
}

private func texts(_ start: UnsafePointer<UnsafePointer<CChar>?>?, _ count: Int) -> [String] {
    list(start, count) { text($0) }
}

struct Message {
    let title: String
    let message: String

    init(_ raw: OshiokiLedgerMessage) {
        title = text(raw.title)
        message = text(raw.message)
    }
}

struct Confirmation {
    let title: String
    let message: String
    let confirm: String

    init?(_ raw: OshiokiLedgerConfirmation) {
        guard raw.title != nil else { return nil }
        title = text(raw.title)
        message = text(raw.message)
        confirm = text(raw.confirm)
    }
}

struct Row {
    let label: String
    let value: String
    let note: String?
    let symbol: String?

    init(_ raw: OshiokiLedgerRow) {
        label = text(raw.label)
        value = text(raw.value)
        note = optionalText(raw.note)
        symbol = optionalText(raw.symbol)
    }
}

struct Group {
    let title: String?
    let note: String?
    let rows: [Row]

    init(_ raw: OshiokiLedgerGroup) {
        title = optionalText(raw.title)
        note = optionalText(raw.note)
        rows = list(raw.rows, raw.row_count, Row.init)
    }
}

struct Card {
    let title: String
    let symbol: String
    let groups: [Group]

    init(_ raw: OshiokiLedgerCard) {
        title = text(raw.title)
        symbol = text(raw.symbol)
        groups = list(raw.groups, raw.group_count, Group.init)
    }
}

enum Tone: Int32 {
    case plain, good, alert, caution
}

struct Receipt {
    let id: UInt64
    let day: String
    let time: String
    let rowTitle: String
    let rowSummary: String
    let title: String
    let statement: String
    let commandLabel: String
    let command: String
    let symbol: String
    let tone: Tone
    let rows: [Row]

    init(_ raw: OshiokiLedgerReceipt) {
        id = raw.id
        day = text(raw.day)
        time = text(raw.time)
        rowTitle = text(raw.row_title)
        rowSummary = text(raw.row_summary)
        title = text(raw.title)
        statement = text(raw.statement)
        commandLabel = text(raw.command_label)
        command = text(raw.command)
        symbol = text(raw.symbol)
        tone = Tone(rawValue: raw.tone) ?? .plain
        rows = list(raw.rows, raw.row_count, Row.init)
    }
}

struct Choice {
    let label: String
    let value: UInt16
    let confirmation: Confirmation?

    init(_ raw: OshiokiLedgerChoice) {
        label = text(raw.label)
        value = raw.value
        confirmation = Confirmation(raw.confirmation)
    }
}

struct Setting {
    let label: String
    let help: String
    let value: UInt16
    let choices: [Choice]

    init(_ raw: OshiokiLedgerSetting) {
        label = text(raw.label)
        help = text(raw.help)
        value = raw.value
        choices = list(raw.choices, raw.choice_count, Choice.init)
    }
}

struct Contents {
    let notices: [String]
    let receipts: [Receipt]
    let empty: Message
    let cards: [Card]
    let noConnections: Message
    let connectionsNote: String
    let settings: [Setting]

    init(_ raw: OshiokiLedgerContents) {
        notices = texts(raw.notices, raw.notice_count)
        receipts = list(raw.receipts, raw.receipt_count, Receipt.init)
        empty = Message(raw.empty)
        cards = list(raw.cards, raw.card_count, Card.init)
        noConnections = Message(raw.no_connections)
        connectionsNote = text(raw.connections_note)
        settings = list(raw.settings, raw.setting_count, Setting.init)
    }
}

enum Phase: Equatable {
    case locked, unlocking, approval, refused, unreadable, unlocked, handoff

    /// An unknown state shows nothing private.
    init(_ raw: Int32, hasContents: Bool) {
        switch raw {
        case Int32(OSHIOKI_LEDGER_UNLOCKING): self = .unlocking
        case Int32(OSHIOKI_LEDGER_APPROVAL): self = .approval
        case Int32(OSHIOKI_LEDGER_HANDOFF): self = .handoff
        case Int32(OSHIOKI_LEDGER_REFUSED): self = .refused
        case Int32(OSHIOKI_LEDGER_UNREADABLE): self = .unreadable
        case Int32(OSHIOKI_LEDGER_UNLOCKED) where hasContents: self = .unlocked
        default: self = .locked
        }
    }
}

/// Copy that is the same in every state and never private.
struct Copy {
    let title: String
    let sections: [String]
    let lock: String
    let locked: String
    let cancel: String
    let search: String
    let outcomes: [String]
    let services: [String]
    let noMatches: Message
    let lockedMessage: Message
    let approvalWaiting: Message
    let unlock: String
    let deleteLabel: String
    let deleteHelp: String
    let deleteConfirmation: Confirmation?
    let resetConfirmation: Confirmation?
    let logo: Data

    init(_ raw: OshiokiLedgerCopy) {
        title = text(raw.title)
        sections = [text(raw.sections.0), text(raw.sections.1), text(raw.sections.2)]
        lock = text(raw.lock)
        locked = text(raw.locked)
        cancel = text(raw.cancel)
        search = text(raw.search)
        outcomes = texts(raw.outcomes, raw.outcome_count)
        services = texts(raw.services, raw.service_count)
        noMatches = Message(raw.no_matches)
        lockedMessage = Message(raw.locked_message)
        approvalWaiting = Message(raw.approval_waiting)
        unlock = text(raw.unlock)
        deleteLabel = text(raw.delete_label)
        deleteHelp = text(raw.delete_help)
        deleteConfirmation = Confirmation(raw.delete_confirmation)
        resetConfirmation = Confirmation(raw.reset_confirmation)
        logo = raw.logo.map { Data(bytes: $0, count: raw.logo_size) } ?? Data()
    }
}
