//! Shows a [`LedgerView`] in the Mac's Ledger window and passes back what the
//! user asks for.
//!
//! This only translates. The owner of the prompt gate decides every state: it
//! receives a [`Request`], and answers by showing another view.

use std::path::Path;

use anyhow::Result;
use oshioki_enclave::{
    Ledger, LedgerCard, LedgerChoice, LedgerConfirmation, LedgerContents, LedgerCopy, LedgerCover,
    LedgerGroup, LedgerMessage, LedgerReceipt, LedgerRender, LedgerRequest, LedgerRow,
    LedgerSetting, LedgerState, LedgerText, LedgerTone,
};
pub use oshioki_enclave::{LedgerLock as LockReason, UnlockAttempt};

use crate::ledger_view::{
    self as view, Change, Confirmation, Connections, Contents, Control, CoverAction, Decision,
    Empty, Field, LedgerView, Outcome, OutcomeFilter, Query, Receipt, Section, Service, Settings,
};

/// Something the user asked for in the window.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Opened,
    ApprovalClosed,
    InstallFailed,
    Handoff {
        token: u64,
        skip: bool,
    },
    /// Every answer to this names the attempt. See [`LedgerWindow::show`].
    Unlock(UnlockAttempt),
    /// The window has cleared itself and ended the newest attempt. Cancel its
    /// prompt. An answer is not needed, and one that names it is dropped.
    Lock(LockReason),
    /// Confirmed first when it deletes receipts.
    Change(Change),
    /// Already confirmed.
    DeleteHistory,
    /// Already confirmed.
    ResetHistory,
    /// The user is still reading. Sent at most once a second.
    Active,
    /// Open the separate non-locking Preferences window.
    Preferences,
}

/// The window and its menu bar item. Dropping it removes both.
pub struct LedgerWindow(Ledger);

impl LedgerWindow {
    /// Adds the menu bar item. `handler` runs on the main thread, which
    /// approvals share, so it must hand work on rather than wait.
    pub fn install(handler: impl Fn(Request) + Send + Sync + 'static) -> Result<Self> {
        Ledger::install(copy(), move |request| {
            handler(match request {
                LedgerRequest::Opened => Request::Opened,
                LedgerRequest::ApprovalClosed => Request::ApprovalClosed,
                LedgerRequest::InstallFailed => Request::InstallFailed,
                LedgerRequest::Handoff { token, skip } => Request::Handoff { token, skip },
                LedgerRequest::Unlock(attempt) => Request::Unlock(attempt),
                LedgerRequest::Lock(reason) => Request::Lock(reason),
                LedgerRequest::Change(index, value) => {
                    // Which setting a row is never depends on current values.
                    match Settings::default().rows().get(index) {
                        Some(row) => Request::Change((row.change)(value)),
                        None => return,
                    }
                }
                LedgerRequest::Delete => Request::DeleteHistory,
                LedgerRequest::Reset => Request::ResetHistory,
                LedgerRequest::Active => Request::Active,
                LedgerRequest::Preferences => Request::Preferences,
            });
        })
        .map(Self)
    }

    /// Shows a view, from any thread. Everything but an unlocked view clears
    /// the window.
    ///
    /// With an attempt, the view answers that unlock. Once the user no longer
    /// wants it, the view is dropped, its contents are wiped, and the result
    /// is false: raise no prompt for it. This is how `Unlocking`, `Unlocked`,
    /// `Refused` and the `Locked` that follows a cancelled prompt are sent.
    ///
    /// Without an attempt, a view with nothing private always applies and ends
    /// whatever unlock there is. An unlocking or unlocked view is refused.
    ///
    /// `ApprovalWaiting` and `Handoff` always apply, with or without one.
    pub fn show(&self, view: LedgerView, attempt: Option<UnlockAttempt>) -> bool {
        match (screen(view), attempt) {
            (Err(cover), attempt) => self.0.cover(cover, attempt),
            (Ok(contents), Some(attempt)) => self.0.unlocked(attempt, contents),
            (Ok(_), None) => false,
        }
    }

    /// Locks whatever is on screen or on its way, for every reason that is not
    /// an answer to an unlock: idle, sleep, a locked screen or another user.
    ///
    /// It replaces `ApprovalWaiting` and `Handoff` too, and then offers an
    /// unlock. While a request is live, show that view again instead: it has
    /// already cleared the window.
    pub fn lock(&self) {
        self.show(LedgerView::Locked, None);
    }

    pub fn show_private(
        &self,
        view: LedgerView,
        attempt: UnlockAttempt,
        valid: impl Fn() -> bool + Send + 'static,
    ) -> bool {
        match screen(view) {
            Ok(contents) => self.0.unlocked_when(attempt, contents, valid),
            Err(_) => false,
        }
    }

    pub fn show_handoff(&self, count: usize, token: u64) -> bool {
        let mut cover = cover(&LedgerView::Handoff(count));
        cover.handoff = Some(token);
        self.0.cover(cover, None)
    }

    pub fn set_attached(&self, attached: bool) {
        self.0.set_attached(attached);
    }

    pub fn is_focused(&self) -> bool {
        self.0.is_focused()
    }

    pub fn ready_to_unlock(&self) {
        self.0.ready_to_unlock();
    }

    pub fn sheet_ended(&self, touched: bool) {
        self.0.sheet_ended(touched);
    }

    /// Does what the menu bar item does. Call it only for the user's own
    /// action, because it brings the window forward.
    pub fn open(&self) {
        self.0.open();
    }
}

/// What a screenshot shows.
#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub struct Picture<'a> {
    pub width: f64,
    pub height: f64,
    pub dark: bool,
    pub section: Section,
    pub preferences_preview: i32,
    pub selected: usize,
    pub search: &'a str,
    pub outcome: Option<OutcomeFilter>,
    /// Open the delete or reset confirmation.
    pub confirming: bool,
    /// In a narrow window, show the receipt instead of the list.
    pub reading: bool,
    pub reduce_motion: bool,
}

/// Draws the real window without putting it on screen.
pub fn render(view: LedgerView, picture: &Picture<'_>, path: &Path) -> Result<()> {
    oshioki_enclave::render_ledger(
        &copy(),
        screen(view),
        &LedgerRender {
            width: picture.width,
            height: picture.height,
            dark: picture.dark,
            section: match picture.section {
                Section::Activity => 0,
                Section::Connections => 1,
                Section::Settings => 2,
            },
            preferences_preview: picture.preferences_preview,
            selected: picture.selected,
            search: picture.search,
            outcome: picture
                .outcome
                .and_then(|wanted| OutcomeFilter::ALL.iter().position(|each| *each == wanted))
                .map_or(0, |index| index + 1),
            confirming: picture.confirming,
            reading: picture.reading,
            reduce_motion: picture.reduce_motion,
        },
        path,
    )
}

fn text(value: impl AsRef<str>) -> LedgerText {
    LedgerText::from(value.as_ref())
}

fn message(title: &str, message: &str) -> LedgerMessage {
    LedgerMessage {
        title: text(title),
        message: text(message),
    }
}

fn confirmation(question: &Confirmation) -> LedgerConfirmation {
    LedgerConfirmation {
        title: text(&question.title),
        message: text(&question.message),
        confirm: text(question.confirm),
    }
}

fn copy() -> LedgerCopy {
    let locked = cover(&LedgerView::Locked);
    LedgerCopy {
        title: text(view::TITLE),
        sections: Section::ALL.map(|section| text(section.title())),
        lock: text(view::LOCK_LABEL),
        locked: text(view::LOCKED_LABEL),
        cancel: text(view::CANCEL_LABEL),
        search: text(view::SEARCH_LABEL),
        outcomes: std::iter::once(view::ANY_OUTCOME)
            .chain(OutcomeFilter::ALL.map(OutcomeFilter::label))
            .map(text)
            .collect(),
        services: std::iter::once(view::ANY_SERVICE)
            .chain(Service::ALL.map(Service::label))
            .map(text)
            .collect(),
        no_matches: message(view::NO_MATCHES.title, view::NO_MATCHES.message),
        locked_message: locked.message,
        approval_waiting: cover(&LedgerView::ApprovalWaiting).message,
        unlock: text(CoverAction::Unlock.label()),
        delete_label: text(view::DELETE_LABEL),
        delete_help: text(view::DELETE_HELP),
        delete_confirmation: confirmation(&view::delete_confirmation()),
        reset_confirmation: confirmation(&view::reset_confirmation()),
    }
}

fn screen(view: LedgerView) -> std::result::Result<LedgerContents, LedgerCover> {
    match view {
        LedgerView::Unlocked(contents) => Ok(unlocked(contents)),
        other => Err(cover(&other)),
    }
}

fn cover(view: &LedgerView) -> LedgerCover {
    let state = match view {
        // Unlocked views never get here; showing the lock is the safe answer.
        LedgerView::Locked | LedgerView::Unlocked(_) => LedgerState::Locked,
        LedgerView::Unlocking => LedgerState::Unlocking,
        LedgerView::ApprovalWaiting => LedgerState::Approval,
        LedgerView::Handoff(_) => LedgerState::Handoff,
        LedgerView::Refused(_) => LedgerState::Refused,
        LedgerView::Unreadable => LedgerState::Unreadable,
    };
    let cover = view.cover();
    LedgerCover {
        state,
        handoff: matches!(view, LedgerView::Handoff(_)).then_some(0),
        message: cover.as_ref().map_or_else(
            || message(view::LOCKED_LABEL, ""),
            |cover| message(&cover.title, cover.message),
        ),
        // A request is reviewed in the approval window, never from here.
        action: cover
            .and_then(|cover| cover.actions.first())
            .filter(|action| matches!(action, CoverAction::Unlock | CoverAction::Reset))
            .map(|action| text(action.label())),
    }
}

fn unlocked(contents: Box<Contents>) -> LedgerContents {
    let empty = |empty: &Empty| message(empty.title, empty.message);
    LedgerContents {
        notices: contents.notices.iter().map(text).collect(),
        receipts: contents.activity.receipts.iter().map(receipt).collect(),
        empty: contents.activity.empty.as_ref().map(empty),
        cards: cards(&contents.connections),
        no_connections: contents.connections.empty.as_ref().map(empty),
        connections_note: text(&contents.connections.note),
        settings: settings(contents.settings),
        // The view model decides what matches, as it does in the terminal.
        // The closure holds the only other copy and goes when the window locks.
        matches: Box::new(move |index, typed, outcome, service| {
            let query = Query {
                text: typed.to_owned(),
                outcome: picked(&OutcomeFilter::ALL, outcome),
                service: picked(&Service::ALL, service),
            };
            contents
                .activity
                .receipts
                .get(index)
                .is_some_and(|receipt| receipt.matches(&query))
        }),
    }
}

/// A menu lists "any" first.
fn picked<T: Copy>(all: &[T], index: usize) -> Option<T> {
    index
        .checked_sub(1)
        .and_then(|index| all.get(index))
        .copied()
}

fn receipt(receipt: &Receipt) -> LedgerReceipt {
    let (symbol, tone) = match receipt.outcome {
        Outcome::Signed(Decision::Deny) => ("nosign", LedgerTone::Alert),
        Outcome::AutoDenied => ("shield.slash", LedgerTone::Alert),
        Outcome::Signed(_) => ("checkmark.circle", LedgerTone::Good),
        Outcome::Dismissed => ("xmark.circle", LedgerTone::Plain),
        Outcome::Expired => ("clock", LedgerTone::Caution),
        Outcome::NoDecision => ("minus.circle", LedgerTone::Plain),
    };
    LedgerReceipt {
        id: receipt.id,
        day: text(&receipt.date),
        time: text(&receipt.time),
        row_title: text(&receipt.row_title),
        row_summary: text(&receipt.row_summary),
        title: text(&receipt.title),
        statement: text(receipt.statement),
        command_label: text(&receipt.command_label),
        command: text(&receipt.command),
        symbol: text(symbol),
        tone,
        rows: rows(&receipt.fields),
    }
}

fn rows(fields: &[Field]) -> Vec<LedgerRow> {
    fields
        .iter()
        .map(|field| LedgerRow {
            label: text(field.label),
            value: text(&field.value),
            note: None,
            symbol: Some(text(symbol(field.label))),
        })
        .collect()
}

/// The approval window's symbols, where it has the same row.
fn symbol(label: &str) -> &'static str {
    match label {
        "Host" => "display",
        "Requested by" => "person",
        "Target account" | "Sudo account" | "Elevates as" => "person.crop.circle",
        "Editor (as caller)" | "Sudo file edit" => "square.and.pencil",
        "Working folder" => "folder",
        "Service" | "Sudo command" => "terminal",
        "Sudo authentication" => "lock",
        "Windows UAC" => "checkmark.shield",
        "Publisher" => "checkmark.seal",
        "Application" => "app",
        "PAM service" => "gearshape",
        "Time" => "clock",
        "Decision" => "pencil.circle",
        "Delivery" => "paperplane",
        "Received over" => "network",
        "Fingerprint" => "number",
        "Agent said" => "bubble.left",
        "Safety filter" => "shield",
        "Feedback sent to agent" => "arrow.uturn.left",
        "Origin session" => "link",
        _ => "tag",
    }
}

fn cards(connections: &Connections) -> Vec<LedgerCard> {
    let mut cards = vec![LedgerCard {
        title: text(view::THIS_MAC),
        symbol: text("laptopcomputer"),
        groups: vec![LedgerGroup {
            title: None,
            rows: rows(&connections.this_mac),
            note: Some(text(connections.this_mac_note)),
        }],
    }];
    cards.extend(connections.hosts.iter().map(|host| {
        let devices = host
            .devices
            .iter()
            .map(|device| LedgerRow {
                label: text(""),
                value: text(&device.name),
                note: device.note.map(text),
                symbol: Some(text(if device.name == view::THIS_MAC {
                    "laptopcomputer"
                } else {
                    "key"
                })),
            })
            .collect();
        LedgerCard {
            title: text(&host.name),
            symbol: text("display"),
            groups: vec![
                LedgerGroup {
                    title: Some(text(view::SERVICES_TITLE)),
                    rows: rows(&host.services),
                    note: None,
                },
                LedgerGroup {
                    title: Some(text(&host.devices_title)),
                    rows: devices,
                    note: host.devices_note.map(text),
                },
            ],
        }
    }));
    cards
}

fn settings(settings: Settings) -> Vec<LedgerSetting> {
    settings
        .rows()
        .iter()
        .map(|row| {
            let (value, choices) = match &row.control {
                Control::Switch(on) => (u16::from(*on), Vec::new()),
                Control::Days { selected, options } => (
                    *selected,
                    options
                        .iter()
                        .map(|&days| LedgerChoice {
                            label: text(view::days_label(days)),
                            value: days,
                            confirmation: settings
                                .confirmation((row.change)(days))
                                .as_ref()
                                .map(confirmation),
                        })
                        .collect(),
                ),
            };
            LedgerSetting {
                label: text(row.label),
                help: text(row.help),
                value,
                choices,
            }
        })
        .collect()
}
