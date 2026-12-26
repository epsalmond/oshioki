//! What the terminal Ledger is showing and what each key does to it.
//!
//! No terminal, clock or agent here: events come in with the time they
//! happened, and a [`Request`] comes out when only the agent can act on it.

use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use unicode_segmentation::UnicodeSegmentation as _;

use crate::ledger_view::{
    Change, Confirmation, Contents, Control, CoverAction, LedgerView, OutcomeFilter, Query,
    Section, Service, delete_confirmation, reset_confirmation,
};

/// An unlocked Ledger locks after this long without a key press.
pub const IDLE_LIMIT: Duration = Duration::from_secs(60);

/// After an unlock, how long the terminal has to get its focus back from the
/// Touch ID sheet before the Ledger locks. Nothing is drawn until it does.
pub const FOCUS_GRACE: Duration = Duration::from_secs(1);

/// Longest search, in bytes.
const SEARCH_LIMIT: usize = 512;

/// One press of Unlock. Every answer to it names it, so a late answer can
/// neither open the Ledger nor end the attempt that replaced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Attempt(pub u64);

/// Something only the owner of the gate can do. The screen never assumes it
/// worked: it changes when the next [`LedgerView`] arrives. Locking is the
/// exception, because hiding content must not wait for anyone.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Request {
    /// Every answer to this names the attempt. See [`LedgerScreen::show`].
    Unlock(Attempt),
    /// The attempt has ended here. An answer is not needed.
    CancelUnlock,
    /// The dedicated review key. Only this lets a held signing prompt appear.
    Review,
    /// End the held request on this Mac without an answer.
    Skip,
    /// Sent only after the user confirmed.
    ResetHistory,
    /// Sent only after the user confirmed.
    DeleteHistory,
    /// Sent only after the user confirmed, when the change deletes receipts.
    Change(Change),
    /// The screen has already cleared itself. Any reason but `Key` can arrive
    /// in any state: cancel an unlock, and end a held request unanswered.
    Lock(LockReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LockReason {
    Key,
    FocusLost,
    Idle,
    Suspended,
    Closed,
}

/// What became of a view given to [`LedgerScreen::show`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// It answered an unlock the user no longer wants. Nothing changed.
    Dropped,
    Applied,
    /// It replaced private content. The terminal must be wiped before anything
    /// else is drawn.
    Cleared,
}

/// The result of one key press.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pressed {
    Nothing,
    Ask(Request),
    Quit,
}

/// A confirmation on screen, and what it leads to. Cancel is preselected.
pub(super) struct Asking {
    pub confirmation: Confirmation,
    pub confirm_selected: bool,
    then: Request,
}

impl Asking {
    fn new(confirmation: Confirmation, then: Request) -> Self {
        Self {
            confirmation,
            confirm_selected: false,
            then,
        }
    }
}

pub struct LedgerScreen {
    pub(super) view: LedgerView,
    pub(super) section: Section,
    pub(super) query: Query,
    pub(super) searching: bool,
    /// The selected receipt, by id so that a refresh keeps it.
    receipt: Option<u64>,
    /// This Mac first, then the hosts.
    pub(super) connection: usize,
    /// The settings rows, then deletion.
    pub(super) setting: usize,
    /// Whether keys go to the details. A narrow terminal shows only them.
    pub(super) in_detail: bool,
    pub(super) list_top: usize,
    pub(super) detail_top: usize,
    /// Rows a page key moves by, from the last drawing.
    pub(super) page: usize,
    pub(super) asking: Option<Asking>,
    /// The unlock under way, or the one behind what is on screen. Cleared by
    /// anything that ends it, so a success that arrives late matches nothing.
    attempt: Option<Attempt>,
    attempts: u64,
    /// When the terminal said it lost the focus, until it has it again. An
    /// unlocked Ledger stays blank meanwhile, counting from the unlock.
    unfocused_since: Option<Instant>,
    /// The last drawing had no room for anything but Lock.
    pub(super) cramped: bool,
    last_input: Instant,
}

fn empty_query() -> Query {
    Query {
        text: String::with_capacity(SEARCH_LIMIT),
        ..Query::default()
    }
}

impl LedgerScreen {
    pub fn new(now: Instant) -> Self {
        Self {
            view: LedgerView::Locked,
            section: Section::Activity,
            query: empty_query(),
            searching: false,
            receipt: None,
            connection: 0,
            setting: 0,
            in_detail: false,
            list_top: 0,
            detail_top: 0,
            page: 1,
            asking: None,
            attempt: None,
            attempts: 0,
            unfocused_since: None,
            cramped: false,
            last_input: now,
        }
    }

    /// Whether anything private is on screen.
    pub fn is_unlocked(&self) -> bool {
        matches!(self.view, LedgerView::Unlocked(_))
    }

    /// Shows a view.
    ///
    /// With an attempt, the view answers that unlock. Once the user no longer
    /// wants it, the view is dropped. This is how `Unlocking`, `Unlocked`,
    /// `Refused` and the `Locked` that follows a cancelled prompt are sent.
    ///
    /// Without an attempt, a view with nothing private always applies and ends
    /// whatever unlock there is. An unlocking or unlocked view is dropped.
    ///
    /// `ApprovalWaiting` and `Handoff` always apply, with or without one.
    pub fn show(&mut self, view: LedgerView, attempt: Option<Attempt>, now: Instant) -> Shown {
        let wanted = attempt.is_some() && attempt == self.attempt;
        let applies = match view {
            LedgerView::ApprovalWaiting | LedgerView::Handoff(_) => true,
            LedgerView::Unlocking | LedgerView::Unlocked(_) => wanted,
            _ => wanted || attempt.is_none(),
        };
        if !applies {
            return Shown::Dropped;
        }
        if !matches!(view, LedgerView::Unlocking | LedgerView::Unlocked(_)) {
            self.attempt = None;
        }
        let was_unlocked = self.is_unlocked();
        let same = std::mem::discriminant(&self.view) == std::mem::discriminant(&view);
        let host = self.selected_host();
        self.view = view;
        if !same {
            self.forget();
            self.last_input = now;
            self.unfocused_since = self.unfocused_since.map(|_| now);
        } else if let LedgerView::Unlocked(contents) = &self.view {
            // A refresh can reorder hosts; the selection follows the name.
            self.connection = host
                .and_then(|name| {
                    let mut hosts = contents.connections.hosts.iter();
                    hosts.position(|host| host.name == *name)
                })
                .map_or(0, |index| index + 1);
        }
        if was_unlocked && !self.is_unlocked() {
            Shown::Cleared
        } else {
            Shown::Applied
        }
    }

    fn selected_host(&self) -> Option<zeroize::Zeroizing<String>> {
        let hosts = &self.contents()?.connections.hosts;
        let host = hosts.get(self.connection.checked_sub(1)?)?;
        Some(host.name.clone().into())
    }

    /// Drops everything the user typed, picked or scrolled to.
    fn forget(&mut self) {
        self.section = Section::Activity;
        self.query = empty_query();
        self.searching = false;
        self.receipt = None;
        self.connection = 0;
        self.setting = 0;
        self.asking = None;
        self.leave_detail();
        self.list_top = 0;
    }

    fn leave_detail(&mut self) {
        self.in_detail = false;
        self.detail_top = 0;
    }

    /// Clears the screen's content at once and says what to tell the agent.
    /// A view with nothing private stays until the agent replaces it.
    pub fn lock(&mut self, reason: LockReason, now: Instant) -> Request {
        self.attempt = None;
        self.asking = None;
        if matches!(self.view, LedgerView::Unlocked(_) | LedgerView::Unlocking) {
            self.show(LedgerView::Locked, None, now);
        }
        Request::Lock(reason)
    }

    /// Why an unlocked Ledger must lock by now, if it must.
    pub fn overdue(&self, now: Instant) -> Option<LockReason> {
        let passed = |since, limit| now.saturating_duration_since(since) >= limit;
        if !self.is_unlocked() {
            None
        } else if passed(self.last_input, IDLE_LIMIT) {
            Some(LockReason::Idle)
        } else if self
            .unfocused_since
            .is_some_and(|since| passed(since, FOCUS_GRACE))
        {
            Some(LockReason::FocusLost)
        } else {
            None
        }
    }

    /// Notes a focus report. Returns a lock request if there was something to
    /// hide. The Touch ID sheet takes the focus itself, so losing it during an
    /// unlock is only remembered.
    pub fn focus(&mut self, focused: bool, now: Instant) -> Option<Request> {
        if focused {
            self.unfocused_since = None;
            return None;
        }
        let reading = self.is_unlocked() && !self.is_veiled();
        self.unfocused_since.get_or_insert(now);
        reading.then(|| self.lock(LockReason::FocusLost, now))
    }

    /// Whether an unlocked Ledger is still waiting for its terminal's focus.
    pub(super) fn is_veiled(&self) -> bool {
        self.is_unlocked() && self.unfocused_since.is_some()
    }

    pub(super) fn contents(&self) -> Option<&Contents> {
        match &self.view {
            LedgerView::Unlocked(contents) => Some(contents),
            _ => None,
        }
    }

    pub(super) fn is_filtered(&self) -> bool {
        !self.query.text.is_empty() || self.query.outcome.is_some() || self.query.service.is_some()
    }

    /// Indexes of the receipts the query matches, in display order.
    fn matching(&self) -> Vec<usize> {
        self.contents().map_or_else(Vec::new, |contents| {
            let days = contents.activity.days(&self.query);
            days.into_iter().flat_map(|day| day.receipts).collect()
        })
    }

    /// The selected receipt's index: the one picked, or the newest match.
    pub(super) fn selected_receipt(&self) -> Option<usize> {
        let receipts = &self.contents()?.activity.receipts;
        let matching = self.matching();
        matching
            .iter()
            .copied()
            .find(|&index| Some(receipts[index].id) == self.receipt)
            .or_else(|| matching.first().copied())
    }

    // ---- Input --------------------------------------------------------------

    /// Pasted text goes only into an open search. Anywhere else it is ignored,
    /// so a pasted line can never press a key.
    pub fn paste(&mut self, text: &str, now: Instant) {
        self.last_input = now;
        if self.searching && !self.cramped && !self.is_veiled() {
            for character in text.chars() {
                self.type_character(if character.is_control() {
                    ' '
                } else {
                    character
                });
            }
        }
    }

    pub fn press(&mut self, key: KeyEvent, now: Instant) -> Pressed {
        self.last_input = now;
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('l') && self.is_unlocked() {
            return Pressed::Ask(self.lock(LockReason::Key, now));
        }
        // Only a focused terminal gets keys, but one pressed blind does nothing.
        let blind = self.is_veiled();
        self.unfocused_since = None;
        if blind {
            return Pressed::Nothing;
        }
        // Without room to say what a key would do, only the keys on screen work.
        let hidden = self.is_unlocked()
            || self.asking.is_some()
            || matches!(self.view, LedgerView::Unreadable);
        if self.cramped && hidden {
            return if key.code == KeyCode::Char('q') && !control {
                Pressed::Quit
            } else {
                Pressed::Nothing
            };
        }
        if self.asking.is_some() {
            return self.press_confirmation(key.code);
        }
        if !self.is_unlocked() {
            return self.press_cover(key.code, control, now);
        }
        if self.searching {
            self.press_search(key.code, control);
            return Pressed::Nothing;
        }
        if control || key.modifiers.contains(KeyModifiers::ALT) {
            return Pressed::Nothing;
        }
        self.press_unlocked(key.code)
    }

    fn press_confirmation(&mut self, code: KeyCode) -> Pressed {
        let Some(asking) = &mut self.asking else {
            return Pressed::Nothing;
        };
        match code {
            KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab => {
                asking.confirm_selected = !asking.confirm_selected;
            }
            KeyCode::Enter => {
                let (confirmed, then) = (asking.confirm_selected, asking.then);
                self.asking = None;
                if confirmed {
                    return Pressed::Ask(then);
                }
            }
            KeyCode::Esc => self.asking = None,
            _ => {}
        }
        Pressed::Nothing
    }

    fn press_cover(&mut self, code: KeyCode, control: bool, now: Instant) -> Pressed {
        let actions = self.view.cover().map_or(&[][..], |cover| cover.actions);
        let pressed = actions
            .iter()
            .find(|&&action| cover_key(action) == (code, control));
        match (pressed, code) {
            (Some(CoverAction::Unlock), _) => {
                self.request_unlock().map_or(Pressed::Nothing, Pressed::Ask)
            }
            (Some(CoverAction::Review), _) => Pressed::Ask(Request::Review),
            (Some(CoverAction::Skip), _) => Pressed::Ask(Request::Skip),
            (Some(CoverAction::Reset), _) => {
                self.asking = Some(Asking::new(reset_confirmation(), Request::ResetHistory));
                Pressed::Nothing
            }
            (None, KeyCode::Esc) if matches!(self.view, LedgerView::Unlocking) => {
                self.show(LedgerView::Locked, None, now);
                Pressed::Ask(Request::CancelUnlock)
            }
            // Leaving ends a held request, so that too takes a key nobody types.
            (None, KeyCode::Char('q'))
                if !control && !matches!(self.view, LedgerView::Handoff(_)) =>
            {
                Pressed::Quit
            }
            _ => Pressed::Nothing,
        }
    }

    pub(super) fn opening_unlock(&mut self) -> Option<Request> {
        if matches!(self.view, LedgerView::Locked) {
            return self.request_unlock();
        }
        None
    }

    fn request_unlock(&mut self) -> Option<Request> {
        if self.attempt.is_some() {
            return None;
        }
        self.attempts += 1;
        let attempt = Attempt(self.attempts);
        self.attempt = Some(attempt);
        Some(Request::Unlock(attempt))
    }

    fn press_search(&mut self, code: KeyCode, control: bool) {
        match code {
            KeyCode::Enter | KeyCode::Down | KeyCode::Tab => self.searching = false,
            KeyCode::Esc => {
                self.searching = false;
                self.clear_search();
            }
            KeyCode::Backspace => {
                let last = self.query.text.graphemes(true).next_back().map(str::len);
                let kept = self.query.text.len() - last.unwrap_or(0);
                self.query.text.truncate(kept);
                self.reset_list();
            }
            KeyCode::Char('u') if control => self.clear_search(),
            KeyCode::Char(character) if !control => self.type_character(character),
            _ => {}
        }
    }

    fn type_character(&mut self, character: char) {
        if !character.is_control() && self.query.text.len() + character.len_utf8() <= SEARCH_LIMIT {
            self.query.text.push(character);
            self.reset_list();
        }
    }

    fn clear_search(&mut self) {
        self.query.text.clear();
        self.reset_list();
    }

    /// A changed query starts again at the newest match.
    fn reset_list(&mut self) {
        self.receipt = None;
        self.list_top = 0;
        self.leave_detail();
    }

    fn press_unlocked(&mut self, code: KeyCode) -> Pressed {
        match code {
            KeyCode::Char('q') => return Pressed::Quit,
            KeyCode::Char('1') => self.open(Section::Activity),
            KeyCode::Char('2') => self.open(Section::Connections),
            KeyCode::Char('3') => self.open(Section::Settings),
            KeyCode::Tab => self.open(neighbour(&Section::ALL, self.section, true)),
            KeyCode::BackTab => self.open(neighbour(&Section::ALL, self.section, false)),
            KeyCode::Esc if self.in_detail => self.leave_detail(),
            KeyCode::Up | KeyCode::Char('k') => self.step(false, 1),
            KeyCode::Down | KeyCode::Char('j') => self.step(true, 1),
            KeyCode::PageUp => self.step(false, self.page),
            KeyCode::PageDown => self.step(true, self.page),
            KeyCode::Home => self.step(false, usize::MAX),
            KeyCode::End => self.step(true, usize::MAX),
            _ => {
                return match self.section {
                    Section::Activity => {
                        self.press_activity(code);
                        Pressed::Nothing
                    }
                    Section::Connections => {
                        self.in_detail |= code == KeyCode::Enter;
                        Pressed::Nothing
                    }
                    Section::Settings => self.press_settings(code),
                };
            }
        }
        Pressed::Nothing
    }

    fn open(&mut self, section: Section) {
        if section != self.section {
            self.section = section;
            self.list_top = 0;
        }
        self.leave_detail();
    }

    /// Moves the selection, or scrolls the details while they have the keys.
    /// Drawing limits a scroll that went past the end.
    fn step(&mut self, forward: bool, by: usize) {
        if self.in_detail {
            self.detail_top = moved(self.detail_top, forward, by);
            return;
        }
        self.detail_top = 0;
        match self.section {
            Section::Activity => {
                let matching = self.matching();
                let Some(last) = matching.len().checked_sub(1) else {
                    return;
                };
                let selected = self.selected_receipt();
                let at = matching.iter().position(|&index| Some(index) == selected);
                let to = moved(at.unwrap_or(0), forward, by).min(last);
                self.receipt = self
                    .contents()
                    .map(|contents| contents.activity.receipts[matching[to]].id);
            }
            Section::Connections => {
                let hosts = self.contents().map_or(0, |all| all.connections.hosts.len());
                self.connection = moved(self.connection, forward, by).min(hosts);
            }
            Section::Settings => {
                let rows = self.contents().map_or(0, |all| all.settings.rows().len());
                self.setting = moved(self.setting, forward, by).min(rows);
            }
        }
    }

    fn press_activity(&mut self, code: KeyCode) {
        match code {
            KeyCode::Enter => self.in_detail = self.selected_receipt().is_some(),
            KeyCode::Char('/') => {
                self.leave_detail();
                self.searching = true;
            }
            KeyCode::Char('o') => {
                self.query.outcome = next_filter(&OutcomeFilter::ALL, self.query.outcome);
                self.reset_list();
            }
            KeyCode::Char('s') => {
                self.query.service = next_filter(&Service::ALL, self.query.service);
                self.reset_list();
            }
            KeyCode::Esc => {
                self.query.outcome = None;
                self.query.service = None;
                self.clear_search();
            }
            _ => {}
        }
    }

    fn press_settings(&mut self, code: KeyCode) -> Pressed {
        let Some(settings) = self.contents().map(|contents| contents.settings) else {
            return Pressed::Nothing;
        };
        let toggle = matches!(code, KeyCode::Enter | KeyCode::Char(' '));
        let Some(row) = settings.rows().into_iter().nth(self.setting) else {
            if code == KeyCode::Enter {
                self.asking = Some(Asking::new(delete_confirmation(), Request::DeleteHistory));
            }
            return Pressed::Nothing;
        };
        let value = match row.control {
            Control::Switch(on) if toggle => u16::from(!on),
            Control::Days { selected, options } => match code {
                KeyCode::Left => neighbour(&options, selected, false),
                KeyCode::Right => neighbour(&options, selected, true),
                _ if toggle => neighbour(&options, selected, true),
                _ => return Pressed::Nothing,
            },
            Control::Switch(_) => return Pressed::Nothing,
        };
        let change = (row.change)(value);
        match settings.confirmation(change) {
            Some(confirmation) => {
                self.asking = Some(Asking::new(confirmation, Request::Change(change)));
                Pressed::Nothing
            }
            None => Pressed::Ask(Request::Change(change)),
        }
    }
}

/// The key for each action on a view with no private content. Reviewing and
/// skipping need Ctrl: a request can interrupt someone who is typing, and no
/// letter they were about to press may decide what happens to it.
pub(super) fn cover_key(action: CoverAction) -> (KeyCode, bool) {
    match action {
        CoverAction::Unlock | CoverAction::Reset => (KeyCode::Enter, false),
        CoverAction::Review => (KeyCode::Char('r'), true),
        CoverAction::Skip => (KeyCode::Char('s'), true),
    }
}

pub(super) fn cover_key_label(action: CoverAction) -> &'static str {
    match action {
        CoverAction::Unlock | CoverAction::Reset => "Return",
        CoverAction::Review => "Ctrl-R",
        CoverAction::Skip => "Ctrl-S",
    }
}

fn moved(from: usize, forward: bool, by: usize) -> usize {
    if forward {
        from.saturating_add(by)
    } else {
        from.saturating_sub(by)
    }
}

/// The value after or before `current`, wrapping around.
fn neighbour<T: Copy + PartialEq>(all: &[T], current: T, forward: bool) -> T {
    let at = all.iter().position(|&value| value == current).unwrap_or(0);
    let step = if forward { 1 } else { all.len() - 1 };
    all[(at + step) % all.len()]
}

/// No filter, then each in turn, then no filter again.
fn next_filter<T: Copy + PartialEq>(all: &[T], current: Option<T>) -> Option<T> {
    match current {
        None => all.first().copied(),
        Some(value) => {
            let at = all.iter().position(|&each| each == value)?;
            all.get(at + 1).copied()
        }
    }
}
