//! Safe boundary for the Ledger window and its menu bar item, which are
//! written in Swift.
//!
//! The window only shows what it is given. It asks for an unlock, a lock, a
//! setting or a deletion through [`LedgerRequest`] and cannot do any of them
//! itself. Nothing in here can sign, read a key or open a file.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Context as _, Result, bail, ensure};
use objc2::MainThreadMarker;
use zeroize::Zeroize as _;

use crate::ledger_session::{Pending, Session, UnlockAttempt};

// Same artwork as the approval window.
static LOGO: &[u8] = include_bytes!("../../assets/oshioki-cli.png");

/// Text for the window, already escaped. Overwritten when dropped.
pub struct LedgerText(CString);

impl From<&str> for LedgerText {
    fn from(text: &str) -> Self {
        // Escaped text has no NUL. If one appears anyway, showing a mark is
        // better than refusing to replace what is on screen.
        let mut bytes = Vec::with_capacity(text.len() + 1);
        bytes.extend_from_slice(text.as_bytes());
        for byte in &mut bytes {
            if *byte == 0 {
                *byte = b'?';
            }
        }
        Self(CString::new(bytes).unwrap_or_default())
    }
}

impl Drop for LedgerText {
    fn drop(&mut self) {
        std::mem::take(&mut self.0).into_bytes().zeroize();
    }
}

pub struct LedgerMessage {
    pub title: LedgerText,
    pub message: LedgerText,
}

pub struct LedgerConfirmation {
    pub title: LedgerText,
    pub message: LedgerText,
    pub confirm: LedgerText,
}

/// A label and value. `symbol` names an SF Symbol from macOS 11 or earlier.
pub struct LedgerRow {
    pub label: LedgerText,
    pub value: LedgerText,
    pub note: Option<LedgerText>,
    pub symbol: Option<LedgerText>,
}

pub struct LedgerGroup {
    pub title: Option<LedgerText>,
    pub rows: Vec<LedgerRow>,
    pub note: Option<LedgerText>,
}

pub struct LedgerCard {
    pub title: LedgerText,
    pub symbol: LedgerText,
    pub groups: Vec<LedgerGroup>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum LedgerTone {
    Plain,
    Good,
    Alert,
    Caution,
}

pub struct LedgerReceipt {
    pub id: u64,
    pub day: LedgerText,
    pub time: LedgerText,
    pub row_title: LedgerText,
    pub row_summary: LedgerText,
    pub title: LedgerText,
    pub statement: LedgerText,
    pub command_label: LedgerText,
    pub command: LedgerText,
    pub symbol: LedgerText,
    pub tone: LedgerTone,
    pub rows: Vec<LedgerRow>,
}

pub struct LedgerChoice {
    pub label: LedgerText,
    pub value: u16,
    pub confirmation: Option<LedgerConfirmation>,
}

pub struct LedgerSetting {
    pub label: LedgerText,
    pub help: LedgerText,
    pub value: u16,
    /// Empty for a switch, whose value is 0 or 1.
    pub choices: Vec<LedgerChoice>,
}

/// Whether the receipt at an index matches the typed text and the two picked
/// filters, counted from "any" at 0.
pub type LedgerMatcher = Box<dyn Fn(usize, &str, usize, usize) -> bool + Send>;

/// Everything behind the lock.
pub struct LedgerContents {
    pub notices: Vec<LedgerText>,
    pub receipts: Vec<LedgerReceipt>,
    pub empty: Option<LedgerMessage>,
    pub cards: Vec<LedgerCard>,
    pub no_connections: Option<LedgerMessage>,
    pub connections_note: LedgerText,
    pub settings: Vec<LedgerSetting>,
    pub matches: LedgerMatcher,
}

/// Every state without private content. Keep the values aligned with
/// boundary.h.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum LedgerState {
    Locked,
    Unlocking,
    /// A request has the user's attention, so the window gives up the
    /// keyboard and cannot be brought forward.
    Approval,
    Refused,
    Unreadable,
}

const UNLOCKED: i32 = 5;

pub struct LedgerCover {
    pub state: LedgerState,
    pub message: LedgerMessage,
    /// The label of the one button, if there is something to ask for.
    pub action: Option<LedgerText>,
}

/// Copy that is the same in every state and never private.
pub struct LedgerCopy {
    pub title: LedgerText,
    pub sections: [LedgerText; 3],
    pub lock: LedgerText,
    pub locked: LedgerText,
    pub cancel: LedgerText,
    pub search: LedgerText,
    /// The first entry means "any".
    pub outcomes: Vec<LedgerText>,
    pub services: Vec<LedgerText>,
    pub no_matches: LedgerMessage,
    pub locked_message: LedgerMessage,
    pub unlock: LedgerText,
    pub delete_label: LedgerText,
    pub delete_help: LedgerText,
    pub delete_confirmation: LedgerConfirmation,
    pub reset_confirmation: LedgerConfirmation,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LedgerLock {
    /// The user locked, or cancelled an unlock.
    Button,
    Closed,
    /// The window lost the keyboard while unlocked.
    FocusLost,
}

/// Something the user asked for. The window shows no result until it is sent
/// one, except that it has already cleared itself when it reports a lock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LedgerRequest {
    Unlock(UnlockAttempt),
    Lock(LedgerLock),
    /// The setting's index and its new value.
    Change(usize, u16),
    /// The user has confirmed.
    Delete,
    /// The user has confirmed.
    Reset,
    /// Input while unlocked, at most once a second, for an idle limit.
    Active,
}

type Handler = Arc<dyn Fn(LedgerRequest) + Send + Sync>;

struct Shared {
    handler: Handler,
    session: Session<LedgerCover, LedgerContents>,
}

static SHARED: Mutex<Option<Shared>> = Mutex::new(None);
/// Answers searches in the contents now on screen. Present only while
/// contents are.
static MATCHER: Mutex<Option<LedgerMatcher>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The Ledger window and its menu bar item. Dropping it removes both.
pub struct Ledger(());

impl Ledger {
    /// Adds the menu bar item. The window stays closed until the user opens
    /// it. `handler` runs on the main thread and must return quickly without
    /// blocking, because approvals share that thread.
    pub fn install(
        copy: LedgerCopy,
        handler: impl Fn(LedgerRequest) + Send + Sync + 'static,
    ) -> Result<Self> {
        ensure!(crate::app_running(), "AppKit has no running event loop");
        let mut shared = lock(&SHARED);
        ensure!(shared.is_none(), "the Ledger window is already installed");
        *shared = Some(Shared {
            handler: Arc::new(handler),
            session: Session::default(),
        });
        drop(shared);
        on_main(move || {
            with_copy(&copy, |copy| {
                // SAFETY: main thread; Swift copies everything it keeps.
                unsafe { oshioki_ledger_install(copy, CALLBACKS, on_screen()) };
            });
        });
        Ok(Self(()))
    }

    /// Shows a screen with nothing private, which clears any contents.
    ///
    /// With an attempt the screen answers that unlock, and is dropped with a
    /// result of false once the user no longer wants it. Without one it always
    /// applies and ends whatever unlock there is, except that `Unlocking` has
    /// nothing to say without an attempt. `Approval` always applies.
    pub fn cover(&self, cover: LedgerCover, attempt: Option<UnlockAttempt>) -> bool {
        let shown = lock(&SHARED).as_mut().is_some_and(|shared| {
            let session = &mut shared.session;
            match (cover.state, attempt) {
                (LedgerState::Unlocking, None) => false,
                (LedgerState::Unlocking, Some(attempt)) => session.unlocking(attempt, cover),
                (LedgerState::Approval, _) | (_, None) => {
                    session.cover(cover);
                    true
                }
                (_, Some(attempt)) => session.ended(attempt, cover),
            }
        });
        if shown {
            on_main(show_pending);
        }
        shown
    }

    /// Shows contents, or drops them and returns false when `attempt` is no
    /// longer the unlock the user is waiting for or reading under.
    pub fn unlocked(&self, attempt: UnlockAttempt, contents: LedgerContents) -> bool {
        let accepted = lock(&SHARED)
            .as_mut()
            .is_some_and(|shared| shared.session.unlocked(attempt, contents));
        if accepted {
            on_main(show_pending);
        }
        accepted
    }

    /// Does what the menu bar item does. Call it only for a user's own action,
    /// because it brings the window forward.
    pub fn open(&self) {
        on_main(|| {
            // SAFETY: main thread; without an installed window this does
            // nothing.
            unsafe { oshioki_ledger_open() };
        });
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        *lock(&SHARED) = None;
        on_main(|| {
            *lock(&MATCHER) = None;
            // SAFETY: main thread.
            unsafe { oshioki_ledger_remove() };
        });
    }
}

/// Only the prototype feature can hide the window, for tests.
fn on_screen() -> bool {
    #[cfg(feature = "prototype")]
    let hidden = crate::prototype::ledger_is_hidden();
    #[cfg(not(feature = "prototype"))]
    let hidden = false;
    !hidden
}

/// Runs on the main thread. Newer screens replace older ones that were never
/// shown, so this may find nothing left to do.
fn show_pending() {
    let pending = lock(&SHARED)
        .as_mut()
        .and_then(|shared| shared.session.take());
    match pending {
        None => {}
        Some(Pending::Covered(cover) | Pending::Unlocking(cover)) => {
            *lock(&MATCHER) = None;
            with_cover(&cover, |screen| {
                // SAFETY: main thread; Swift copies everything it keeps.
                unsafe { oshioki_ledger_apply(screen) };
            });
        }
        Some(Pending::Unlocked(contents)) => with_contents(contents, |screen| {
            // SAFETY: as above.
            unsafe { oshioki_ledger_apply(screen) };
        }),
    }
}

/// What an offscreen render shows.
#[allow(clippy::struct_excessive_bools)]
pub struct LedgerRender<'a> {
    pub width: f64,
    pub height: f64,
    pub dark: bool,
    pub section: i32,
    pub selected: usize,
    pub search: &'a str,
    /// Counted from "any" at 0.
    pub outcome: usize,
    /// Open the first confirmation the section offers.
    pub confirming: bool,
    /// In a narrow window, show the receipt instead of the list.
    pub reading: bool,
    pub reduce_motion: bool,
}

/// Draws the same window without ever putting it on screen.
pub fn render_ledger(
    copy: &LedgerCopy,
    screen: std::result::Result<LedgerContents, LedgerCover>,
    options: &LedgerRender<'_>,
    path: &Path,
) -> Result<()> {
    ensure!(
        MainThreadMarker::new().is_some(),
        "render on the main thread"
    );
    let path = CString::new(path.as_os_str().as_encoded_bytes()).context("render path")?;
    let search = LedgerText::from(options.search);
    let options = RawRender {
        width: options.width,
        height: options.height,
        search: search.0.as_ptr(),
        selected: options.selected,
        outcome: options.outcome,
        section: options.section,
        dark: options.dark,
        confirming: options.confirming,
        reading: options.reading,
        reduce_motion: options.reduce_motion,
    };
    let mut written = false;
    with_copy(copy, |copy| {
        let mut draw = |screen: &RawScreen| {
            // SAFETY: main thread, checked above. All pointers outlive the
            // call, and no window is ordered onto the screen.
            written =
                unsafe { oshioki_ledger_render(copy, CALLBACKS, screen, options, path.as_ptr()) };
        };
        match screen {
            Ok(contents) => with_contents(contents, draw),
            Err(cover) => with_cover(&cover, &mut draw),
        }
    });
    *lock(&MATCHER) = None;
    if !written {
        bail!("offscreen Ledger render failed");
    }
    Ok(())
}

pub fn render_ledger_menu_bar(path: &Path, dark: bool) -> Result<()> {
    ensure!(
        MainThreadMarker::new().is_some(),
        "render on the main thread"
    );
    let path = CString::new(path.as_os_str().as_encoded_bytes()).context("render path")?;
    // SAFETY: main thread; no status item is created.
    ensure!(
        unsafe { oshioki_ledger_render_menu_bar(path.as_ptr(), dark) },
        "offscreen menu bar render failed"
    );
    Ok(())
}

// ---- Calls from Swift, all on the main thread -------------------------------

const CALLBACKS: RawCallbacks = RawCallbacks { request, matches };

extern "C" fn request(kind: i32, a: i32, b: i32) {
    let (handler, request) = {
        let mut shared = lock(&SHARED);
        let Some(shared) = shared.as_mut() else {
            return;
        };
        let session = &mut shared.session;
        let request = match (kind, a) {
            (0, _) => match session.begin() {
                Some(attempt) => LedgerRequest::Unlock(attempt),
                None => return,
            },
            (1, reason) => {
                *lock(&MATCHER) = None;
                if !session.locked() {
                    return;
                }
                LedgerRequest::Lock(match reason {
                    1 => LedgerLock::Closed,
                    2 => LedgerLock::FocusLost,
                    _ => LedgerLock::Button,
                })
            }
            // The user pressed something on a screen that is being replaced.
            (2 | 3, _) if !session.is_live() => return,
            (4, _) if session.is_covering() => return,
            (2, index) => match (usize::try_from(index), u16::try_from(b)) {
                (Ok(index), Ok(value)) => LedgerRequest::Change(index, value),
                _ => return,
            },
            (3, _) => LedgerRequest::Delete,
            (4, _) => LedgerRequest::Reset,
            (5, _) => LedgerRequest::Active,
            _ => return,
        };
        (Arc::clone(&shared.handler), request)
    };
    // Called without the lock, so the handler may send a new screen.
    handler(request);
}

extern "C" fn matches(receipt: usize, text: *const c_char, outcome: usize, service: usize) -> bool {
    // SAFETY: Swift passes a NUL-terminated string that outlives the call.
    let text = unsafe { CStr::from_ptr(text) }.to_string_lossy();
    lock(&MATCHER)
        .as_ref()
        .is_some_and(|matches| matches(receipt, &text, outcome, service))
}

pub(crate) fn on_main(work: impl FnOnce() + Send + 'static) {
    extern "C" fn run<F: FnOnce()>(work: *mut c_void) {
        // SAFETY: this is the box leaked below, and libdispatch runs it once.
        let work = unsafe { Box::from_raw(work.cast::<F>()) };
        work();
    }
    fn send<F: FnOnce() + Send + 'static>(work: F) {
        // SAFETY: the main queue is a static of libdispatch, which hands the
        // box to `run` exactly once.
        unsafe {
            dispatch_async_f(
                &raw const _dispatch_main_q,
                Box::into_raw(Box::new(work)).cast(),
                run::<F>,
            );
        };
    }
    send(work);
}

// ---- C layout ---------------------------------------------------------------

/// Owns the arrays the raw structs point into. Growing the outer vector moves
/// only the inner vectors' headers, never their elements.
#[derive(Default)]
struct Arena {
    rows: Vec<Vec<RawRow>>,
    groups: Vec<Vec<RawGroup>>,
    choices: Vec<Vec<RawChoice>>,
}

fn keep<T>(store: &mut Vec<Vec<T>>, items: Vec<T>) -> (*const T, usize) {
    let kept = (items.as_ptr(), items.len());
    store.push(items);
    kept
}

fn optional(text: Option<&LedgerText>) -> *const c_char {
    text.map_or(ptr::null(), |text| text.0.as_ptr())
}

fn pointers(texts: &[LedgerText]) -> Vec<*const c_char> {
    texts.iter().map(|text| text.0.as_ptr()).collect()
}

impl LedgerMessage {
    fn raw(&self) -> RawMessage {
        RawMessage {
            title: self.title.0.as_ptr(),
            message: self.message.0.as_ptr(),
        }
    }
}

const NO_MESSAGE: RawMessage = RawMessage {
    title: ptr::null(),
    message: ptr::null(),
};

impl LedgerConfirmation {
    fn raw(&self) -> RawConfirmation {
        RawConfirmation {
            title: self.title.0.as_ptr(),
            message: self.message.0.as_ptr(),
            confirm: self.confirm.0.as_ptr(),
        }
    }
}

fn raw_rows(arena: &mut Arena, rows: &[LedgerRow]) -> (*const RawRow, usize) {
    let rows = rows
        .iter()
        .map(|row| RawRow {
            label: row.label.0.as_ptr(),
            value: row.value.0.as_ptr(),
            note: optional(row.note.as_ref()),
            symbol: optional(row.symbol.as_ref()),
        })
        .collect();
    keep(&mut arena.rows, rows)
}

fn with_copy(copy: &LedgerCopy, call: impl FnOnce(&RawCopy)) {
    let outcomes = pointers(&copy.outcomes);
    let services = pointers(&copy.services);
    call(&RawCopy {
        title: copy.title.0.as_ptr(),
        sections: [
            copy.sections[0].0.as_ptr(),
            copy.sections[1].0.as_ptr(),
            copy.sections[2].0.as_ptr(),
        ],
        lock: copy.lock.0.as_ptr(),
        locked: copy.locked.0.as_ptr(),
        cancel: copy.cancel.0.as_ptr(),
        search: copy.search.0.as_ptr(),
        outcomes: outcomes.as_ptr(),
        outcome_count: outcomes.len(),
        services: services.as_ptr(),
        service_count: services.len(),
        no_matches: copy.no_matches.raw(),
        locked_message: copy.locked_message.raw(),
        unlock: copy.unlock.0.as_ptr(),
        delete_label: copy.delete_label.0.as_ptr(),
        delete_help: copy.delete_help.0.as_ptr(),
        delete_confirmation: copy.delete_confirmation.raw(),
        reset_confirmation: copy.reset_confirmation.raw(),
        logo: LOGO.as_ptr(),
        logo_size: LOGO.len(),
    });
}

fn with_cover(cover: &LedgerCover, call: impl FnOnce(&RawScreen)) {
    call(&RawScreen {
        state: cover.state as i32,
        message: cover.message.raw(),
        action: optional(cover.action.as_ref()),
        contents: ptr::null(),
    });
}

/// The rows point into `arena` and `settings`, which must outlive them.
fn raw_settings(arena: &mut Arena, settings: &[LedgerSetting]) -> Vec<RawSetting> {
    settings
        .iter()
        .map(|setting| {
            let choices = setting
                .choices
                .iter()
                .map(|choice| RawChoice {
                    label: choice.label.0.as_ptr(),
                    confirmation: choice
                        .confirmation
                        .as_ref()
                        .map_or(NO_CONFIRMATION, LedgerConfirmation::raw),
                    value: choice.value,
                })
                .collect();
            let (choices, choice_count) = keep(&mut arena.choices, choices);
            RawSetting {
                label: setting.label.0.as_ptr(),
                help: setting.help.0.as_ptr(),
                choices,
                choice_count,
                value: setting.value,
            }
        })
        .collect()
}

/// Installs the matcher for the contents, then lends them to `call`. The
/// strings are wiped as soon as it returns.
fn with_contents(contents: LedgerContents, call: impl FnOnce(&RawScreen)) {
    let LedgerContents {
        notices,
        receipts,
        empty,
        cards,
        no_connections,
        connections_note,
        settings,
        matches,
    } = contents;
    *lock(&MATCHER) = Some(matches);
    let mut arena = Arena::default();
    let notices_raw = pointers(&notices);
    let receipts_raw: Vec<_> = receipts
        .iter()
        .map(|receipt| {
            let (rows, row_count) = raw_rows(&mut arena, &receipt.rows);
            RawReceipt {
                id: receipt.id,
                day: receipt.day.0.as_ptr(),
                time: receipt.time.0.as_ptr(),
                row_title: receipt.row_title.0.as_ptr(),
                row_summary: receipt.row_summary.0.as_ptr(),
                title: receipt.title.0.as_ptr(),
                statement: receipt.statement.0.as_ptr(),
                command_label: receipt.command_label.0.as_ptr(),
                command: receipt.command.0.as_ptr(),
                symbol: receipt.symbol.0.as_ptr(),
                rows,
                row_count,
                tone: receipt.tone as i32,
            }
        })
        .collect();
    let cards_raw: Vec<_> = cards
        .iter()
        .map(|card| {
            let groups = card
                .groups
                .iter()
                .map(|group| {
                    let (rows, row_count) = raw_rows(&mut arena, &group.rows);
                    RawGroup {
                        title: optional(group.title.as_ref()),
                        note: optional(group.note.as_ref()),
                        rows,
                        row_count,
                    }
                })
                .collect();
            let (groups, group_count) = keep(&mut arena.groups, groups);
            RawCard {
                title: card.title.0.as_ptr(),
                symbol: card.symbol.0.as_ptr(),
                groups,
                group_count,
            }
        })
        .collect();
    let settings_raw = raw_settings(&mut arena, &settings);
    let raw = RawContents {
        notices: notices_raw.as_ptr(),
        notice_count: notices_raw.len(),
        receipts: receipts_raw.as_ptr(),
        receipt_count: receipts_raw.len(),
        empty: empty.as_ref().map_or(NO_MESSAGE, LedgerMessage::raw),
        cards: cards_raw.as_ptr(),
        card_count: cards_raw.len(),
        no_connections: no_connections
            .as_ref()
            .map_or(NO_MESSAGE, LedgerMessage::raw),
        connections_note: connections_note.0.as_ptr(),
        settings: settings_raw.as_ptr(),
        setting_count: settings_raw.len(),
    };
    call(&RawScreen {
        state: UNLOCKED,
        message: NO_MESSAGE,
        action: ptr::null(),
        contents: &raw const raw,
    });
}

#[repr(C)]
struct RawMessage {
    title: *const c_char,
    message: *const c_char,
}

#[repr(C)]
struct RawConfirmation {
    title: *const c_char,
    message: *const c_char,
    confirm: *const c_char,
}

const NO_CONFIRMATION: RawConfirmation = RawConfirmation {
    title: ptr::null(),
    message: ptr::null(),
    confirm: ptr::null(),
};

#[repr(C)]
struct RawRow {
    label: *const c_char,
    value: *const c_char,
    note: *const c_char,
    symbol: *const c_char,
}

#[repr(C)]
struct RawGroup {
    title: *const c_char,
    note: *const c_char,
    rows: *const RawRow,
    row_count: usize,
}

#[repr(C)]
struct RawCard {
    title: *const c_char,
    symbol: *const c_char,
    groups: *const RawGroup,
    group_count: usize,
}

#[repr(C)]
struct RawReceipt {
    id: u64,
    day: *const c_char,
    time: *const c_char,
    row_title: *const c_char,
    row_summary: *const c_char,
    title: *const c_char,
    statement: *const c_char,
    command_label: *const c_char,
    command: *const c_char,
    symbol: *const c_char,
    rows: *const RawRow,
    row_count: usize,
    tone: i32,
}

#[repr(C)]
struct RawChoice {
    label: *const c_char,
    confirmation: RawConfirmation,
    value: u16,
}

#[repr(C)]
struct RawSetting {
    label: *const c_char,
    help: *const c_char,
    choices: *const RawChoice,
    choice_count: usize,
    value: u16,
}

#[repr(C)]
struct RawContents {
    notices: *const *const c_char,
    notice_count: usize,
    receipts: *const RawReceipt,
    receipt_count: usize,
    empty: RawMessage,
    cards: *const RawCard,
    card_count: usize,
    no_connections: RawMessage,
    connections_note: *const c_char,
    settings: *const RawSetting,
    setting_count: usize,
}

#[repr(C)]
struct RawScreen {
    state: i32,
    message: RawMessage,
    action: *const c_char,
    contents: *const RawContents,
}

#[repr(C)]
struct RawCopy {
    title: *const c_char,
    sections: [*const c_char; 3],
    lock: *const c_char,
    locked: *const c_char,
    cancel: *const c_char,
    search: *const c_char,
    outcomes: *const *const c_char,
    outcome_count: usize,
    services: *const *const c_char,
    service_count: usize,
    no_matches: RawMessage,
    locked_message: RawMessage,
    unlock: *const c_char,
    delete_label: *const c_char,
    delete_help: *const c_char,
    delete_confirmation: RawConfirmation,
    reset_confirmation: RawConfirmation,
    logo: *const u8,
    logo_size: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawCallbacks {
    request: extern "C" fn(i32, i32, i32),
    matches: extern "C" fn(usize, *const c_char, usize, usize) -> bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
// Four independent switches of a drawing, not a state machine.
#[allow(clippy::struct_excessive_bools)]
struct RawRender {
    width: f64,
    height: f64,
    search: *const c_char,
    selected: usize,
    outcome: usize,
    section: i32,
    dark: bool,
    confirming: bool,
    reading: bool,
    reduce_motion: bool,
}

// boundary.h asserts the same numbers.
const _: () = {
    assert!(size_of::<RawConfirmation>() == 24);
    assert!(size_of::<RawRow>() == 32);
    assert!(size_of::<RawGroup>() == 32);
    assert!(size_of::<RawCard>() == 32);
    assert!(size_of::<RawReceipt>() == 104);
    assert!(size_of::<RawChoice>() == 40);
    assert!(size_of::<RawSetting>() == 40);
    assert!(size_of::<RawContents>() == 104);
    assert!(size_of::<RawScreen>() == 40);
    assert!(size_of::<RawCopy>() == 216);
    assert!(size_of::<RawRender>() == 48);
};

unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(
        queue: *const c_void,
        context: *mut c_void,
        work: extern "C" fn(*mut c_void),
    );
    fn oshioki_ledger_install(copy: *const RawCopy, callbacks: RawCallbacks, on_screen: bool);
    fn oshioki_ledger_remove();
    fn oshioki_ledger_apply(screen: *const RawScreen);
    fn oshioki_ledger_open();
    fn oshioki_ledger_render(
        copy: *const RawCopy,
        callbacks: RawCallbacks,
        screen: *const RawScreen,
        options: RawRender,
        path: *const c_char,
    ) -> bool;
    fn oshioki_ledger_render_menu_bar(path: *const c_char, dark: bool) -> bool;
}
