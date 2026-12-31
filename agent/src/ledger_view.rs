//! Display-only model of the Ledger, shared by the Mac window and the terminal.
//!
//! Callers pass in plain facts and get back finished copy: the same sections,
//! labels, order and receipt fields in both places. Nothing here reads a
//! store, a key or a clock, asks for Touch ID or decides that a viewer is
//! unlocked. A caller that owns those things picks the [`LedgerView`].
//!
//! Every string that came from a request passes through
//! [`escape_for_terminal`] on the way in, so no viewer has to escape again.
//! Private strings are overwritten when they are dropped. Do not derive
//! `Debug` on types that hold them or use their contents in diagnostics.

use std::{borrow::Cow, collections::BTreeMap};

use time::{OffsetDateTime, UtcOffset};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use oshioki_protocol::escape_for_terminal;

use crate::approval_view::{quote_argument, quote_argv};

pub const TITLE: &str = "Oshioki";
pub const LOCK_LABEL: &str = "Lock";
pub const LOCKED_LABEL: &str = "Locked";
pub const CANCEL_LABEL: &str = "Cancel";
pub const SEARCH_LABEL: &str = "Search activity";
pub const NOT_KNOWN: &str = "Not known";

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

// ---- Facts a caller supplies ------------------------------------------------

/// A moment and the local time zone in force at it. The caller resolves the
/// zone, because a week of history can cross a clock change.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    pub unix: i64,
    pub offset_seconds: i32,
    /// Such as `PST`. Never text from a request.
    pub zone: &'static str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// Approval of one exact command.
    Command,
    /// A sudo login, which authorizes no particular command.
    Authentication,
    /// A Windows UAC elevation prompt.
    WindowsUac,
}

impl Service {
    /// The order both viewers list service filters in.
    pub const ALL: [Self; 3] = [Self::Command, Self::Authentication, Self::WindowsUac];

    pub fn label(self) -> &'static str {
        match self {
            Self::Command => "Sudo command",
            Self::Authentication => "Sudo authentication",
            Self::WindowsUac => "Windows UAC",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
    Authenticate,
}

impl Decision {
    pub fn label(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Deny => "Deny",
            Self::Authenticate => "Authenticate",
        }
    }
}

/// How a request ended on this Mac. None of these says a command ran.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Signed(Decision),
    /// A configured safety filter rejected the request before Touch ID.
    AutoDenied,
    /// macOS reports its own cancellation the same way as the user's.
    Dismissed,
    Expired,
    NoDecision,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Signed(_) => "Signed here",
            Self::AutoDenied => "Auto-denied",
            Self::Dismissed => "Dismissed here",
            Self::Expired => "Expired",
            Self::NoDecision => "No decision",
        }
    }

    fn statement(self) -> &'static str {
        match self {
            Self::Signed(Decision::Approve) => {
                "This Mac signed an approval. Oshioki can’t tell whether the command ran."
            }
            Self::Signed(Decision::Deny) => "This Mac signed a denial for this request.",
            Self::Signed(Decision::Authenticate) => {
                "This Mac signed this sudo login. Oshioki can’t tell what ran afterwards."
            }
            Self::AutoDenied => {
                "A safety filter rejected this request before prompting Touch ID and sent feedback to the agent."
            }
            Self::Dismissed => {
                "You or macOS closed the request on this Mac. No signed denial was sent."
            }
            Self::Expired => "The deadline passed before this Mac answered.",
            Self::NoDecision => "The request ended on this Mac without an answer.",
        }
    }
}

/// Whether the answer left this Mac. It never means the host acted on it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Sent,
    Failed,
    /// Nothing to send, or no attempt was recorded.
    NotRecorded,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Socket,
    Nats,
    Direct,
}

#[derive(Clone)]
pub struct Account {
    pub name: Option<String>,
    pub uid: u32,
}

#[derive(Clone)]
pub enum Executable {
    /// The path sudo resolved.
    Resolved(String),
    /// The command word as typed. Sudo may have run another path.
    AsTyped(String),
    NotKnown,
}

/// Present only while the user has turned on full command capture.
#[derive(Clone)]
pub struct CapturedCommand {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
}

/// Present for `sudoedit` receipts.
#[derive(Clone)]
pub struct EditReceipt {
    pub file_count: usize,
    pub editor: String,
    pub targets: Vec<String>,
}

/// Present for Windows UAC receipts.
#[derive(Clone)]
pub struct UacReceipt {
    pub publisher: Option<String>,
    pub application: Option<String>,
}

impl Drop for UacReceipt {
    fn drop(&mut self) {
        self.publisher.zeroize();
        self.application.zeroize();
    }
}

/// One request as recorded, before escaping.
#[derive(Clone)]
pub struct ReceiptFacts {
    /// Identifies the receipt while the view is refreshed, for selection.
    pub id: u64,
    pub at: Moment,
    pub service: Service,
    /// The PAM service of an authentication.
    pub pam_service: Option<String>,
    pub host: String,
    pub requester: Account,
    pub target: Account,
    pub outcome: Outcome,
    pub delivery: Delivery,
    pub transport: Transport,
    pub executable: Executable,
    pub captured: Option<CapturedCommand>,
    pub edit: Option<EditReceipt>,
    pub uac: Option<UacReceipt>,
    /// Agent-supplied reason (`OSHIOKI_REASON`), present only when command capture was on.
    pub agent_reason: Option<String>,
    /// Origin locator (`kind`, `target`), present only when command capture was on.
    pub origin: Option<(String, String)>,
    /// Safety filter result summary `(filter_name, verdict_label, summary, feedback, signals)`.
    pub filter: Option<FilterFacts>,
    /// Fingerprints of the devices the host sent the request to.
    pub recipients: Vec<String>,
}

/// Recorded safety-filter details before escaping.
#[derive(Clone)]
pub struct FilterFacts {
    pub filter_name: String,
    pub verdict_label: &'static str,
    pub summary: Option<String>,
    pub feedback: Option<String>,
    pub signals: Vec<(String, String)>,
}

impl Drop for FilterFacts {
    fn drop(&mut self) {
        self.filter_name.zeroize();
        self.summary.zeroize();
        self.feedback.zeroize();
        for (label, value) in &mut self.signals {
            label.zeroize();
            value.zeroize();
        }
    }
}

impl Drop for ReceiptFacts {
    fn drop(&mut self) {
        self.host.zeroize();
        self.pam_service.zeroize();
        self.requester.name.zeroize();
        self.target.name.zeroize();
        if let Executable::Resolved(path) | Executable::AsTyped(path) = &mut self.executable {
            path.zeroize();
        }
        if let Some(captured) = &mut self.captured {
            captured.argv.zeroize();
            captured.cwd.zeroize();
        }
        if let Some(edit) = &mut self.edit {
            edit.editor.zeroize();
            edit.targets.zeroize();
        }
        self.uac = None;
        self.agent_reason.zeroize();
        if let Some((kind, target)) = &mut self.origin {
            kind.zeroize();
            target.zeroize();
        }
        self.filter = None;
        self.recipients.zeroize();
    }
}

/// This Mac's own identity.
#[derive(Clone)]
pub struct ThisMac {
    pub name: String,
    pub fingerprint: String,
}

/// The settings an unlocked Ledger shows.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Settings {
    pub recording: bool,
    pub retention_days: u16,
    pub capture_commands: bool,
    pub allow_tmux: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            recording: false,
            retention_days: 7,
            capture_commands: false,
            allow_tmux: false,
        }
    }
}

/// Everything behind the lock.
pub struct LedgerFacts {
    pub this_mac: ThisMac,
    /// In any order. Expired receipts must already be gone.
    pub receipts: Vec<ReceiptFacts>,
    pub settings: Settings,
    /// Receipts this Mac failed to save since the agent started.
    pub unsaved: u64,
    /// Saved records that could not be read.
    pub unreadable: u64,
    /// Settings could not be read or saved, so nothing is deleted by age.
    pub deletion_paused: bool,
}

// ---- What a viewer shows ----------------------------------------------------

/// One complete picture. Anything but [`Self::Unlocked`] carries nothing
/// private, so switching to it is what clears the viewer.
pub enum LedgerView {
    Locked,
    Unlocking,
    /// A live approval has the user's attention.
    ApprovalWaiting,
    /// A request interrupted an unlock. The approval opens on review or after a short wait.
    Handoff(usize),
    Refused(Refusal),
    /// The history key no longer works, so nothing saved can be read.
    Unreadable,
    Unlocked(Box<Contents>),
}

/// Why an unlock did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Refusal {
    Cancelled,
    Failed,
    TimedOut,
    TouchIdUnavailable,
    OtherViewer,
    OpenInTerminal,
    OpenInWindow,
    WindowUnavailable,
    OtherPrompt,
    Unavailable,
    /// Terminal only: remote, shared, redirected or unverifiable.
    NotLocalTerminal,
    /// Terminal only: verification ran out of time and can be retried.
    TerminalCheckTimedOut,
    /// Terminal only: inside tmux without the setting that allows it.
    TmuxNotAllowed,
    /// Terminal only: the tmux client has no verified Terminal or Rex endpoint.
    TmuxUnverifiedTerminal,
    /// Terminal only: Ledger could not lock itself on focus loss.
    NoFocusReports,
}

impl Refusal {
    pub const ALL: [Self; 15] = [
        Self::Cancelled,
        Self::Failed,
        Self::TimedOut,
        Self::TouchIdUnavailable,
        Self::OtherViewer,
        Self::OpenInTerminal,
        Self::OpenInWindow,
        Self::WindowUnavailable,
        Self::OtherPrompt,
        Self::Unavailable,
        Self::NotLocalTerminal,
        Self::TerminalCheckTimedOut,
        Self::TmuxNotAllowed,
        Self::TmuxUnverifiedTerminal,
        Self::NoFocusReports,
    ];
}

/// What the user can do from a view with no private content.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CoverAction {
    Unlock,
    /// Show the waiting request. The Mac offers this in the approval window.
    Review,
    /// End the waiting request on this Mac without an answer.
    Skip,
    /// Reset, once [`reset_confirmation`] is confirmed.
    Reset,
}

impl CoverAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unlock => "Unlock with Touch ID",
            Self::Review => "Review request",
            Self::Skip => "Skip request",
            Self::Reset => "Reset history…",
        }
    }
}

/// The whole of a view with no private content.
#[derive(Clone)]
pub struct Cover {
    pub title: Cow<'static, str>,
    pub message: &'static str,
    pub actions: &'static [CoverAction],
}

impl LedgerView {
    pub fn unlocked(facts: &LedgerFacts) -> Self {
        Self::unlocked_with_activity_limit(facts, usize::MAX)
    }

    pub(crate) fn unlocked_with_activity_limit(facts: &LedgerFacts, limit: usize) -> Self {
        Self::Unlocked(Box::new(Contents::new(facts, limit)))
    }

    /// The copy for every view but the unlocked one.
    pub fn cover(&self) -> Option<Cover> {
        let (title, message, actions): (_, _, &[CoverAction]) = match self {
            Self::Unlocked(_) => return None,
            Self::Locked => (
                "Oshioki is locked",
                "Unlock to read this Mac’s history. Reading it never approves a request.",
                &[CoverAction::Unlock],
            ),
            Self::Unlocking => (
                "Waiting for Touch ID",
                "Touch the sensor to read this Mac’s history. This never approves a request.",
                &[],
            ),
            Self::ApprovalWaiting => (
                "Approval waiting",
                "Answer the request first. Oshioki stays locked until it’s finished.",
                &[],
            ),
            Self::Handoff(count) => {
                let requests = if *count == 1 { "request" } else { "requests" };
                return Some(Cover {
                    title: format!("{count} {requests} waiting").into(),
                    message: "Review now or wait for approval to open. If you skip, each request ends \
                              without an answer from this Mac. A local sudo may be refused at once.",
                    actions: &[CoverAction::Review, CoverAction::Skip],
                });
            }
            Self::Unreadable => (
                "This history can’t be read",
                "The key that protects these receipts no longer works. Changing the fingerprints \
                 on this Mac does this. Approvals and enrollment aren’t affected.",
                &[CoverAction::Reset],
            ),
            Self::Refused(refusal) => return Some(refusal.cover()),
        };
        Some(Cover {
            title: title.into(),
            message,
            actions,
        })
    }
}

impl Refusal {
    fn cover(self) -> Cover {
        let (title, message, retry) = match self {
            Self::Cancelled => ("Unlock cancelled", "Oshioki is still locked.", true),
            Self::Failed => (
                "Touch ID didn’t unlock Oshioki",
                "Oshioki is still locked. Try again with an enrolled finger.",
                true,
            ),
            Self::TimedOut => (
                "The unlock timed out",
                "Nobody used Touch ID within 30 seconds.",
                true,
            ),
            Self::TouchIdUnavailable => (
                "Touch ID isn’t available",
                "Open the lid or connect a keyboard with Touch ID, then try again.",
                true,
            ),
            Self::OtherViewer => (
                "Oshioki is already open",
                "Close it in the other window or terminal first.",
                true,
            ),
            Self::OpenInWindow => (
                "Oshioki is open in the Mac window",
                "Close that window to open it in this terminal.",
                true,
            ),
            Self::OpenInTerminal => (
                "Oshioki is open in a terminal",
                "Quit it in the terminal to open it here.",
                true,
            ),
            Self::WindowUnavailable => (
                "Oshioki is locked",
                "Bring this window to the front on the active Mac to unlock.",
                true,
            ),
            Self::OtherPrompt => (
                "Another Oshioki prompt is open",
                "Finish it, then try again.",
                true,
            ),
            Self::Unavailable => (
                "Oshioki isn’t available",
                "Oshioki couldn’t open its history folder or key. Approvals still work.",
                true,
            ),
            Self::NotLocalTerminal => (
                "This terminal can’t show Oshioki",
                "Open Oshioki in a terminal window on this Mac or in Rex. Oshioki needs a \
                 terminal it can verify and refuses redirected input or output.",
                false,
            ),
            Self::TerminalCheckTimedOut => (
                "Terminal check timed out",
                "Oshioki couldn’t check this terminal in time. Try again.",
                true,
            ),
            Self::TmuxNotAllowed => (
                "Oshioki isn’t allowed in tmux",
                "To allow it, open Oshioki outside tmux and change the tmux setting.",
                false,
            ),
            Self::TmuxUnverifiedTerminal => (
                "This tmux client can’t show Oshioki",
                "Open Oshioki outside tmux. To use it inside tmux, connect from Apple Terminal or Rex.",
                false,
            ),
            Self::NoFocusReports => (
                "This terminal can’t show Oshioki",
                "Open Oshioki in the Mac window or a terminal that reports focus changes. In tmux, enable focus-events and use a client with focus support.",
                false,
            ),
        };
        Cover {
            title: title.into(),
            message,
            actions: if retry { &[CoverAction::Unlock] } else { &[] },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Activity,
    Connections,
    Settings,
}

impl Section {
    pub const ALL: [Self; 3] = [Self::Activity, Self::Connections, Self::Settings];

    pub fn title(self) -> &'static str {
        match self {
            Self::Activity => "Activity",
            Self::Connections => "Connections",
            Self::Settings => "Settings",
        }
    }
}

pub struct Contents {
    pub activity: Activity,
    pub connections: Connections,
    pub settings: Settings,
    /// Said above the list in Activity and again in Settings.
    pub notices: Vec<String>,
}

impl Contents {
    fn new(facts: &LedgerFacts, activity_limit: usize) -> Self {
        let mut notices = Vec::new();
        if !facts.settings.recording && !facts.receipts.is_empty() {
            notices
                .push("Recording is off. Saved receipts stay here until they expire.".to_owned());
        }
        if facts.unsaved > 0 {
            notices.push(format!(
                "{} saved since Oshioki started. Approvals weren’t affected.",
                count(facts.unsaved, "receipt wasn’t", "receipts weren’t")
            ));
        }
        if facts.unreadable > 0 {
            notices.push(format!(
                "{} be read.",
                count(
                    facts.unreadable,
                    "saved receipt can’t",
                    "saved receipts can’t"
                )
            ));
        }
        if facts.deletion_paused {
            notices.push(
                "Settings can’t be read or saved, so old receipts aren’t being deleted.".to_owned(),
            );
        }
        Self {
            activity: Activity::new(&facts.receipts, facts.settings.recording, activity_limit),
            connections: Connections::new(&facts.this_mac, &facts.receipts),
            settings: facts.settings,
            notices,
        }
    }
}

/// A label and its already escaped value.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    #[zeroize(skip)]
    pub label: &'static str,
    pub value: String,
}

fn field(label: &'static str, value: impl Into<String>) -> Field {
    Field {
        label,
        value: value.into(),
    }
}

/// Shown in place of a list that has nothing in it.
#[derive(Clone, Copy)]
pub struct Empty {
    pub title: &'static str,
    pub message: &'static str,
}

pub const NO_MATCHES: Empty = Empty {
    title: "No matching receipts",
    message: "Try another search or filter.",
};

// ---- Activity ---------------------------------------------------------------

pub struct Activity {
    /// Newest first.
    pub receipts: Vec<Receipt>,
    /// Why there are no receipts at all. For a search that finds none, use
    /// [`NO_MATCHES`].
    pub empty: Option<Empty>,
}

/// One date in the list and the receipts under it.
pub struct Day<'a> {
    pub title: &'a str,
    /// Indexes into [`Activity::receipts`].
    pub receipts: Vec<usize>,
}

impl Activity {
    fn new(facts: &[ReceiptFacts], recording: bool, limit: usize) -> Self {
        let mut order: Vec<_> = facts.iter().collect();
        order.sort_by_key(|facts| std::cmp::Reverse(facts.at.unix));
        let empty = facts.is_empty().then_some(if recording {
            Empty {
                title: "No history yet",
                message: "Receipts appear here after this Mac handles a request.",
            }
        } else {
            Empty {
                title: "Recording is off",
                message: "Turn on recording in Settings to keep a private history of future \
                          requests.",
            }
        });
        Self {
            receipts: order.into_iter().take(limit).map(Receipt::new).collect(),
            empty,
        }
    }

    /// The receipts a query matches, newest first, grouped by local date.
    pub fn days(&self, query: &Query) -> Vec<Day<'_>> {
        let mut days: Vec<Day<'_>> = Vec::new();
        for (index, receipt) in self.receipts.iter().enumerate() {
            if !receipt.matches(query) {
                continue;
            }
            match days.last_mut() {
                Some(day) if day.title == receipt.date => day.receipts.push(index),
                _ => days.push(Day {
                    title: &receipt.date,
                    receipts: vec![index],
                }),
            }
        }
        days
    }
}

/// What the user typed and picked. Clear it whenever the viewer locks.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct Query {
    pub text: String,
    #[zeroize(skip)]
    pub outcome: Option<OutcomeFilter>,
    #[zeroize(skip)]
    pub service: Option<Service>,
}

/// Outcomes as filtered: a signed denial is still "Signed here".
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutcomeFilter {
    Signed,
    AutoDenied,
    Dismissed,
    Expired,
    NoDecision,
}

impl OutcomeFilter {
    /// The order both viewers list outcome filters in.
    pub const ALL: [Self; 5] = [
        Self::Signed,
        Self::Dismissed,
        Self::Expired,
        Self::NoDecision,
        Self::AutoDenied,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Signed => Outcome::Signed(Decision::Approve).label(),
            Self::AutoDenied => Outcome::AutoDenied.label(),
            Self::Dismissed => Outcome::Dismissed.label(),
            Self::Expired => Outcome::Expired.label(),
            Self::NoDecision => Outcome::NoDecision.label(),
        }
    }
}

pub const ANY_OUTCOME: &str = "All outcomes";
pub const ANY_SERVICE: &str = "All services";

/// One receipt, escaped and ready to show.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Receipt {
    #[zeroize(skip)]
    pub id: u64,
    #[zeroize(skip)]
    pub outcome: Outcome,
    #[zeroize(skip)]
    service: Service,
    /// Such as `Fri 25 Dec 2026`.
    pub date: String,
    /// Such as `09:41`.
    pub time: String,
    /// First line of a list row: the outcome, and `Deny` for a signed denial.
    pub row_title: String,
    /// Second line of a list row: the host and what was asked of it.
    pub row_summary: String,
    pub title: String,
    #[zeroize(skip)]
    pub statement: &'static str,
    #[zeroize(skip)]
    pub command_label: Cow<'static, str>,
    pub command: String,
    /// In display order.
    pub fields: Vec<Field>,
}

impl Receipt {
    fn new(facts: &ReceiptFacts) -> Self {
        let service = facts.service;
        let host = host_name(&facts.host);
        let (command_label, command) = command(facts);
        let mut row_title = facts.outcome.label().to_owned();
        if facts.outcome == Outcome::Signed(Decision::Deny) {
            row_title.push_str(" · Deny");
        }
        let row_summary = if let Some(edit) = &facts.edit {
            let editor = program_name(&edit.editor);
            if edit.file_count == 1 {
                let target = edit
                    .targets
                    .first()
                    .map_or_else(|| "file".to_owned(), |path| program_name(path));
                format!("{host} · edit {target} ({editor})")
            } else {
                format!("{host} · edit {} files ({editor})", edit.file_count)
            }
        } else if service == Service::WindowsUac {
            let program = facts
                .uac
                .as_ref()
                .and_then(|uac| uac.application.as_deref())
                .filter(|app| !app.is_empty())
                .map_or_else(
                    || match &facts.executable {
                        Executable::Resolved(path) | Executable::AsTyped(path) => {
                            program_name(path)
                        }
                        Executable::NotKnown => service.label().to_owned(),
                    },
                    escape_for_terminal,
                );
            format!("{host} · {program}")
        } else {
            let program = match &facts.executable {
                Executable::Resolved(path) | Executable::AsTyped(path) => program_name(path),
                Executable::NotKnown => service.label().to_owned(),
            };
            format!("{host} · {program}")
        };
        let statement = match (&facts.edit, facts.service, facts.outcome) {
            (Some(edit), _, Outcome::Signed(Decision::Approve)) if edit.file_count == 1 => {
                "This Mac signed a file edit approval. Oshioki can’t tell whether the file was changed."
            }
            (Some(_), _, Outcome::Signed(Decision::Approve)) => {
                "This Mac signed a file edit approval. Oshioki can’t tell whether the files were changed."
            }
            (_, Service::WindowsUac, Outcome::Signed(Decision::Approve)) => {
                "This Mac signed a Windows UAC approval. Oshioki can’t tell what Windows launched afterwards."
            }
            (_, Service::WindowsUac, Outcome::Signed(Decision::Deny)) => {
                "This Mac sent a denial for this Windows UAC prompt."
            }
            _ => facts.outcome.statement(),
        };
        Self {
            id: facts.id,
            outcome: facts.outcome,
            service,
            date: facts.at.date(),
            time: facts.at.time(),
            row_title,
            row_summary,
            title: title(facts, &host),
            statement,
            command_label,
            command,
            fields: fields(facts, host),
        }
    }

    /// Whether every word typed appears somewhere in what the receipt shows.
    pub fn matches(&self, query: &Query) -> bool {
        let outcome = match self.outcome {
            Outcome::Signed(_) => OutcomeFilter::Signed,
            Outcome::AutoDenied => OutcomeFilter::AutoDenied,
            Outcome::Dismissed => OutcomeFilter::Dismissed,
            Outcome::Expired => OutcomeFilter::Expired,
            Outcome::NoDecision => OutcomeFilter::NoDecision,
        };
        if query.outcome.is_some_and(|wanted| wanted != outcome)
            || query.service.is_some_and(|wanted| wanted != self.service)
        {
            return false;
        }
        let mut shown = [&self.row_title, &self.row_summary, &self.title]
            .into_iter()
            .chain([&self.command, &self.date, &self.time])
            .chain(self.fields.iter().map(|field| &field.value))
            .map(|text| Zeroizing::new(text.to_lowercase()))
            .collect::<Vec<_>>();
        shown.push(Zeroizing::new(self.service.label().to_lowercase()));
        query.text.split_whitespace().all(|word| {
            let word = Zeroizing::new(word.to_lowercase());
            // Accept a backslash typed once as well as the escaped form shown.
            let escaped = Zeroizing::new(escape_for_terminal(&word));
            shown
                .iter()
                .any(|text| text.contains(word.as_str()) || text.contains(escaped.as_str()))
        })
    }
}

fn host_name(host: &str) -> String {
    if host.is_empty() {
        NOT_KNOWN.to_owned()
    } else {
        escape_for_terminal(host)
    }
}

fn title(facts: &ReceiptFacts, host: &str) -> String {
    let action = if let Some(edit) = &facts.edit {
        let target = if facts.target.uid == 0 {
            "root".to_owned()
        } else {
            format!("UID {}", facts.target.uid)
        };
        let files = if edit.file_count == 1 {
            "file".to_owned()
        } else {
            format!("{} files", edit.file_count)
        };
        format!("Edit {files} as {target}")
    } else {
        match facts.service {
            Service::Command if facts.target.uid == 0 => "Run as administrator".to_owned(),
            Service::Command => format!("Run as UID {}", facts.target.uid),
            Service::Authentication => "Authenticate sudo".to_owned(),
            Service::WindowsUac => "Approve Windows UAC".to_owned(),
        }
    };
    // The approval window's rule: a long or odd host name appears only in its
    // own row, so it cannot crowd out the action.
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b".-_".contains(&byte);
    if !host.is_empty() && host.len() <= 16 && host.bytes().all(plain) {
        format!("{action} on {host}")
    } else {
        action
    }
}

fn command(facts: &ReceiptFacts) -> (Cow<'static, str>, String) {
    if let Some(edit) = &facts.edit {
        let target = if facts.target.uid == 0 {
            "root".to_owned()
        } else {
            format!("UID {}", facts.target.uid)
        };
        let label = if edit.file_count == 1 {
            Cow::Owned(format!("File to write as {target}"))
        } else {
            Cow::Owned(format!("Files to write as {target}"))
        };
        let value = if edit.targets.is_empty() {
            NOT_KNOWN.to_owned()
        } else {
            edit.targets
                .iter()
                .map(|path| escape_for_terminal(&quote_argument(path)))
                .collect::<Vec<_>>()
                .join("\n")
        };
        return (label, value);
    }
    if facts.service == Service::WindowsUac {
        if let Some(captured) = facts
            .captured
            .as_ref()
            .filter(|captured| !captured.argv.is_empty())
        {
            return (
                Cow::Borrowed("Observed UAC target"),
                escape_for_terminal(&captured.argv[0]),
            );
        }
        return match &facts.executable {
            Executable::Resolved(path) | Executable::AsTyped(path) => (
                Cow::Borrowed("Observed UAC target"),
                escape_for_terminal(path),
            ),
            Executable::NotKnown => (Cow::Borrowed("Observed UAC target"), NOT_KNOWN.to_owned()),
        };
    }
    if let Some(captured) = facts
        .captured
        .as_ref()
        .filter(|captured| !captured.argv.is_empty())
    {
        let line = Zeroizing::new(quote_argv(&captured.argv));
        let line = escape_for_terminal(&line);
        return match (&facts.service, &facts.executable) {
            (Service::Authentication, _) => {
                (Cow::Borrowed("Command from host, context only"), line)
            }
            (Service::Command, Executable::Resolved(path)) if *path != captured.argv[0] => {
                let path = Zeroizing::new(quote_argv(std::slice::from_ref(path)));
                (
                    Cow::Borrowed("Command"),
                    format!(
                        "Executable  {}\nArguments  {line}",
                        escape_for_terminal(&path)
                    ),
                )
            }
            (Service::Command | Service::WindowsUac, _) => (Cow::Borrowed("Command"), line),
        };
    }
    match &facts.executable {
        Executable::Resolved(path) => (Cow::Borrowed("Executable"), escape_for_terminal(path)),
        Executable::AsTyped(word) => (
            Cow::Borrowed("Executable, as typed"),
            escape_for_terminal(word),
        ),
        Executable::NotKnown => (Cow::Borrowed("Executable"), NOT_KNOWN.to_owned()),
    }
}

/// The receipt's rows, in the approval window's order and then the Ledger's.
#[allow(clippy::too_many_lines)]
fn fields(facts: &ReceiptFacts, host: String) -> Vec<Field> {
    let requester_value = if facts.service == Service::WindowsUac {
        match &facts.requester.name {
            Some(name) => escape_for_terminal(name),
            None => format!("Session {}", facts.requester.uid),
        }
    } else {
        account(&facts.requester)
    };
    let mut fields = vec![
        field("Host", host),
        field("Requested by", requester_value),
        match (&facts.edit, facts.service) {
            (Some(_), Service::Command) if facts.target.name.is_none() && facts.target.uid == 0 => {
                field("Target account", "UID 0 · root")
            }
            (None, Service::Command) if facts.target.name.is_none() && facts.target.uid == 0 => {
                field("Target account", "UID 0 · root on Unix · SYSTEM on Windows")
            }
            (_, Service::Command) => field("Target account", account(&facts.target)),
            (_, Service::Authentication) => field("Sudo account", account(&facts.target)),
            (_, Service::WindowsUac) => field(
                "Elevates as",
                match &facts.target.name {
                    Some(name) => format!("{} (Administrator)", escape_for_terminal(name)),
                    None => "Administrator".to_owned(),
                },
            ),
        },
    ];
    if let Some(uac) = &facts.uac {
        if let Some(publisher) = &uac.publisher {
            fields.push(field("Publisher", escape_for_terminal(publisher)));
        }
        if let Some(application) = &uac.application {
            fields.push(field("Application", escape_for_terminal(application)));
        }
    }
    if let Some(edit) = &facts.edit {
        let editor = facts
            .captured
            .as_ref()
            .and_then(|captured| {
                let sep = edit
                    .file_count
                    .checked_add(1)
                    .and_then(|tail| captured.argv.len().checked_sub(tail))?;
                (sep > 0 && captured.argv.get(sep).is_some_and(|arg| arg == "--"))
                    .then(|| escape_for_terminal(&quote_argv(&captured.argv[..sep])))
            })
            .unwrap_or_else(|| escape_for_terminal(&edit.editor));
        fields.push(field("Editor (as caller)", editor));
    }
    if let Some(reason) = &facts.agent_reason {
        fields.push(field("Agent said", escape_for_terminal(reason)));
    }
    if let Some(filter) = &facts.filter {
        let mut summary = format!(
            "{} · {}",
            escape_for_terminal(&filter.filter_name),
            filter.verdict_label
        );
        if let Some(text) = &filter.summary {
            summary.push_str(" — ");
            summary.push_str(&escape_for_terminal(text));
        }
        if !filter.signals.is_empty() {
            let joined = filter
                .signals
                .iter()
                .map(|(k, v)| format!("{}: {}", escape_for_terminal(k), escape_for_terminal(v)))
                .collect::<Vec<_>>()
                .join(" · ");
            summary.push_str(" (");
            summary.push_str(&joined);
            summary.push(')');
        }
        fields.push(field("Safety filter", summary));
        if let Some(feedback) = &filter.feedback {
            fields.push(field(
                "Feedback sent to agent",
                escape_for_terminal(feedback),
            ));
        }
    }
    if let Some((kind, target)) = &facts.origin {
        fields.push(field(
            "Origin session",
            format!(
                "{}:{}",
                escape_for_terminal(kind),
                escape_for_terminal(target)
            ),
        ));
    }
    if let Some(captured) = &facts.captured
        && (facts.service != Service::WindowsUac || captured.cwd.is_some())
    {
        fields.push(field(
            "Working folder",
            captured
                .cwd
                .as_deref()
                .map_or_else(|| NOT_KNOWN.to_owned(), escape_for_terminal),
        ));
    }
    fields.push(field(
        "Service",
        if facts.edit.is_some() {
            "Sudo file edit"
        } else {
            facts.service.label()
        },
    ));
    if let Some(service) = &facts.pam_service {
        fields.push(field("PAM service", escape_for_terminal(service)));
    }
    fields.push(field("Time", facts.at.full()));
    if let Outcome::Signed(decision) = facts.outcome {
        fields.push(field("Decision", decision.label()));
        fields.push(field(
            "Delivery",
            match facts.delivery {
                Delivery::Sent => "Sent",
                Delivery::Failed => "Not sent",
                Delivery::NotRecorded => NOT_KNOWN,
            },
        ));
    }
    fields.push(field(
        "Received over",
        match facts.transport {
            Transport::Socket => "Local socket",
            Transport::Nats => "NATS",
            Transport::Direct => "Direct (Tailscale)",
        },
    ));
    fields
}

fn account(account: &Account) -> String {
    match &account.name {
        Some(name) => format!("{} (UID {})", escape_for_terminal(name), account.uid),
        None => format!("UID {}", account.uid),
    }
}

/// The last part of a path. A backslash separates only Windows paths; in a
/// Unix one it is part of the name, and must not hide the rest of it.
fn program_name(path: &str) -> String {
    let unix = path.starts_with('/');
    let name = path
        .rsplit(|each| each == '/' || (each == '\\' && !unix))
        .find(|part| !part.is_empty())
        .unwrap_or(path);
    escape_for_terminal(name)
}

fn count(number: u64, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

// ---- Connections ------------------------------------------------------------

/// Observations from saved receipts. Hosts report their enrolled devices
/// without a signature, so nothing here is called confirmed.
pub struct Connections {
    pub this_mac: Vec<Field>,
    pub this_mac_note: &'static str,
    /// Most recently seen first.
    pub hosts: Vec<Host>,
    pub empty: Option<Empty>,
    pub note: String,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Host {
    pub name: String,
    /// Each service with when this Mac last saw it.
    pub services: Vec<Field>,
    /// Says who reported the devices and when.
    pub devices_title: String,
    pub devices: Vec<Device>,
    #[zeroize(skip)]
    pub devices_note: Option<&'static str>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Device {
    /// `This Mac`, or a fingerprint. Requests carry no labels.
    pub name: String,
    #[zeroize(skip)]
    pub note: Option<&'static str>,
}

pub const SERVICES_TITLE: &str = "Services seen in activity";
pub const THIS_MAC: &str = "This Mac";
pub const NOT_IN_LATEST: &str = "not in latest request";

impl Connections {
    fn new(this_mac: &ThisMac, receipts: &[ReceiptFacts]) -> Self {
        let mut hosts: BTreeMap<&str, Vec<&ReceiptFacts>> = BTreeMap::new();
        for receipt in receipts {
            hosts.entry(&receipt.host).or_default().push(receipt);
        }
        let mut hosts: Vec<_> = hosts
            .into_iter()
            .map(|(name, receipts)| {
                let seen = receipts.iter().map(|receipt| receipt.at.unix).max();
                (seen, Host::new(name, &receipts, this_mac))
            })
            .collect();
        hosts.sort_by_key(|(seen, _)| std::cmp::Reverse(*seen));
        let hosts: Vec<_> = hosts.into_iter().map(|(_, host)| host).collect();
        Self {
            this_mac: vec![
                field("Name", escape_for_terminal(&this_mac.name)),
                field("Fingerprint", escape_for_terminal(&this_mac.fingerprint)),
            ],
            this_mac_note: "This is the identity this Mac approves with. Being listed here \
                            doesn’t mean a host has enrolled it.",
            empty: hosts.is_empty().then_some(Empty {
                title: "No hosts seen yet",
                message: "A host appears here after it sends a request while recording is on.",
            }),
            hosts,
            note: "Hosts send these lists unsigned, so they don’t confirm enrollment. To confirm \
                   it and see device labels, run sudo oshioki status on the host."
                .to_owned(),
        }
    }
}

impl Host {
    #[allow(clippy::too_many_lines)]
    fn new(name: &str, receipts: &[&ReceiptFacts], this_mac: &ThisMac) -> Self {
        let latest = |matches: &dyn Fn(&ReceiptFacts) -> bool| {
            receipts
                .iter()
                .map(|receipt| &**receipt)
                .filter(|receipt| matches(receipt))
                .max_by_key(|receipt| receipt.at.unix)
                .map(|receipt| receipt.at)
        };
        let services = Service::ALL
            .into_iter()
            .filter_map(|service| {
                let at = latest(&|receipt| receipt.service == service)?;
                Some(field(service.label(), format!("last seen {}", at.full())))
            })
            .collect();
        let name = host_name(name);
        let latest_receipt = |matches: &dyn Fn(&ReceiptFacts) -> bool| {
            receipts
                .iter()
                .copied()
                .filter(|receipt| matches(receipt))
                .max_by_key(|receipt| receipt.at.unix)
        };
        let listed = latest(&|receipt| !receipt.recipients.is_empty());
        // Command requests list every active device on Unix, whereas sudo
        // authentication and Windows UAC requests leave out software-key
        // devices. On a Windows host with both `osudo` (Command) and Windows
        // UAC, the two services can also target different hardware sets (for
        // example a browser/phone enrolled for UAC), so a device present in
        // the latest Windows UAC receipt is not marked missing just because a
        // newer Command receipt omitted it.
        let latest_command = latest_receipt(&|receipt| {
            receipt.service == Service::Command && !receipt.recipients.is_empty()
        });
        let latest_uac = latest_receipt(&|receipt| {
            receipt.service == Service::WindowsUac && !receipt.recipients.is_empty()
        });
        let has_auth = latest_receipt(&|receipt| {
            receipt.service == Service::Authentication && !receipt.recipients.is_empty()
        })
        .is_some();
        let command = latest_command.map(|receipt| receipt.at);
        let mut last_seen: BTreeMap<&str, i64> = BTreeMap::new();
        for receipt in receipts {
            for fingerprint in &receipt.recipients {
                let at = last_seen.entry(fingerprint).or_insert(i64::MIN);
                *at = receipt.at.unix.max(*at);
            }
        }
        let is_not_in_latest = |fingerprint: &str, at: i64| -> bool {
            if let Some(uac) = latest_uac {
                let in_uac = uac.recipients.iter().any(|fp| fp == fingerprint);
                if in_uac {
                    return false;
                }
                let missing_from_uac = at < uac.at.unix;
                let missing_from_command = match latest_command {
                    Some(cmd) => {
                        !cmd.recipients.iter().any(|fp| fp == fingerprint) && at < cmd.at.unix
                    }
                    None => true,
                };
                missing_from_uac && missing_from_command
            } else {
                command.is_some_and(|cmd| at < cmd.unix)
            }
        };
        let mut devices: Vec<_> = last_seen.into_iter().collect();
        devices.sort_by_key(|(fingerprint, at)| {
            (
                *fingerprint != this_mac.fingerprint,
                is_not_in_latest(fingerprint, *at),
                *fingerprint,
            )
        });
        let devices_note = if listed.is_some() && command.is_none() {
            match (has_auth, latest_uac.is_some()) {
                (true, true) => Some(
                    "This list may be partial. Sudo authentication and Windows UAC requests leave \
                     out devices with software keys.",
                ),
                (false, true) => Some(
                    "This list may be partial. Windows UAC requests leave out devices with \
                     software keys.",
                ),
                (true, false) => Some(
                    "This list may be partial. Sudo authentication requests leave out devices \
                     with software keys.",
                ),
                (false, false) => None,
            }
        } else {
            None
        };
        Self {
            services,
            devices_title: match listed {
                Some(at) => format!(
                    "Enrolled devices, reported by {name}, last seen {}",
                    at.full()
                ),
                None => format!("Enrolled devices, not reported by {name}"),
            },
            name,
            devices: devices
                .into_iter()
                .map(|(fingerprint, at)| Device {
                    name: if fingerprint == this_mac.fingerprint {
                        THIS_MAC.to_owned()
                    } else {
                        escape_for_terminal(fingerprint)
                    },
                    note: is_not_in_latest(fingerprint, at).then_some(NOT_IN_LATEST),
                })
                .collect(),
            devices_note,
        }
    }
}

// ---- Settings ---------------------------------------------------------------

/// A change the user asked for. The caller that owns the settings makes it and
/// sends back a new view; a viewer never assumes it happened.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Change {
    Recording(bool),
    RetentionDays(u16),
    CaptureCommands(bool),
    AllowTmux(bool),
}

pub const RETENTION_DAYS: [u16; 3] = [1, 7, 30];

pub enum Control {
    Switch(bool),
    /// Days to keep receipts: the offered values, plus the current one if it
    /// was set to something else.
    Days {
        selected: u16,
        options: Vec<u16>,
    },
}

pub struct SettingRow {
    pub label: &'static str,
    pub help: &'static str,
    pub control: Control,
    /// The change a new value asks for. A switch sends 0 or 1.
    pub change: fn(u16) -> Change,
}

/// Asked before something that deletes receipts. The default is to cancel.
#[derive(Clone, PartialEq, Eq)]
pub struct Confirmation {
    pub title: String,
    pub message: String,
    pub confirm: &'static str,
}

pub fn days_label(days: u16) -> String {
    count(u64::from(days), "day", "days")
}

pub const DELETE_LABEL: &str = "Delete history…";
pub const DELETE_HELP: &str = "Deletes every saved receipt. This asks you to confirm.";

pub fn delete_confirmation() -> Confirmation {
    Confirmation {
        title: "Delete all saved history?".into(),
        message: "This deletes every receipt saved on this Mac and can’t be undone. Your \
                  settings and enrollment stay the same."
            .into(),
        confirm: "Delete history",
    }
}

pub fn reset_confirmation() -> Confirmation {
    Confirmation {
        title: "Reset unreadable history?".into(),
        message: "This deletes the receipts that can’t be read and can’t be undone. Your \
                  enrollment stays the same."
            .into(),
        confirm: "Reset history",
    }
}

impl Settings {
    /// In display order.
    pub fn rows(self) -> [SettingRow; 4] {
        let mut options = RETENTION_DAYS.to_vec();
        if !options.contains(&self.retention_days) {
            options.push(self.retention_days);
            options.sort_unstable();
        }
        [
            SettingRow {
                label: "Save receipts on this Mac",
                help: "Saves who asked, the host, account and program, the devices the host \
                       listed, and how the request ended. Turning this off locks Ledger. Saved receipts stay until they \
                       expire.",
                control: Control::Switch(self.recording),
                change: |value| Change::Recording(value != 0),
            },
            SettingRow {
                label: "Keep receipts for",
                help: "Older receipts are deleted automatically.",
                control: Control::Days {
                    selected: self.retention_days,
                    options,
                },
                change: Change::RetentionDays,
            },
            SettingRow {
                label: "Save full commands",
                help: "Also saves arguments and the working folder. Arguments can contain \
                       passwords and tokens.",
                control: Control::Switch(self.capture_commands),
                change: |value| Change::CaptureCommands(value != 0),
            },
            SettingRow {
                label: "Allow Oshioki in tmux",
                help: "tmux scrollback and plugins can keep what Ledger shows. SSH, mosh and \
                       screen are always refused.",
                control: Control::Switch(self.allow_tmux),
                change: |value| Change::AllowTmux(value != 0),
            },
        ]
    }

    /// Shortening retention deletes receipts, so it needs a confirmation.
    pub fn confirmation(self, change: Change) -> Option<Confirmation> {
        match change {
            Change::RetentionDays(days) if days < self.retention_days => Some(Confirmation {
                title: format!("Keep receipts for {}?", days_label(days)),
                message: format!(
                    "Receipts older than {} will be deleted. This can’t be undone.",
                    days_label(days)
                ),
                confirm: "Delete older receipts",
            }),
            _ => None,
        }
    }
}

// ---- Dates ------------------------------------------------------------------

impl Moment {
    fn local(self) -> Option<OffsetDateTime> {
        let offset = UtcOffset::from_whole_seconds(self.offset_seconds).ok()?;
        OffsetDateTime::from_unix_timestamp(self.unix)
            .ok()?
            .checked_to_offset(offset)
    }

    pub fn date(self) -> String {
        self.local().map_or_else(
            || NOT_KNOWN.to_owned(),
            |at| {
                format!(
                    "{} {}",
                    WEEKDAYS[usize::from(at.weekday().number_days_from_monday())],
                    day(at)
                )
            },
        )
    }

    pub fn time(self) -> String {
        self.local().map_or_else(
            || "--:--".to_owned(),
            |at| format!("{:02}:{:02}", at.hour(), at.minute()),
        )
    }

    pub fn full(self) -> String {
        self.local().map_or_else(
            || NOT_KNOWN.to_owned(),
            |at| {
                format!(
                    "{}, {:02}:{:02}:{:02} {}",
                    day(at),
                    at.hour(),
                    at.minute(),
                    at.second(),
                    self.zone
                )
            },
        )
    }
}

fn day(at: OffsetDateTime) -> String {
    format!(
        "{} {} {}",
        at.day(),
        MONTHS[usize::from(u8::from(at.month())) - 1],
        at.year()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_220_468; // 25 Dec 2026, 09:41:08 PST

    fn facts(id: u64, at: i64, host: &str) -> ReceiptFacts {
        ReceiptFacts {
            id,
            at: Moment {
                unix: at,
                offset_seconds: -8 * 3600,
                zone: "PST",
            },
            service: Service::Command,
            pam_service: None,
            host: host.into(),
            requester: Account {
                name: Some("codex".into()),
                uid: 501,
            },
            target: Account { name: None, uid: 0 },
            outcome: Outcome::Signed(Decision::Approve),
            delivery: Delivery::Sent,
            transport: Transport::Nats,
            executable: Executable::Resolved("/usr/bin/systemctl".into()),
            captured: None,
            edit: None,
            uac: None,
            agent_reason: None,
            origin: None,
            filter: None,
            recipients: vec!["mac".into()],
        }
    }

    fn view(receipts: Vec<ReceiptFacts>, settings: Settings) -> Contents {
        Contents::new(
            &LedgerFacts {
                this_mac: ThisMac {
                    name: "mbp".into(),
                    fingerprint: "mac".into(),
                },
                receipts,
                settings,
                unsaved: 0,
                unreadable: 0,
                deletion_paused: false,
            },
            usize::MAX,
        )
    }

    fn on() -> Settings {
        Settings {
            recording: true,
            ..Settings::default()
        }
    }

    fn value<'a>(receipt: &'a Receipt, label: &str) -> Option<&'a str> {
        receipt
            .fields
            .iter()
            .find(|field| field.label == label)
            .map(|field| field.value.as_str())
    }

    #[test]
    fn receipts_are_grouped_by_local_date_newest_first() {
        let day = 24 * 3600;
        let view = view(
            vec![
                facts(1, NOW - day, "nas"),
                facts(2, NOW, "nas"),
                // 00:30 PST is the same UTC date as the previous evening's
                // receipt but a different local one.
                facts(3, NOW - 9 * 3600 - 11 * 60, "nas"),
                facts(4, NOW - 10 * 3600, "nas"),
            ],
            on(),
        );
        let days = view.activity.days(&Query::default());
        let shown: Vec<_> = days
            .iter()
            .map(|day| {
                let ids = day.receipts.iter().map(|&at| view.activity.receipts[at].id);
                (day.title, ids.collect::<Vec<_>>())
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("Fri 25 Dec 2026", vec![2, 3]),
                ("Thu 24 Dec 2026", vec![4, 1]),
            ]
        );
        assert_eq!(view.activity.receipts[0].time, "09:41");
        assert_eq!(
            value(&view.activity.receipts[0], "Time"),
            Some("25 Dec 2026, 09:41:08 PST")
        );
    }

    #[test]
    fn a_receipt_never_claims_execution_and_names_a_signed_denial() {
        let mut denied = facts(1, NOW, "nas");
        denied.outcome = Outcome::Signed(Decision::Deny);
        denied.delivery = Delivery::Failed;
        let mut dismissed = facts(2, NOW - 1, "nas");
        dismissed.outcome = Outcome::Dismissed;
        let view = view(vec![denied, dismissed, facts(3, NOW - 2, "nas")], on());
        let [denied, dismissed, signed] = &view.activity.receipts[..] else {
            panic!("three receipts");
        };
        assert_eq!(denied.outcome.label(), "Signed here");
        assert_eq!(denied.row_title, "Signed here · Deny");
        assert_eq!(value(denied, "Decision"), Some("Deny"));
        assert_eq!(value(denied, "Delivery"), Some("Not sent"));
        assert_eq!(dismissed.row_title, "Dismissed here");
        assert_eq!(value(dismissed, "Decision"), None);
        assert!(signed.statement.contains("can’t tell whether"));
        assert_eq!(signed.title, "Run as administrator on nas");
        assert_eq!(signed.row_summary, "nas · systemctl");
    }

    #[test]
    fn the_typed_executable_is_marked_and_arguments_need_capture() {
        let mut typed = facts(1, NOW, "nas");
        typed.service = Service::Authentication;
        typed.executable = Executable::AsTyped("apt".into());
        let mut unknown = facts(2, NOW - 1, "nas");
        unknown.executable = Executable::NotKnown;
        let mut captured = facts(3, NOW - 2, "nas");
        captured.captured = Some(CapturedCommand {
            argv: vec!["systemctl".into(), "a b".into()],
            cwd: Some("/srv".into()),
        });
        let view = view(vec![typed, unknown, captured], on());
        let [typed, unknown, captured] = &view.activity.receipts[..] else {
            panic!("three receipts");
        };
        assert_eq!(typed.command_label, "Executable, as typed");
        assert_eq!(typed.command, "apt");
        assert_eq!(value(typed, "Working folder"), None);
        assert_eq!(unknown.command, "Not known");
        assert_eq!(unknown.row_summary, "nas · Sudo command");
        assert_eq!(
            captured.command,
            "Executable  /usr/bin/systemctl\nArguments  systemctl 'a b'"
        );
        assert_eq!(value(captured, "Working folder"), Some("/srv"));
    }

    #[test]
    fn hostile_text_is_escaped_everywhere() {
        let hostile = "n\u{202e}as\x1b[2J\n\0";
        let mut receipt = facts(1, NOW, hostile);
        receipt.service = Service::Authentication;
        receipt.pam_service = Some(hostile.into());
        receipt.requester.name = Some(hostile.into());
        receipt.target.name = Some(hostile.into());
        receipt.executable = Executable::AsTyped(hostile.into());
        receipt.captured = Some(CapturedCommand {
            argv: vec![hostile.into()],
            cwd: Some(hostile.into()),
        });
        receipt.recipients = vec![hostile.into()];
        let view = view(vec![receipt], on());
        let receipt = &view.activity.receipts[0];
        let host = &view.connections.hosts[0];
        let shown = [&receipt.row_summary, &receipt.title, &receipt.command]
            .into_iter()
            .chain(receipt.fields.iter().map(|field| &field.value))
            .chain([&host.name, &host.devices_title, &host.devices[0].name]);
        for text in shown {
            assert!(
                !text
                    .chars()
                    .any(|c| c == '\u{202e}' || (c.is_control() && c != '\n')),
                "unescaped text: {}",
                text.escape_debug()
            );
        }
        assert_eq!(host.name, "n\\u{202e}as\\u{001b}[2J\\u{000a}\\u{0000}");
        // An odd name stays out of the heading.
        assert_eq!(receipt.title, "Authenticate sudo");
    }

    #[test]
    fn a_unix_name_keeps_its_backslash() {
        // Escaping doubles it.
        assert_eq!(program_name("/tmp/x\\systemctl"), r"x\\systemctl");
        assert_eq!(program_name("C:\\Windows\\whoami.exe"), "whoami.exe");
        assert_eq!(program_name("/usr/bin/"), "bin");
    }

    #[test]
    fn a_missing_host_name_is_not_known() {
        let view = view(vec![facts(1, NOW, "")], on());
        let receipt = &view.activity.receipts[0];
        assert_eq!(receipt.row_summary, "Not known · systemctl");
        assert_eq!(receipt.title, "Run as administrator");
        assert_eq!(value(receipt, "Host"), Some("Not known"));
        assert_eq!(view.connections.hosts[0].name, "Not known");
    }

    #[test]
    fn search_needs_every_word_and_filters_combine() {
        let mut login = facts(2, NOW - 1, "build-vm");
        login.service = Service::Authentication;
        login.outcome = Outcome::Expired;
        login.executable = Executable::AsTyped(r"C:\tools\x".into());
        let view = view(vec![facts(1, NOW, "nas"), login], on());
        let found = |text: &str, outcome, service| {
            view.activity
                .days(&Query {
                    text: text.into(),
                    outcome,
                    service,
                })
                .iter()
                .flat_map(|day| day.receipts.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(found("", None, None), [0, 1]);
        assert_eq!(found("NAS  systemctl", None, None), [0]);
        assert_eq!(found("nas expired", None, None), [0usize; 0]);
        assert_eq!(found(r"c:\tools", None, None), [1]);
        assert_eq!(found("", Some(OutcomeFilter::Expired), None), [1]);
        assert_eq!(
            found("codex", None, Some(Service::Authentication)),
            [1],
            "the filter applies on top of the search"
        );
    }

    #[test]
    fn devices_follow_what_the_newest_command_request_listed() {
        let mut old = facts(1, NOW - 100, "nas");
        old.recipients = vec!["mac".into(), "gone".into(), "phone".into()];
        let mut login = facts(2, NOW, "nas");
        login.service = Service::Authentication;
        login.recipients = vec!["mac".into()];
        let mut newer = facts(3, NOW - 50, "nas");
        newer.recipients = vec!["mac".into(), "phone".into()];
        let mut partial = facts(4, NOW - 200, "build-vm");
        partial.service = Service::Authentication;
        partial.recipients = vec!["phone".into()];
        let view = view(vec![old, login, newer, partial], on());
        let [nas, build] = &view.connections.hosts[..] else {
            panic!("two hosts");
        };
        let devices = |host: &Host| {
            host.devices
                .iter()
                .map(|device| (device.name.clone(), device.note))
                .collect::<Vec<_>>()
        };
        // The newer login omits the phone, which says nothing about it.
        assert_eq!(
            devices(nas),
            [
                ("This Mac".to_owned(), None),
                ("phone".to_owned(), None),
                ("gone".to_owned(), Some("not in latest request")),
            ]
        );
        assert_eq!(
            nas.devices_title,
            "Enrolled devices, reported by nas, last seen 25 Dec 2026, 09:41:08 PST"
        );
        assert!(nas.devices_note.is_none());
        assert_eq!(devices(build), [("phone".to_owned(), None)]);
        assert!(
            build
                .devices_note
                .is_some_and(|note| note.contains("partial"))
        );
    }

    #[test]
    fn empty_and_incomplete_history_say_why() {
        let off = view(Vec::new(), Settings::default());
        assert_eq!(off.activity.empty.unwrap().title, "Recording is off");
        assert!(off.notices.is_empty());
        assert_eq!(
            view(Vec::new(), on()).activity.empty.unwrap().title,
            "No history yet"
        );
        let kept = view(vec![facts(1, NOW, "nas")], Settings::default());
        assert!(kept.activity.empty.is_none());
        assert!(kept.notices[0].starts_with("Recording is off."));

        let incomplete = Contents::new(
            &LedgerFacts {
                this_mac: ThisMac {
                    name: "mbp".into(),
                    fingerprint: "mac".into(),
                },
                receipts: vec![facts(1, NOW, "nas")],
                settings: on(),
                unsaved: 3,
                unreadable: 1,
                deletion_paused: true,
            },
            usize::MAX,
        );
        assert_eq!(
            incomplete.notices,
            [
                "3 receipts weren’t saved since Oshioki started. Approvals weren’t affected.",
                "1 saved receipt can’t be read.",
                "Settings can’t be read or saved, so old receipts aren’t being deleted.",
            ]
        );
    }

    #[test]
    fn only_deleting_changes_ask_first() {
        let settings = on();
        assert!(settings.confirmation(Change::RetentionDays(1)).is_some());
        assert!(settings.confirmation(Change::RetentionDays(30)).is_none());
        assert!(settings.confirmation(Change::Recording(false)).is_none());
        let custom = Settings {
            retention_days: 14,
            ..settings
        };
        let Control::Days { selected, options } = &custom.rows()[1].control else {
            panic!("retention is a choice");
        };
        assert_eq!((*selected, options.as_slice()), (14, &[1, 7, 14, 30][..]));
    }

    #[test]
    fn terminal_refusal_offers_rex_as_well_as_a_local_terminal() {
        let cover = Refusal::NotLocalTerminal.cover();
        assert!(cover.message.contains("Rex"));
        assert!(!cover.message.contains("Remote, shared"));
    }

    #[test]
    fn covers_offer_an_unlock_only_when_one_can_work() {
        let actions = |view: LedgerView| view.cover().map(|cover| cover.actions.to_vec());
        assert!(actions(LedgerView::Locked) == Some(vec![CoverAction::Unlock]));
        assert!(actions(LedgerView::ApprovalWaiting) == Some(vec![]));
        assert!(
            actions(LedgerView::Handoff(1)) == Some(vec![CoverAction::Review, CoverAction::Skip])
        );
        assert!(actions(LedgerView::Refused(Refusal::TmuxNotAllowed)) == Some(vec![]));
        assert!(
            actions(LedgerView::Refused(Refusal::TerminalCheckTimedOut))
                == Some(vec![CoverAction::Unlock])
        );
        assert!(actions(LedgerView::Unreadable) == Some(vec![CoverAction::Reset]));
        for refusal in Refusal::ALL {
            assert!(LedgerView::Refused(refusal).cover().is_some());
        }
    }

    #[test]
    fn an_impossible_time_is_not_known() {
        let at = Moment {
            unix: i64::MAX,
            offset_seconds: 0,
            zone: "UTC",
        };
        assert_eq!(
            (at.date().as_str(), at.time().as_str()),
            (NOT_KNOWN, "--:--")
        );
        assert_eq!(at.full(), NOT_KNOWN);
    }

    #[test]
    fn sudoedit_receipt_formats_list_and_detail_for_single_and_multi_file() {
        let mut single = facts(1, NOW, "build");
        single.executable = Executable::Resolved("/usr/bin/less".into());
        single.edit = Some(EditReceipt {
            file_count: 1,
            editor: "/usr/bin/less".into(),
            targets: vec!["sudoers".into()],
        });

        let mut multi = facts(2, NOW - 60, "web-01");
        multi.target = Account {
            name: None,
            uid: 33,
        };
        multi.executable = Executable::Resolved("/usr/bin/vim".into());
        multi.captured = Some(CapturedCommand {
            argv: vec![
                "/usr/bin/vim".into(),
                "-u".into(),
                "NONE".into(),
                "--".into(),
                "/etc/nginx/a.conf".into(),
                "/etc/nginx/b.conf".into(),
            ],
            cwd: Some("/etc/nginx".into()),
        });
        multi.edit = Some(EditReceipt {
            file_count: 2,
            editor: "/usr/bin/vim".into(),
            targets: vec!["/etc/nginx/a.conf".into(), "/etc/nginx/b.conf".into()],
        });

        let view = view(vec![single, multi], on());
        let [single, multi] = &view.activity.receipts[..] else {
            panic!("two receipts");
        };
        assert_eq!(single.row_summary, "build · edit sudoers (less)");
        assert_eq!(single.title, "Edit file as root on build");
        assert_eq!(single.command_label, "File to write as root");
        assert_eq!(single.command, "sudoers");
        assert!(single.statement.contains(
            "signed a file edit approval. Oshioki can’t tell whether the file was changed."
        ));
        assert_eq!(value(single, "Service"), Some("Sudo file edit"));
        assert_eq!(value(single, "Editor (as caller)"), Some("/usr/bin/less"));
        assert_eq!(value(single, "Target account"), Some("UID 0 · root"));

        assert_eq!(multi.row_summary, "web-01 · edit 2 files (vim)");
        assert_eq!(multi.title, "Edit 2 files as UID 33 on web-01");
        assert_eq!(multi.command_label, "Files to write as UID 33");
        assert_eq!(multi.command, "/etc/nginx/a.conf\n/etc/nginx/b.conf");
        assert_eq!(
            value(multi, "Editor (as caller)"),
            Some("/usr/bin/vim -u NONE")
        );
        assert_eq!(value(multi, "Working folder"), Some("/etc/nginx"));
        assert_eq!(value(multi, "Service"), Some("Sudo file edit"));
    }

    #[test]
    fn windows_uac_host_connections_and_receipt_copy_are_accurate() {
        let mut uac = facts(1, NOW - 100, "workstation-01");
        uac.service = Service::WindowsUac;
        uac.requester = Account {
            name: Some(r"WORKSTATION-01\alex".into()),
            uid: 1,
        };
        uac.target = Account {
            name: Some(r"WORKSTATION-01\oshioki-admin".into()),
            uid: 0,
        };
        uac.executable = Executable::Resolved(r"C:\Program Files\Example\setup.exe".into());
        uac.uac = Some(UacReceipt {
            publisher: Some("Verified: Example Corp".into()),
            application: Some("Example Setup".into()),
        });
        uac.recipients = vec!["mac".into(), "phone".into()];

        // Newer Command (`osudo`) on the same Windows host only lists `mac`.
        // `phone` is still in the latest UAC request and must NOT be marked missing.
        let mut osudo = facts(2, NOW, "workstation-01");
        osudo.service = Service::Command;
        osudo.recipients = vec!["mac".into()];

        // UAC-only Windows host must explain Windows UAC software-key omission,
        // never "Sudo authentication requests...".
        let mut uac_only = uac.clone();
        uac_only.id = 3;
        uac_only.at.unix = NOW - 50;
        uac_only.host = "uac-only-host".into();
        uac_only.recipients = vec!["mac".into(), "phone".into()];

        let view = view(vec![uac, osudo, uac_only], on());
        let workstation = view
            .connections
            .hosts
            .iter()
            .find(|h| h.name == "workstation-01")
            .expect("workstation-01 host");
        let phone = workstation
            .devices
            .iter()
            .find(|d| d.name == "phone")
            .expect("phone device");
        assert_eq!(phone.note, None);

        let only_host = view
            .connections
            .hosts
            .iter()
            .find(|h| h.name == "uac-only-host")
            .expect("uac-only-host");
        let note = only_host.devices_note.expect("partial note");
        assert!(note.contains("Windows UAC"), "{note}");
        assert!(!note.contains("Sudo authentication"), "{note}");

        let receipt = view
            .activity
            .receipts
            .iter()
            .find(|r| r.id == 1)
            .expect("uac receipt");
        assert_eq!(receipt.title, "Approve Windows UAC on workstation-01");
        assert_eq!(receipt.row_summary, "workstation-01 · Example Setup");
        assert_eq!(value(receipt, "Service"), Some("Windows UAC"));
        assert_eq!(value(receipt, "Publisher"), Some("Verified: Example Corp"));
        assert_eq!(value(receipt, "Application"), Some("Example Setup"));
        assert_eq!(
            value(receipt, "Elevates as"),
            Some(r"WORKSTATION-01\\oshioki-admin (Administrator)")
        );
    }
}
