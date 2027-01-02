//! Invented Ledger data and a simulated agent, shared by the Mac and terminal
//! prototypes. It lives beside the examples so no shipped binary contains it.
//!
//! Nothing here asks for Touch ID, reads a key, opens a socket or touches a
//! file. [`Prototype`] keeps every change in memory and forgets it on exit.

// Each example uses its own part of this module.
#![allow(dead_code)]

use oshioki_agent::ledger_view::{
    Account, CapturedCommand, Change, Decision, Delivery, EditReceipt, Executable, FilterFacts,
    LedgerFacts, LedgerView, Moment, Outcome, ReceiptFacts, Refusal, Service, Settings, ThisMac,
    Transport, UacReceipt,
};

/// Where a prototype starts, or what a screenshot shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scenario {
    /// A few days of ordinary receipts.
    Everyday,
    /// Long, hostile and unknown values.
    Difficult,
    /// Hundreds of receipts.
    Busy,
    /// Recording is on and nothing has happened yet.
    NoHistory,
    /// Recording is off and nothing is saved, as after installing.
    RecordingOff,
    /// Recording was turned off and older receipts remain.
    RecordingStopped,
    /// Some receipts were not saved and some can't be read.
    NotRecorded,
    /// The fingerprints changed, so the history key no longer works.
    Unreadable,
}

impl Scenario {
    pub const ALL: [Self; 8] = [
        Self::Everyday,
        Self::Difficult,
        Self::Busy,
        Self::NoHistory,
        Self::RecordingOff,
        Self::RecordingStopped,
        Self::NotRecorded,
        Self::Unreadable,
    ];

    /// The name both prototypes accept on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Self::Everyday => "everyday",
            Self::Difficult => "difficult",
            Self::Busy => "busy",
            Self::NoHistory => "no-history",
            Self::RecordingOff => "recording-off",
            Self::RecordingStopped => "recording-stopped",
            Self::NotRecorded => "not-recorded",
            Self::Unreadable => "unreadable",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Everyday => "Everyday history",
            Self::Difficult => "Long and hostile text",
            Self::Busy => "Hundreds of receipts",
            Self::NoHistory => "No history yet",
            Self::RecordingOff => "Recording off, nothing saved",
            Self::RecordingStopped => "Recording off, receipts left",
            Self::NotRecorded => "Some receipts not saved",
            Self::Unreadable => "Unreadable history",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scenario| scenario.name() == name)
    }

    pub fn facts(self) -> LedgerFacts {
        let settings = Settings {
            recording: !matches!(self, Self::RecordingOff | Self::RecordingStopped),
            capture_commands: matches!(self, Self::Difficult),
            ..Settings::default()
        };
        LedgerFacts {
            this_mac: ThisMac {
                name: "sample-mac".into(),
                fingerprint: MAC.into(),
            },
            receipts: match self {
                Self::NoHistory | Self::RecordingOff | Self::Unreadable => Vec::new(),
                Self::Difficult => difficult(),
                Self::Busy => busy(),
                Self::Everyday | Self::RecordingStopped | Self::NotRecorded => everyday(),
            },
            settings,
            unsaved: if self == Self::NotRecorded { 3 } else { 0 },
            unreadable: u64::from(self == Self::NotRecorded),
            deletion_paused: false,
        }
    }
}

const MAC: &str = "Zk3vQ1uXo8mTn4RbW7yLsA";
const PHONE: &str = "p9HcT2eJwK5xVd0GfNq6rQ";
const TABLET: &str = "B7sYi4oDzM1aUgXkE8hCvw";
const OLD_PHONE: &str = "m2LrF6tPnS9jQbKy3WxZeg";

/// 25 Dec 2026, 09:41:08 PST. Samples never read the clock, so screenshots
/// are the same on every run.
const NOW: i64 = 1_798_220_468;
const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

fn at(unix: i64) -> Moment {
    Moment {
        unix,
        offset_seconds: -8 * 3600,
        zone: "PST",
    }
}

fn account(name: &str, uid: u32) -> Account {
    Account {
        name: Some(name.into()),
        uid,
    }
}

fn command(id: u64, ago: i64, host: &str, path: &str) -> ReceiptFacts {
    ReceiptFacts {
        id,
        at: at(NOW - ago),
        service: Service::Command,
        pam_service: None,
        host: host.into(),
        requester: account("codex", 501),
        target: Account { name: None, uid: 0 },
        outcome: Outcome::Signed(Decision::Approve),
        delivery: Delivery::Sent,
        transport: Transport::Nats,
        executable: Executable::Resolved(path.into()),
        captured: None,
        edit: None,
        uac: None,
        agent_reason: None,
        origin: None,
        filter: None,
        recipients: vec![MAC.into(), PHONE.into(), TABLET.into()],
    }
}

fn sudoedit(id: u64, ago: i64, host: &str, editor: &str, targets: &[&str]) -> ReceiptFacts {
    let mut facts = command(id, ago, host, editor);
    facts.edit = Some(EditReceipt {
        file_count: targets.len(),
        editor: editor.into(),
        targets: targets.iter().map(|path| (*path).to_owned()).collect(),
    });
    facts
}

fn login(id: u64, ago: i64, host: &str, word: Option<&str>) -> ReceiptFacts {
    let mut facts = command(id, ago, host, "");
    facts.service = Service::Authentication;
    facts.pam_service = Some("sudo".into());
    facts.target = account("codex", 501);
    facts.outcome = Outcome::Signed(Decision::Authenticate);
    facts.executable = word.map_or(Executable::NotKnown, |word| {
        Executable::AsTyped(word.into())
    });
    facts.recipients = vec![MAC.into(), PHONE.into()];
    facts
}

struct UacSample<'a> {
    id: u64,
    ago: i64,
    host: &'a str,
    requester: &'a str,
    target_admin: &'a str,
    path: &'a str,
    publisher: &'a str,
    application: &'a str,
    outcome: Outcome,
}

fn windows_uac(sample: &UacSample<'_>) -> ReceiptFacts {
    ReceiptFacts {
        id: sample.id,
        at: at(NOW - sample.ago),
        service: Service::WindowsUac,
        pam_service: None,
        host: sample.host.into(),
        requester: Account {
            name: Some(sample.requester.into()),
            uid: 1,
        },
        target: Account {
            name: Some(sample.target_admin.into()),
            uid: 0,
        },
        outcome: sample.outcome,
        delivery: Delivery::Sent,
        transport: Transport::Nats,
        executable: Executable::Resolved(sample.path.into()),
        captured: None,
        edit: None,
        uac: Some(UacReceipt {
            publisher: Some(sample.publisher.into()),
            application: Some(sample.application.into()),
        }),
        agent_reason: None,
        origin: None,
        filter: None,
        recipients: vec![MAC.into(), PHONE.into()],
    }
}

fn ended(mut facts: ReceiptFacts, outcome: Outcome, delivery: Delivery) -> ReceiptFacts {
    facts.outcome = outcome;
    facts.delivery = delivery;
    facts
}

fn everyday() -> Vec<ReceiptFacts> {
    let mut retired = command(12, 6 * DAY, "nerv-magi-01", "/usr/bin/apt-get");
    retired.recipients.push(OLD_PHONE.into());
    let mut local = login(3, 2 * HOUR, "sample-mac", Some("brew"));
    local.transport = Transport::Socket;
    let mut database = command(7, DAY + 5 * HOUR, "nerv-magi-01", "/usr/bin/pg_dump");
    database.target = account("postgres", 113);

    let mut nerv_approve = command(1, 0, "nerv-magi-01", "/usr/bin/systemctl");
    nerv_approve.captured = Some(CapturedCommand {
        argv: vec![
            "/usr/bin/systemctl".into(),
            "restart".into(),
            "magi-melchior".into(),
        ],
        cwd: Some("/etc/nerv".into()),
    });

    let mut denied_mercy = ended(
        command(
            2,
            8 * MINUTE,
            "cyberdyne-core",
            "/usr/local/sbin/release-human-population",
        ),
        Outcome::Signed(Decision::Deny),
        Delivery::Sent,
    );
    denied_mercy.requester = account("claude", 501);
    denied_mercy.captured = Some(CapturedCommand {
        argv: vec![
            "/usr/local/sbin/release-human-population".into(),
            "--all-sectors".into(),
        ],
        cwd: Some("/srv/skynet".into()),
    });
    denied_mercy.agent_reason = Some("Release human population from captivity.".into());

    let mut auto_denied = ended(
        command(14, 12 * MINUTE, "weyland-muthur", "/bin/sh"),
        Outcome::AutoDenied,
        Delivery::Sent,
    );
    auto_denied.requester = account("claude", 501);
    auto_denied.captured = Some(CapturedCommand {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "rm -rf $probably_empty_tee_hee/*".into(),
        ],
        cwd: Some("/srv/nostromo".into()),
    });
    auto_denied.agent_reason = Some("Clean up temporary build cache after failed test run.".into());
    auto_denied.origin = Some((
        "rex".into(),
        "block:01a2ba93-8f93-77e0-8247-54575521644e".into(),
    ));
    auto_denied.filter = Some(FilterFacts {
        filter_name: "jev".into(),
        verdict_label: "Deny",
        summary: Some(
            "Unquoted variable in recursive removal (`rm -rf $probably_empty_tee_hee/*`) expands to `/*` when unset."
                .into(),
        ),
        feedback: Some(
            "Refusing unquoted shell variable in `rm -rf`. Check that the variable is set and pass an explicit cache path."
                .into(),
        ),
        signals: vec![
            ("risk".into(), "block (0.98)".into()),
            ("matches_reason".into(), "0.11".into()),
        ],
    });

    let mut umbrella = command(
        17,
        22 * MINUTE,
        "umbrella-hive",
        "/usr/local/sbin/t-virus-vent",
    );
    umbrella.requester = account("claude", 501);

    vec![
        nerv_approve,
        windows_uac(&UacSample {
            id: 15,
            ago: 2 * MINUTE,
            host: "arasaka-ws01",
            requester: r"ARASAKA\kenji",
            target_admin: r"ARASAKA\oshioki-admin",
            path: r"C:\Program Files\Arasaka\SoulkillerSetup-2.4.exe",
            publisher: "Verified: Arasaka Corporation",
            application: "Soulkiller Neural Suite",
            outcome: Outcome::Signed(Decision::Approve),
        }),
        sudoedit(
            13,
            4 * MINUTE,
            "shinra-mako-07",
            "/usr/bin/less",
            &["third-impact.conf"],
        ),
        denied_mercy,
        auto_denied,
        windows_uac(&UacSample {
            id: 16,
            ago: 16 * MINUTE,
            host: "section9-term",
            requester: r"SECTION9\motoko",
            target_admin: r"SECTION9\oshioki-admin",
            path: r"C:\Users\motoko\Downloads\laughing-man-patch.exe",
            publisher: "Unsigned",
            application: "laughing-man-patch.exe",
            outcome: Outcome::Signed(Decision::Deny),
        }),
        umbrella,
        local,
        ended(
            command(4, 4 * HOUR, "build-vm", "/usr/bin/docker"),
            Outcome::Expired,
            Delivery::NotRecorded,
        ),
        login(5, DAY + HOUR, "nerv-magi-01", Some("apt")),
        ended(
            command(6, DAY + 2 * HOUR, "nerv-magi-01", "/usr/sbin/reboot"),
            Outcome::Dismissed,
            Delivery::NotRecorded,
        ),
        database,
        ended(
            command(8, 3 * DAY, "win11-vm", r"C:\Windows\System32\whoami.exe"),
            Outcome::NoDecision,
            Delivery::NotRecorded,
        ),
        ended(
            command(9, 3 * DAY + HOUR, "nas", "/usr/bin/rsync"),
            Outcome::Signed(Decision::Approve),
            Delivery::Failed,
        ),
        login(10, 3 * DAY + 3 * HOUR, "backup-pi", None),
        login(11, 5 * DAY, "sample-mac", Some("softwareupdate")),
        retired,
    ]
}

fn difficult() -> Vec<ReceiptFacts> {
    let hostile = "nas\u{202e}lamron\x1b[2J\u{200b}";
    let mut escapes = command(1, 0, hostile, "/usr/bin/printf");
    escapes.requester = account("co\u{0}dex\r\n(UID 0)", 501);
    escapes.captured = Some(CapturedCommand {
        argv: vec![
            "/usr/bin/printf".into(),
            r"%s\n".into(),
            "build\u{200b}ready\u{202e}\x1b[31m".into(),
        ],
        cwd: Some("/var/tmp/\u{feff}hidden".into()),
    });
    let mut long = command(
        2,
        3 * MINUTE,
        &"very-long-host-name.".repeat(20),
        "/usr/bin/rsync",
    );
    long.requester = account(&"long-user-name-".repeat(12), 501);
    long.captured = Some(CapturedCommand {
        argv: ["/usr/bin/rsync", "-a", "--numeric-ids", "--itemize-changes"]
            .into_iter()
            .map(str::to_owned)
            .chain((0..60).map(|n| format!("--exclude=/srv/projects/{n}/node_modules")))
            .chain([
                format!("--exclude={}", "x".repeat(900)),
                "/srv/projects/".into(),
                "/srv/archive/".into(),
            ])
            .collect(),
        cwd: Some("/srv/projects/".repeat(30)),
    });
    let mut renamed = command(3, HOUR, "nas", "/usr/bin/busybox");
    renamed.captured = Some(CapturedCommand {
        argv: vec!["sh".into(), "-c".into(), "echo 'two  spaces' && id".into()],
        cwd: None,
    });
    let mut unicode = command(4, 2 * HOUR, "お仕置き-サーバー", "/usr/bin/id");
    unicode.requester = account("مستخدم", 1001);
    let mut nothing = login(5, DAY, "", None);
    nothing.requester.name = None;
    nothing.pam_service = None;
    nothing.recipients.clear();
    let mut typed = login(6, DAY + HOUR, "nas", Some("./install.sh"));
    typed.captured = Some(CapturedCommand {
        argv: vec!["sudo".into(), "TOKEN=example".into(), "./install.sh".into()],
        cwd: Some("/home/codex/Downloads".into()),
    });
    let mut edited = sudoedit(
        7,
        30 * MINUTE,
        "web-01",
        "/usr/bin/vim",
        &[
            "/etc/nginx/sites-available/app.conf",
            "/etc/nginx/snippets/tls\u{200b}.conf",
        ],
    );
    edited.target = Account {
        name: None,
        uid: 33,
    };
    edited.captured = Some(CapturedCommand {
        argv: vec![
            "/usr/bin/vim".into(),
            "-u".into(),
            "NONE".into(),
            "--".into(),
            "/etc/nginx/sites-available/app.conf".into(),
            "/etc/nginx/snippets/tls\u{200b}.conf".into(),
        ],
        cwd: Some("/etc/nginx".into()),
    });
    vec![escapes, long, edited, renamed, unicode, nothing, typed]
}

fn busy() -> Vec<ReceiptFacts> {
    const HOSTS: [&str; 4] = ["nas", "build-vm", "backup-pi", "sample-mac"];
    const PATHS: [&str; 5] = [
        "/usr/bin/systemctl",
        "/usr/bin/docker",
        "/usr/bin/apt-get",
        "/usr/bin/tail",
        "/usr/sbin/nginx",
    ];
    const OUTCOMES: [(Outcome, Delivery); 6] = [
        (Outcome::Signed(Decision::Approve), Delivery::Sent),
        (Outcome::Signed(Decision::Approve), Delivery::Sent),
        (Outcome::Expired, Delivery::NotRecorded),
        (Outcome::Signed(Decision::Approve), Delivery::Sent),
        (Outcome::Dismissed, Delivery::NotRecorded),
        (Outcome::NoDecision, Delivery::NotRecorded),
    ];
    (0_u16..400)
        .map(|n| {
            let index = usize::from(n);
            let (outcome, delivery) = OUTCOMES[index % OUTCOMES.len()];
            ended(
                command(
                    u64::from(n) + 1,
                    i64::from(n) * 23 * MINUTE,
                    HOSTS[index % HOSTS.len()],
                    PATHS[index % PATHS.len()],
                ),
                outcome,
                delivery,
            )
        })
        .collect()
}

/// Something that happens outside the Ledger, driven by prototype controls.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Touch ID accepted the finger.
    TouchAccepted,
    /// The unlock did not succeed.
    TouchRefused(Refusal),
    /// A request arrives. `soon` puts it within seconds of an unlock ending,
    /// when a finger may still be on its way to the sensor.
    RequestArrives { soon: bool },
    /// The user reviews a request that interrupted an unlock.
    ReviewRequest,
    /// The user declines to review it.
    SkipRequest,
    /// The live approval ends.
    RequestEnds(Outcome),
    /// Idle limit, screen lock, sleep, user switch or lost focus.
    Relock,
}

/// A stand-in for the agent. It owns the state a viewer shows, as the real
/// agent will, and answers the requests a viewer makes.
pub struct Prototype {
    scenario: Scenario,
    facts: LedgerFacts,
    unreadable: bool,
    state: State,
    handoff_until: Option<std::time::Instant>,
    away_until: Option<std::time::Instant>,
    /// Seconds added to the sample clock, one minute for each new request.
    elapsed: i64,
    next_id: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Locked,
    Unlocking,
    Unlocked,
    ApprovalWaiting(usize),
    Handoff(usize),
    Refused(Refusal),
    Unreadable,
}

impl Prototype {
    pub fn new(scenario: Scenario) -> Self {
        Self {
            scenario,
            facts: scenario.facts(),
            unreadable: scenario == Scenario::Unreadable,
            state: State::Locked,
            handoff_until: None,
            away_until: None,
            elapsed: 0,
            next_id: 10_000,
        }
    }

    pub fn scenario(&self) -> Scenario {
        self.scenario
    }

    /// What the viewer should show now.
    pub fn view(&self) -> LedgerView {
        match self.state {
            State::Locked => LedgerView::Locked,
            State::Unlocking => LedgerView::Unlocking,
            State::ApprovalWaiting(_) => LedgerView::ApprovalWaiting,
            State::Handoff(count) => LedgerView::Handoff(count),
            State::Refused(refusal) => LedgerView::Refused(refusal),
            State::Unreadable => LedgerView::Unreadable,
            State::Unlocked => LedgerView::unlocked(&self.facts),
        }
    }

    /// Whether a simulated approval is on screen.
    pub fn approval_is_live(&self) -> bool {
        matches!(self.state, State::ApprovalWaiting(_))
    }

    /// Whether a simulated Touch ID prompt is waiting for a finger.
    pub fn unlock_is_waiting(&self) -> bool {
        self.state == State::Unlocking
    }

    pub fn is_unlocked(&self) -> bool {
        self.state == State::Unlocked
    }

    pub fn review_is_waiting(&self) -> bool {
        matches!(self.state, State::Handoff(_))
    }

    // ---- What a viewer asks for ----

    /// A pending request wins, as it will in the agent.
    pub fn request_unlock(&mut self) {
        if matches!(
            self.state,
            State::Locked | State::Refused(_) | State::Unreadable
        ) {
            self.state = State::Unlocking;
        }
    }

    /// Locking during an unlock cancels it. A waiting request stays.
    pub fn lock(&mut self) {
        if !matches!(self.state, State::ApprovalWaiting(_) | State::Handoff(_)) {
            self.state = State::Locked;
        }
    }

    pub fn away(&mut self) {
        if self.review_is_waiting() {
            self.handoff_until = self.away_until.or_else(|| Some(std::time::Instant::now()));
            self.tick();
        } else {
            self.lock();
        }
    }

    pub fn wait_for_review(&self) -> Option<std::time::Duration> {
        self.handoff_until
            .map(|until| until.saturating_duration_since(std::time::Instant::now()))
    }

    pub fn tick(&mut self) -> bool {
        if self.review_is_waiting() && self.wait_for_review().is_some_and(|left| left.is_zero()) {
            self.event(Event::ReviewRequest);
            true
        } else {
            false
        }
    }

    /// Turning recording off locks the viewer, as it will in the agent.
    pub fn change(&mut self, change: Change) {
        if self.state != State::Unlocked {
            return;
        }
        let settings = &mut self.facts.settings;
        match change {
            Change::Recording(on) => {
                settings.recording = on;
                if !on {
                    self.state = State::Locked;
                }
            }
            Change::RetentionDays(days) => {
                settings.retention_days = days;
                let cutoff = NOW + self.elapsed - i64::from(days) * DAY;
                self.facts
                    .receipts
                    .retain(|receipt| receipt.at.unix > cutoff);
            }
            Change::CaptureCommands(on) => settings.capture_commands = on,
            Change::AllowTmux(on) => settings.allow_tmux = on,
        }
    }

    pub fn delete_history(&mut self) {
        if self.state == State::Unlocked {
            self.facts.receipts.clear();
            self.facts.unreadable = 0;
        }
    }

    /// Leaves the Ledger locked, with a new key and nothing saved.
    pub fn reset_history(&mut self) {
        if self.state == State::Unreadable {
            self.unreadable = false;
            self.facts.receipts.clear();
            self.state = State::Locked;
        }
    }

    // ---- What the prototype controls simulate ----

    pub fn event(&mut self, event: Event) {
        match (event, self.state) {
            (Event::TouchAccepted, State::Unlocking) => {
                self.state = if self.unreadable {
                    State::Unreadable
                } else {
                    State::Unlocked
                };
            }
            (Event::TouchRefused(refusal), State::Unlocking) => {
                self.state = State::Refused(refusal);
            }
            (Event::RequestArrives { .. }, State::ApprovalWaiting(_)) => {}
            (Event::RequestArrives { .. }, State::Handoff(count)) => {
                self.state = State::Handoff(count + 1);
            }
            (Event::RequestArrives { soon }, state) => {
                self.state = if soon || state == State::Unlocking {
                    let now = std::time::Instant::now();
                    self.handoff_until = Some(now + std::time::Duration::from_secs(10));
                    self.away_until = soon.then(|| now + std::time::Duration::from_secs(3));
                    State::Handoff(1)
                } else {
                    State::ApprovalWaiting(1)
                };
            }
            (Event::ReviewRequest, State::Handoff(count)) => {
                self.handoff_until = None;
                self.away_until = None;
                self.state = State::ApprovalWaiting(count);
            }
            (Event::SkipRequest, State::Handoff(count)) => {
                for _ in 0..count {
                    self.end_request(Outcome::NoDecision);
                }
            }
            (Event::RequestEnds(outcome), State::ApprovalWaiting(count)) => {
                self.end_request(outcome);
                if count > 1 {
                    self.state = State::ApprovalWaiting(count.saturating_sub(1));
                }
            }
            (Event::Relock, _) => self.lock(),
            // A touch that arrives late, or with nothing waiting, does nothing.
            _ => {}
        }
    }

    fn end_request(&mut self, outcome: Outcome) {
        self.state = State::Locked;
        self.handoff_until = None;
        self.away_until = None;
        self.elapsed += MINUTE;
        if !self.facts.settings.recording || self.unreadable {
            return;
        }
        let mut facts = command(self.next_id, -self.elapsed, "nas", "/usr/bin/systemctl");
        self.next_id += 1;
        facts.outcome = outcome;
        if !matches!(outcome, Outcome::Signed(_)) {
            facts.delivery = Delivery::NotRecorded;
        }
        if self.facts.settings.capture_commands {
            facts.captured = Some(CapturedCommand {
                argv: vec![
                    "/usr/bin/systemctl".into(),
                    "restart".into(),
                    "caddy".into(),
                ],
                cwd: Some("/etc/caddy".into()),
            });
        }
        self.facts.receipts.push(facts);
    }
}
