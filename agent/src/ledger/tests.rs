//! The recorder end to end, on real files with a stand-in device key.

use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    time::{Duration, Instant},
};

use oshioki_protocol::{
    AuthInvocationV1, AuthRequestV1, EnvEntryV1, OpenedAuthRequestV1, RequestV1,
    SubmittedAuthContextV1, TrustedAuthContextV1,
};
use zeroize::Zeroizing;

use super::recorder::{Inner, Job, QUEUE_CAPACITY, run_writer};
use super::store::Store;
use super::{
    Activity, ClaimedRequest, Decision, Delivery, Executable, Fault, HistoryKeyBackend, Lane,
    Ledger, ProtectedSecret, ReceiptOutcome, Transport, UnlockCanceller, UnlockError,
    UnlockedLedger, Unsupported,
};
use crate::OpenedRequest;

const DAY: i64 = 86_400;
/// Noon UTC, so a test can move by hours without changing day.
const NOON: i64 = 20_000 * DAY + DAY / 2;
const SIGNED: ReceiptOutcome = ReceiptOutcome::Signed(Decision::Approve);
/// Placed in every field the Ledger must not keep.
const SECRET: &str = "LEDGER-SECRET-4b1d";
const SETTLE: Duration = Duration::from_secs(10);

/// Stands in for the enclave. The "device key" is one byte pattern, and
/// changing it is what a change of fingerprints does.
struct FakeBackend {
    device: AtomicU64,
    /// Cancels the attempt while the "touch" is succeeding.
    cancel_late: AtomicBool,
    /// Reports that the "touch" has begun, then waits to be let through.
    touch: Mutex<Option<(Sender<()>, Receiver<()>)>>,
}

impl FakeBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            device: AtomicU64::new(0x5a),
            cancel_late: AtomicBool::new(false),
            touch: Mutex::new(None),
        })
    }

    fn mask(&self, bytes: &[u8]) -> Vec<u8> {
        let mask = self.device.load(Ordering::SeqCst).to_le_bytes()[0];
        bytes.iter().map(|byte| byte ^ mask).collect()
    }
}

impl HistoryKeyBackend for FakeBackend {
    fn protect(&self, secret: &[u8; 32]) -> Result<ProtectedSecret, Fault> {
        Ok(ProtectedSecret {
            blob: vec![1],
            public_key: vec![2],
            wrapped: self.mask(secret),
        })
    }

    fn open(
        &self,
        protected: &ProtectedSecret,
        _reason: &str,
        canceller: &UnlockCanceller,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        if self.cancel_late.load(Ordering::SeqCst) {
            canceller.cancel();
        }
        if let Some((touched, released)) = self.touch.lock().unwrap().take() {
            touched.send(()).unwrap();
            released.recv().unwrap();
        }
        Ok(Zeroizing::new(self.mask(&protected.wrapped)))
    }
}

/// A state directory, removed when the test ends.
struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "oshioki-ledger-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn ledger(&self) -> PathBuf {
        self.0.join("ledger")
    }

    /// Every file under the Ledger directory, by name.
    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.ledger())
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn day_files(&self) -> Vec<PathBuf> {
        self.files()
            .into_iter()
            .filter(|name| name.ends_with(".receipts"))
            .map(|name| self.ledger().join(name))
            .collect()
    }

    /// Fails if any Ledger file, or its name, holds `needle`.
    fn assert_absent(&self, needle: &str) {
        for name in self.files() {
            assert!(!name.contains(needle), "{name}");
            let bytes = fs::read(self.ledger().join(&name)).unwrap();
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "{needle} is readable in {name}"
            );
        }
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    dir: StateDir,
    backend: Arc<FakeBackend>,
    now: Arc<AtomicI64>,
    ledger: Ledger,
}

impl Fixture {
    /// A Ledger as a new user has it: nothing on disk, recording off.
    fn new() -> Self {
        let (dir, backend) = (StateDir::new(), FakeBackend::new());
        let now = Arc::new(AtomicI64::new(NOON));
        let ledger = open(&dir.0, &backend, &now);
        Self {
            dir,
            backend,
            now,
            ledger,
        }
    }

    fn recording() -> Self {
        let fixture = Self::new();
        fixture.unlock().set_recording(true).unwrap();
        fixture
    }

    /// Stops the agent and starts it again after `seconds`.
    fn restart_after(&mut self, seconds: i64) {
        assert!(self.ledger.settle(SETTLE));
        self.now.fetch_add(seconds, Ordering::SeqCst);
        self.ledger = open(&self.dir.0, &self.backend, &self.now);
    }

    fn unlock(&self) -> UnlockedLedger {
        self.ledger
            .unlock("test", &UnlockCanceller::default())
            .unwrap()
    }

    fn activity(&self) -> Activity {
        assert!(self.ledger.settle(SETTLE));
        self.unlock().activity().unwrap()
    }

    /// Records one signed and delivered command.
    fn sign(&self, id: &str) {
        let opened = command(id);
        let mut receipt = self.follow(&opened, Transport::Socket, true);
        receipt.ended(SIGNED);
        receipt.delivered(true);
    }

    fn follow<'a>(
        &self,
        opened: &'a OpenedRequest,
        transport: Transport,
        owner: bool,
    ) -> super::PendingReceipt<'a> {
        self.ledger.recorder().follow(
            ClaimedRequest::Command(opened),
            hash(&opened.raw),
            transport,
            owner,
        )
    }
}

fn open(dir: &Path, backend: &Arc<FakeBackend>, now: &Arc<AtomicI64>) -> Ledger {
    let now = Arc::clone(now);
    let backend: Arc<FakeBackend> = Arc::clone(backend);
    Ledger::start_with(dir, backend, Arc::new(move || now.load(Ordering::SeqCst))).unwrap()
}

fn hash(raw: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(raw).into()
}

fn command(id: &str) -> OpenedRequest {
    let request = RequestV1 {
        version: 1,
        request_id: id.into(),
        nonce: SECRET.into(),
        host: "host.example".into(),
        user: "eric".into(),
        uid: 1000,
        runas_uid: 0,
        execution: None,
        cwd: format!("/home/{SECRET}"),
        tty: Some(SECRET.into()),
        command: "/usr/bin/mysql".into(),
        argv: vec!["mysql".into(), format!("--password={SECRET}")],
        pid_chain: vec![format!("1:{SECRET}")],
        env: vec![EnvEntryV1 {
            name: "TOKEN".into(),
            value: SECRET.into(),
        }],
        session: Some(SECRET.into()),
        reason: None,
        origin: None,
        supports_filter_deny: false,
        issued_at: NOON,
        expires_at: NOON + 60,
    };
    OpenedRequest {
        raw: serde_json::to_vec(&request).unwrap(),
        request,
        recipients: vec!["this-mac".into(), "phone".into()],
        filter_key: None,
    }
}

fn authentication(argv: &[&str]) -> OpenedAuthRequestV1 {
    let request = AuthRequestV1 {
        message_type: oshioki_protocol::AUTH_REQUEST_TYPE.into(),
        version: oshioki_protocol::AUTH_WIRE_VERSION,
        request_id: "auth-1".into(),
        nonce: SECRET.into(),
        issued_at: NOON,
        expires_at: NOON + 60,
        trusted: TrustedAuthContextV1 {
            host: "host.example".into(),
            service: "sudo".into(),
            pam_user: "eric".into(),
            pam_uid: 1000,
            invoking_uid: 1000,
            invoking_user: Some("eric".into()),
            tty: Some(SECRET.into()),
        },
        submitted: SubmittedAuthContextV1 {
            session: Some(SECRET.into()),
            agent_label: Some(SECRET.into()),
            reason: None,
            origin: None,
            invocation: AuthInvocationV1::Truncated {
                command: None,
                argv: argv.iter().map(|word| (*word).to_owned()).collect(),
                cwd: None,
                omitted_args: None,
            },
        },
    };
    OpenedAuthRequestV1 {
        raw: serde_json::to_vec(&request).unwrap(),
        request,
        recipients: vec!["this-mac".into(), "tablet".into()],
    }
}

#[test]
fn nothing_is_kept_or_created_until_the_user_opts_in() {
    let fixture = Fixture::new();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    assert!(!fixture.dir.ledger().exists());
    assert!(!fixture.ledger.status().recording);

    // Opening the Ledger makes a key, and still records nothing.
    let settings = fixture.unlock().settings();
    assert!(!settings.recording && !settings.capture_commands && !settings.allow_tmux);
    assert_eq!(settings.retention_days, Some(7));
    assert!(!fixture.ledger.status().deletion_paused);
    fixture.sign("req-2");
    assert!(fixture.activity().entries.is_empty());
    assert_eq!(fixture.dir.files(), ["history-key.json"]);
    assert_eq!(fixture.ledger.status().dropped, 0);
}

#[test]
fn command_receipt_records_the_effective_target() {
    use oshioki_protocol::v1::{EXECUTION_VERSION, ExecutionContext};
    let mut opened = command("req-effective");
    opened.request.version = EXECUTION_VERSION;
    opened.request.runas_uid = 501;
    opened.request.execution = Some(ExecutionContext {
        runas_euid: Some(0),
        ..ExecutionContext::default()
    });
    opened.raw = serde_json::to_vec(&opened.request).unwrap();
    let claimed = ClaimedRequest::Command(&opened);
    let receipt = claimed.receipt(
        claimed.claim_key(&hash(&opened.raw)),
        NOON,
        SIGNED,
        Transport::Socket,
        false,
        None,
    );
    assert_eq!(receipt.target.uid, 0);
}

#[test]
fn sudoedit_receipt_records_basenames_without_capture_and_full_paths_with_capture() {
    use super::{ClaimKey, Receipt};
    use oshioki_protocol::v1::{EDIT_VERSION, EditContext, ExecutionContext};
    let mut opened = command("req-sudoedit");
    opened.request.version = EDIT_VERSION;
    opened.request.command = "/usr/bin/less".into();
    opened.request.argv = vec![
        "/usr/bin/less".into(),
        "--".into(),
        "/etc/sudoers".into(),
        "/etc/cron.d/nightly".into(),
    ];
    opened.request.execution = Some(ExecutionContext {
        edit: Some(EditContext {
            files: vec!["/etc/sudoers".into(), "/etc/cron.d/nightly".into()],
            editor_argv: vec!["/usr/bin/less".into()],
            follow_symlinks: false,
        }),
        ..ExecutionContext::default()
    });
    opened.raw = serde_json::to_vec(&opened.request).unwrap();
    let claimed = ClaimedRequest::Command(&opened);
    let key = claimed.claim_key(&hash(&opened.raw));

    let without_capture = claimed.receipt(key, NOON, SIGNED, Transport::Socket, false, None);
    let edit_off = without_capture.edit.as_ref().unwrap();
    assert_eq!(edit_off.file_count, 2);
    assert_eq!(edit_off.editor, "/usr/bin/less");
    assert_eq!(edit_off.targets, ["sudoers", "nightly"]);
    assert!(without_capture.captured.is_none());

    let with_capture = claimed.receipt(key, NOON, SIGNED, Transport::Socket, true, None);
    let edit_on = with_capture.edit.as_ref().unwrap();
    assert_eq!(edit_on.file_count, 2);
    assert_eq!(edit_on.editor, "/usr/bin/less");
    assert_eq!(edit_on.targets, ["/etc/sudoers", "/etc/cron.d/nightly"]);
    assert!(with_capture.captured.is_some());

    // Ordinary receipts serialize without an `edit` field and pre-edit JSON still loads.
    let ordinary = ClaimedRequest::Command(&command("req-ordinary")).receipt(
        ClaimKey::new(Lane::Command, "req-ordinary", &[1; 32]),
        NOON,
        SIGNED,
        Transport::Socket,
        false,
        None,
    );
    let json = serde_json::to_string(&ordinary).unwrap();
    assert!(!json.contains("\"edit\""), "{json}");
    let reloaded: Receipt = serde_json::from_str(&json).unwrap();
    assert!(reloaded.edit.is_none());
}

#[test]
fn sudoedit_receipt_records_resolved_editor_command_path() {
    use oshioki_protocol::v1::{EDIT_VERSION, EditContext, ExecutionContext};
    let mut opened = command("req-sudoedit-bare-editor");
    opened.request.version = EDIT_VERSION;
    opened.request.command = "/usr/bin/vim".into();
    opened.request.argv = vec!["vim".into(), "--".into(), "/etc/hosts".into()];
    opened.request.execution = Some(ExecutionContext {
        edit: Some(EditContext {
            files: vec!["/etc/hosts".into()],
            editor_argv: vec!["vim".into()],
            follow_symlinks: false,
        }),
        ..ExecutionContext::default()
    });
    opened.raw = serde_json::to_vec(&opened.request).unwrap();
    let claimed = ClaimedRequest::Command(&opened);
    let key = claimed.claim_key(&hash(&opened.raw));

    let receipt = claimed.receipt(key, NOON, SIGNED, Transport::Socket, false, None);
    assert_eq!(
        receipt.executable,
        Executable::Resolved("/usr/bin/vim".into())
    );
    assert_eq!(receipt.edit.as_ref().unwrap().editor, "/usr/bin/vim");
}

#[test]
fn a_receipt_has_the_default_fields_and_no_secrets() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    let activity = fixture.activity();
    assert_eq!((activity.entries.len(), activity.unreadable), (1, 0));
    let entry = &activity.entries[0];
    let receipt = &entry.receipt;
    assert_eq!(entry.delivery, Delivery::Sent);
    assert_eq!((receipt.at, receipt.lane), (NOON, Lane::Command));
    assert_eq!(receipt.host, "host.example");
    assert_eq!(receipt.requester.name.as_deref(), Some("eric"));
    assert_eq!((receipt.requester.uid, receipt.target.uid), (1000, 0));
    assert_eq!(receipt.outcome.label(), "Signed here");
    assert_eq!(receipt.transport, Transport::Socket);
    assert_eq!(receipt.recipients, ["this-mac", "phone"]);
    assert_eq!(
        receipt.executable,
        Executable::Resolved("/usr/bin/mysql".into())
    );
    assert!(!serde_json::to_string(receipt).unwrap().contains(SECRET));
    assert!(!format!("{activity:?}").contains("host.example"));

    for plaintext in [SECRET, "host.example", "mysql", "eric", "phone", "req-1"] {
        fixture.dir.assert_absent(plaintext);
    }
}

#[test]
fn an_authentication_keeps_the_command_word_only() {
    let fixture = Fixture::recording();
    for (argv, executable) in [
        (
            &["sudo", "TOKEN=LEDGER-SECRET-4b1d", "sh", "-c", SECRET][..],
            Executable::AsTyped("sh".into()),
        ),
        (&["sudo", "-s", SECRET], Executable::NotKnown),
    ] {
        let opened = authentication(argv);
        fixture
            .ledger
            .recorder()
            .follow(
                ClaimedRequest::Authentication(&opened),
                hash(&opened.raw),
                Transport::Nats,
                true,
            )
            .ended(ReceiptOutcome::Signed(Decision::Authenticate));
        fixture.now.fetch_add(1, Ordering::SeqCst);
        let receipt = &fixture.activity().entries[0].receipt;
        assert_eq!(receipt.executable, executable);
        assert_eq!(receipt.lane, Lane::Authentication);
        assert_eq!(receipt.recipients, ["this-mac", "tablet"]);
        assert_eq!(receipt.service.as_deref(), Some("sudo"));
        assert!(!serde_json::to_string(receipt).unwrap().contains(SECRET));
    }
}

#[test]
fn capture_is_a_separate_choice_and_excludes_the_environment() {
    let fixture = Fixture::recording();
    fixture.unlock().set_capture_commands(true).unwrap();
    fixture.sign("req-1");
    let activity = fixture.activity();
    let captured = activity.entries[0].receipt.captured.as_ref().unwrap();
    assert_eq!(captured.argv, command("req-1").request.argv);
    assert_eq!(captured.cwd, Some(command("req-1").request.cwd));
    let receipt = serde_json::to_string(&activity.entries[0].receipt).unwrap();
    assert_eq!(receipt.matches(SECRET).count(), 2);
    fixture.dir.assert_absent(SECRET);

    // Turning it off also covers a record that is already queued.
    fixture.now.fetch_add(1, Ordering::SeqCst);
    let inner = &fixture.ledger.0.inner;
    let mut state = inner.state();
    fixture.sign("req-2");
    inner
        .change_settings(&mut state, |settings| {
            settings.capture_commands = false;
            Ok(())
        })
        .unwrap();
    drop(state);
    fixture.now.fetch_add(1, Ordering::SeqCst);
    fixture.sign("req-3");
    let captured = fixture.activity().entries;
    let captured: Vec<bool> = captured
        .iter()
        .map(|entry| entry.receipt.captured.is_some())
        .collect();
    assert_eq!(captured, [false, false, true]);
}

#[test]
fn one_request_on_two_transports_is_one_receipt() {
    let fixture = Fixture::recording();
    let opened = command("req-1");
    let mut socket = fixture.follow(&opened, Transport::Socket, true);
    let nats = fixture.follow(&opened, Transport::Nats, false);
    socket.ended(SIGNED);
    socket.delivered(false);
    nats.delivered(true);
    drop((socket, nats));
    let activity = fixture.activity();
    assert_eq!(activity.entries.len(), 1);
    assert_eq!(activity.entries[0].receipt.outcome, SIGNED);
    assert_eq!(activity.entries[0].receipt.transport, Transport::Socket);
    assert_eq!(activity.entries[0].delivery, Delivery::Sent);
}

#[test]
fn a_lost_publication_is_signed_but_not_sent() {
    let fixture = Fixture::recording();
    let opened = command("req-1");
    let mut receipt = fixture.follow(&opened, Transport::Nats, true);
    receipt.ended(SIGNED);
    receipt.delivered(false);
    drop(receipt);
    let entry = &fixture.activity().entries[0];
    assert_eq!(entry.receipt.outcome, SIGNED);
    assert_eq!(entry.delivery, Delivery::Failed);
}

#[test]
fn an_abandoned_claim_is_no_decision_until_another_owner_decides() {
    let fixture = Fixture::recording();
    let opened = command("req-1");
    drop(fixture.follow(&opened, Transport::Socket, true));
    let entry = &fixture.activity().entries[0];
    assert_eq!(entry.receipt.outcome, ReceiptOutcome::NoDecision);
    assert_eq!(entry.delivery, Delivery::NotRecorded);

    let mut waiter = fixture.follow(&opened, Transport::Nats, false);
    waiter.owns_claim();
    waiter.ended(ReceiptOutcome::Dismissed);
    drop(waiter);
    let activity = fixture.activity();
    assert_eq!(activity.entries.len(), 1);
    assert_eq!(
        activity.entries[0].receipt.outcome,
        ReceiptOutcome::Dismissed
    );
}

#[test]
fn a_waiter_never_makes_a_receipt() {
    let fixture = Fixture::recording();
    drop(fixture.follow(&command("req-1"), Transport::Nats, false));
    assert!(fixture.activity().entries.is_empty());
}

#[test]
fn the_key_call_reports_completion_while_the_recorder_state_is_stalled() {
    let fixture = Fixture::new();
    let prepared = fixture.ledger.prepare_unlock().unwrap();
    let held = fixture.ledger.0.inner.state();
    let (completed, reported) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        prepared.open("test", &UnlockCanceller::default(), |success, touched| {
            completed.send((success, touched)).unwrap();
            true
        })
    });
    assert_eq!(reported.recv_timeout(SETTLE).unwrap(), (true, true));
    assert!(
        !worker.is_finished(),
        "post-touch recorder access is still stalled"
    );
    drop(held);
    assert!(worker.join().unwrap().is_ok());
}

#[test]
fn cancellation_cannot_turn_a_completed_touch_into_a_no_touch_event() {
    let fixture = Fixture::new();
    let prepared = fixture.ledger.prepare_unlock().unwrap();
    fixture.backend.cancel_late.store(true, Ordering::SeqCst);
    let result = prepared.open("test", &UnlockCanceller::default(), |success, touched| {
        assert!(!success && touched);
        true
    });
    assert!(matches!(result, Err(UnlockError::Cancelled)));
}

#[test]
fn the_viewer_budget_bounds_history_reading() {
    let fixture = Fixture::recording();
    fixture.sign("old");
    assert!(fixture.ledger.settle(SETTLE));
    fixture.now.fetch_add(DAY, Ordering::SeqCst);
    fixture.sign("new");
    assert!(fixture.ledger.settle(SETTLE));
    let unlocked = fixture.unlock();
    let limited = unlocked.activity_with_limit(1).unwrap();
    assert!(limited.truncated && limited.entries.is_empty());
    let day = super::store::Day::of(NOON + DAY);
    let newest_day = Store::new(fixture.dir.ledger()).read_day(day).unwrap();
    let bytes = newest_day.iter().map(Vec::len).sum();
    let limited = unlocked.activity_with_limit(bytes).unwrap();
    assert!(limited.truncated);
    assert_eq!(limited.entries.len(), 1);
    assert_eq!(limited.entries[0].receipt.at, NOON + DAY);
    assert_eq!(unlocked.activity().unwrap().entries.len(), 2);
}

#[test]
fn a_full_queue_drops_receipts_without_waiting() {
    let fixture = Fixture::recording();
    // A writer stuck on its disk: it holds the state for as long as this does.
    let stuck = fixture.ledger.0.inner.state();
    let started = Instant::now();
    let requests = QUEUE_CAPACITY * 2;
    for index in 0..requests {
        fixture
            .follow(&command(&format!("req-{index}")), Transport::Socket, true)
            .ended(SIGNED);
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(stuck);
    let kept = fixture.activity().entries.len();
    // The writer may have taken one record off the queue before it stuck.
    assert!((QUEUE_CAPACITY..=QUEUE_CAPACITY + 1).contains(&kept));
    let dropped = fixture.ledger.status().dropped;
    assert_eq!(dropped, (requests - kept) as u64);
}

#[test]
fn a_disk_failure_costs_the_receipt_and_leaves_no_plaintext() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    let day = fixture.dir.day_files().remove(0);
    fs::remove_file(&day).unwrap();
    fs::create_dir(&day).unwrap();
    fixture.sign("req-2");
    assert!(fixture.ledger.settle(SETTLE));
    let status = fixture.ledger.status();
    assert_eq!(status.dropped, 2);
    assert!(matches!(status.fault, Some(Fault::Disk(_))));
    assert_eq!(fs::read_dir(&day).unwrap().count(), 0);

    // The bad day does not lock the user out of the rest.
    assert_eq!(fixture.activity().unreadable, 1);

    fs::remove_dir(&day).unwrap();
    fixture.sign("req-3");
    assert_eq!(fixture.activity().entries.len(), 1);
    assert_eq!(fixture.ledger.status().fault, None);
}

#[test]
fn an_unusable_directory_disables_the_ledger_only() {
    let dir = StateDir::new();
    let elsewhere = StateDir::new();
    let (backend, now) = (FakeBackend::new(), Arc::new(AtomicI64::new(NOON)));
    fs::write(dir.ledger(), "not a directory").unwrap();
    let ledger = open(&dir.0, &backend, &now);
    assert!(matches!(ledger.status().fault, Some(Fault::Directory(_))));
    assert!(matches!(
        ledger.prepare(),
        Err(UnlockError::Fault(Fault::Directory(_)))
    ));
    assert!(ledger.reset().is_err());
    assert_eq!(fs::read(dir.ledger()).unwrap(), b"not a directory");

    // A link is refused too, so nothing is written or deleted through it.
    fs::remove_file(dir.ledger()).unwrap();
    symlink(&elsewhere.0, dir.ledger()).unwrap();
    assert!(open(&dir.0, &backend, &now).prepare().is_err());
    assert_eq!(fs::read_dir(&elsewhere.0).unwrap().count(), 0);
}

#[test]
fn a_torn_last_frame_hides_nothing_before_or_after_it() {
    let mut fixture = Fixture::recording();
    let end = |fixture: &Fixture| fixture.dir.day_files().remove(0);
    fixture.now.fetch_add(1, Ordering::SeqCst);
    fixture
        .follow(&command("req-1"), Transport::Socket, true)
        .ended(SIGNED);
    fixture.restart_after(1);
    let whole = fs::read(end(&fixture)).unwrap();
    for torn in [&whole[..2], &whole[..whole.len() - 1]] {
        fs::write(end(&fixture), [&whole, torn].concat()).unwrap();
        let activity = fixture.activity();
        assert_eq!((activity.entries.len(), activity.unreadable), (1, 0));
    }
    fixture
        .follow(&command("req-2"), Transport::Socket, true)
        .ended(SIGNED);
    let activity = fixture.activity();
    assert_eq!((activity.entries.len(), activity.unreadable), (2, 0));
}

#[test]
fn opting_out_discards_what_is_still_queued() {
    let fixture = Fixture::recording();
    let inner = &fixture.ledger.0.inner;
    let mut state = inner.state();
    fixture.sign("req-1");
    // The opt-out lands while the writer is waiting to write.
    inner
        .change_settings(&mut state, |settings| {
            settings.recording = false;
            Ok(())
        })
        .unwrap();
    drop(state);
    fixture.sign("req-2");
    assert!(fixture.activity().entries.is_empty());
    assert!(fixture.dir.day_files().is_empty());

    // Opting in again does not bring the old queue back.
    let mut state = inner.state();
    for recording in [true, false, true] {
        inner
            .change_settings(&mut state, |settings| {
                settings.recording = recording;
                Ok(())
            })
            .unwrap();
        if recording {
            fixture.sign("req-3");
        }
    }
    drop(state);
    assert_eq!(fixture.activity().entries.len(), 1);
    // None of this is a failure.
    assert_eq!(fixture.ledger.status().dropped, 0);
}

#[test]
fn opting_out_survives_a_settings_file_that_cannot_be_written() {
    let mut fixture = Fixture::recording();
    // A directory with something in it cannot be replaced by the staging file.
    let staging = fixture.dir.ledger().join("settings.json.tmp");
    fs::create_dir_all(staging.join("in-the-way")).unwrap();
    let _ = fixture.ledger.stop_recording();
    assert!(!fixture.ledger.status().recording);
    // A later change must not bring the old setting back.
    fs::remove_dir_all(staging).unwrap();
    fixture.unlock().set_retention_days(3).unwrap();
    assert!(!fixture.ledger.status().recording);
    fixture.restart_after(1);
    assert!(!fixture.ledger.status().recording);
}

#[test]
fn turning_capture_off_holds_when_the_setting_cannot_be_saved() {
    let fixture = Fixture::recording();
    let unlocked = fixture.unlock();
    unlocked.set_capture_commands(true).unwrap();
    unlocked.set_allow_tmux(true).unwrap();
    let staging = fixture.dir.ledger().join("settings.json.tmp");
    fs::create_dir_all(staging.join("in-the-way")).unwrap();
    assert!(unlocked.set_capture_commands(false).is_err());
    assert!(unlocked.set_allow_tmux(false).is_err());
    // A later change must not bring the old settings back.
    fs::remove_dir_all(staging).unwrap();
    unlocked.set_retention_days(3).unwrap();
    let settings = unlocked.settings();
    assert!(!settings.capture_commands && !settings.allow_tmux);
    fixture.sign("req-1");
    let entries = fixture.activity().entries;
    assert!(entries[0].receipt.captured.is_none());
}

#[test]
fn receipts_expire_while_the_agent_is_not_running() {
    let mut fixture = Fixture::recording();
    fixture.sign("old");
    fixture.now.fetch_add(3600, Ordering::SeqCst);
    fixture.sign("newer");
    assert_eq!(fixture.activity().entries.len(), 2);

    // Seven days after the first: it is hidden though its file is still kept
    // for the second.
    fixture.restart_after(7 * DAY - 3600);
    assert_eq!(fixture.activity().entries.len(), 1);
    assert_eq!(fixture.dir.day_files().len(), 1);

    fixture.restart_after(DAY);
    assert_eq!(fixture.ledger.status().dropped, 0);
    assert!(fixture.dir.day_files().is_empty());
}

#[test]
fn a_shorter_retention_takes_effect_at_once() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    fixture.now.fetch_add(3 * DAY, Ordering::SeqCst);
    let unlocked = fixture.unlock();
    unlocked.set_retention_days(0).unwrap();
    assert_eq!(unlocked.settings().retention_days, Some(1));
    assert!(fixture.dir.day_files().is_empty());
}

/// Advances past the default retention but not past the one the user chose.
const LONGER_THAN_DEFAULT: i64 = 20 * DAY;

/// One receipt, kept for longer than the default, then unreadable settings.
fn damaged_settings() -> Fixture {
    let mut fixture = Fixture::recording();
    fixture.unlock().set_retention_days(30).unwrap();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    fs::write(fixture.dir.ledger().join("settings.json"), "{").unwrap();
    fixture.restart_after(LONGER_THAN_DEFAULT);
    // The writer is past its start-up, so only its regular visits are left.
    assert!(fixture.ledger.settle(SETTLE));
    fixture
}

#[test]
fn unreadable_settings_pause_deletion_until_the_user_chooses_again() {
    let mut fixture = damaged_settings();
    let _ = fixture.ledger.prepare();
    let status = fixture.ledger.status();
    assert!(status.deletion_paused && !status.recording);
    assert_eq!(fixture.dir.day_files().len(), 1);

    // Repairing the file, also across a restart, is not a choice of retention.
    fixture.ledger.stop_recording().unwrap();
    fixture.restart_after(1);
    assert_eq!(fixture.activity().entries.len(), 1);
    let unlocked = fixture.unlock();
    assert_eq!(unlocked.settings().retention_days, None);
    assert_eq!(unlocked.set_recording(true), Err(Fault::RetentionNotSet));
    assert!(fixture.ledger.status().deletion_paused);
    assert!(!fixture.ledger.status().recording);

    unlocked.set_retention_days(30).unwrap();
    assert!(!fixture.ledger.status().deletion_paused);
    unlocked.set_recording(true).unwrap();
    assert_eq!(fixture.dir.day_files().len(), 1);
    unlocked.set_retention_days(7).unwrap();
    assert!(fixture.dir.day_files().is_empty());
}

#[test]
fn paused_deletion_still_ends_at_the_longest_retention() {
    let mut fixture = damaged_settings();
    fixture.restart_after(346 * DAY);
    assert!(fixture.ledger.status().deletion_paused);
    assert!(fixture.dir.day_files().is_empty());
}

#[test]
fn a_missing_settings_file_does_not_shorten_the_history() {
    let mut fixture = damaged_settings();
    fs::remove_file(fixture.dir.ledger().join("settings.json")).unwrap();
    fixture.restart_after(1);
    assert_eq!(fixture.activity().entries.len(), 1);
    assert!(fixture.ledger.status().deletion_paused);
}

#[test]
fn settings_that_become_readable_apply_without_a_restart() {
    let fixture = damaged_settings();
    assert!(fixture.ledger.status().deletion_paused);
    let saved = r#"{"version":1,"recording":true,"retention_days":30}"#;
    fs::write(fixture.dir.ledger().join("settings.json"), saved).unwrap();
    fixture.now.fetch_add(3600, Ordering::SeqCst);
    // The first makes the writer look, and the second waits until it has.
    assert!(fixture.ledger.settle(SETTLE) && fixture.ledger.settle(SETTLE));
    let status = fixture.ledger.status();
    assert!(status.recording && !status.deletion_paused);
    assert_eq!(status.fault, None);
    assert_eq!(fixture.dir.day_files().len(), 1);
}

#[test]
fn an_opt_out_survives_reloading_settings_that_were_unreadable() {
    let fixture = damaged_settings();
    assert!(fixture.ledger.status().deletion_paused);
    // Let the writer initialize its maintenance clock before advancing ours.
    assert!(fixture.ledger.settle(SETTLE));
    let staging = fixture.dir.ledger().join("settings.json.tmp");
    fs::create_dir(&staging).unwrap();
    assert!(fixture.ledger.stop_recording().is_err());
    fs::write(
        fixture.dir.ledger().join("settings.json"),
        r#"{"version":1,"recording":true,"retention_days":30}"#,
    )
    .unwrap();
    fixture.now.fetch_add(3600, Ordering::SeqCst);
    assert!(fixture.ledger.settle(SETTLE) && fixture.ledger.settle(SETTLE));
    assert!(!fixture.ledger.status().deletion_paused);
    assert!(!fixture.ledger.status().recording);
}

#[test]
fn maintenance_retries_an_initial_key_read_failure() {
    let mut fixture = Fixture::recording();
    let key = fixture.dir.ledger().join("history-key.json");
    let saved_key = fs::read(&key).unwrap();
    fs::remove_file(&key).unwrap();
    fs::create_dir(&key).unwrap();
    fixture.restart_after(1);
    // Let the writer initialize its maintenance clock before advancing ours.
    assert!(fixture.ledger.settle(SETTLE));
    assert!(fixture.ledger.status().fault.is_some());
    fs::remove_dir(&key).unwrap();
    fs::write(&key, saved_key).unwrap();
    fixture.now.fetch_add(3600, Ordering::SeqCst);
    assert!(fixture.ledger.settle(SETTLE) && fixture.ledger.settle(SETTLE));
    fixture.sign("recovered");
    assert!(fixture.ledger.settle(SETTLE));
    assert_eq!(fixture.dir.day_files().len(), 1);
}

#[test]
fn a_reset_ends_a_pause() {
    let fixture = damaged_settings();
    fixture.ledger.reset().unwrap();
    assert!(!fixture.ledger.status().deletion_paused);
    assert_eq!(fixture.unlock().settings().retention_days, Some(7));
}

#[test]
fn an_opt_out_that_cannot_be_saved_keeps_the_retention() {
    let mut fixture = Fixture::recording();
    fixture.unlock().set_retention_days(30).unwrap();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    let staging = fixture.dir.ledger().join("settings.json.tmp");
    fs::create_dir_all(staging.join("in-the-way")).unwrap();
    let _ = fixture.ledger.stop_recording();
    fixture.now.fetch_add(LONGER_THAN_DEFAULT, Ordering::SeqCst);
    assert_eq!(fixture.activity().entries.len(), 1);
    assert!(!fixture.ledger.status().deletion_paused);

    // The fallback deleted the file, so the next run does not know.
    fixture.restart_after(1);
    assert!(fixture.ledger.status().deletion_paused);
    assert_eq!(fixture.dir.day_files().len(), 1);
}

/// Hours of prunes while the clock is far behind, by the writer and on open.
#[test]
fn a_clock_set_back_hides_receipts_and_deletes_none() {
    let mut fixture = Fixture::recording();
    fixture.sign("req-1");
    fixture.sign("req-2");
    let shown = |fixture: &Fixture| {
        let activity = fixture.activity();
        assert_eq!(activity.unreadable, 0);
        (activity.entries.len(), activity.dated_ahead)
    };
    fixture.now.fetch_sub(DAY, Ordering::SeqCst);
    assert_eq!(shown(&fixture), (2, 0));
    fixture.now.fetch_sub(1, Ordering::SeqCst);
    assert_eq!(shown(&fixture), (0, 2));
    // As a Mac that lost its clock's battery starts up.
    fixture.restart_after(-NOON);
    assert!(fixture.ledger.settle(SETTLE) && fixture.ledger.settle(SETTLE));
    fixture.now.fetch_add(3600, Ordering::SeqCst);
    assert!(fixture.ledger.settle(SETTLE) && fixture.ledger.settle(SETTLE));
    assert_eq!(shown(&fixture), (0, 2));

    // With the right time they are back, and expire as they always would.
    fixture.now.store(NOON + 3600, Ordering::SeqCst);
    assert_eq!(shown(&fixture), (2, 0));
    fixture.now.store(NOON + 8 * DAY, Ordering::SeqCst);
    assert_eq!(shown(&fixture), (0, 0));
    assert!(fixture.dir.day_files().is_empty());
}

#[test]
fn the_user_can_delete_receipts_that_are_dated_ahead() {
    let deletions: [fn(&Fixture); 2] = [
        |fixture| fixture.unlock().delete_history().unwrap(),
        |fixture| fixture.ledger.reset().unwrap(),
    ];
    for delete in deletions {
        let fixture = Fixture::recording();
        fixture.sign("req-1");
        fixture.now.fetch_sub(30 * DAY, Ordering::SeqCst);
        assert_eq!(fixture.activity().dated_ahead, 1);
        delete(&fixture);
        assert_eq!(fixture.activity().dated_ahead, 0);
        assert!(fixture.dir.day_files().is_empty());
    }
}

/// Seven receipts, a day apart, and a clock that jumps ahead and back.
#[test]
fn a_clock_set_forward_deletes_only_what_that_date_would() {
    let fixture = Fixture::recording();
    for day in 0..7 {
        fixture.now.store(NOON + day * DAY, Ordering::SeqCst);
        fixture.sign(&format!("req-{day}"));
    }
    assert_eq!(fixture.activity().entries.len(), 7);
    // On day 10 the receipts of days 0 to 2 are past seven days, and day 3
    // ends that very noon.
    fixture.now.store(NOON + 10 * DAY, Ordering::SeqCst);
    assert_eq!(fixture.activity().entries.len(), 3);
    assert_eq!(fixture.dir.day_files().len(), 4);
    fixture.sign("wrong date");
    assert!(fixture.ledger.settle(SETTLE));

    fixture.now.store(NOON + 6 * DAY, Ordering::SeqCst);
    let activity = fixture.activity();
    assert_eq!((activity.entries.len(), activity.dated_ahead), (4, 1));
    // The one with the wrong date appears on it, and expires counted from it.
    fixture.now.store(NOON + 10 * DAY, Ordering::SeqCst);
    assert_eq!(fixture.activity().dated_ahead, 0);
    fixture.now.store(NOON + 18 * DAY, Ordering::SeqCst);
    drop(fixture.unlock());
    assert!(fixture.dir.day_files().is_empty());
}

/// The clock moves and the timer does not, as when a Mac has slept.
#[test]
fn a_writer_that_wakes_deletes_what_expired_meanwhile() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    fixture.now.fetch_add(9 * DAY, Ordering::SeqCst);
    // The first wakes the writer, and the second waits until it has pruned.
    assert!(fixture.ledger.settle(SETTLE) && fixture.ledger.settle(SETTLE));
    assert!(fixture.dir.day_files().is_empty());
}

#[test]
fn opening_the_ledger_deletes_what_expired_meanwhile() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    fixture.now.fetch_add(9 * DAY, Ordering::SeqCst);
    drop(fixture.unlock());
    assert!(fixture.dir.day_files().is_empty());
}

#[test]
fn an_idle_writer_deletes_expired_days_on_its_own() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    let now = Arc::clone(&fixture.now);
    let inner = Inner::new(
        Store::new(fixture.dir.ledger()),
        FakeBackend::new(),
        Arc::new(move || now.load(Ordering::SeqCst)),
    );
    let (sender, jobs) = mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let inner = &inner;
        scope.spawn(move || run_writer(inner, &jobs, Duration::from_millis(5)));
        // Past its start-up, which prunes too.
        let (done, settled) = mpsc::sync_channel(1);
        sender.send(Job::Settle(done)).unwrap();
        settled.recv().unwrap();
        fixture.now.fetch_add(9 * DAY, Ordering::SeqCst);
        let deadline = Instant::now() + SETTLE;
        while !fixture.dir.day_files().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        // Ends the writer before any assertion can fail inside the scope.
        drop(sender);
    });
    assert!(fixture.dir.day_files().is_empty());
}

/// Moves a Ledger file out of the directory and leaves a link to it.
fn replace_with_link(fixture: &Fixture, path: &Path) -> (PathBuf, Vec<u8>) {
    let target = fixture.dir.0.join("elsewhere");
    fs::rename(path, &target).unwrap();
    symlink(&target, path).unwrap();
    let contents = fs::read(&target).unwrap();
    (target, contents)
}

#[test]
fn a_linked_day_file_is_not_followed() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    let day = fixture.dir.day_files().remove(0);
    let (target, contents) = replace_with_link(&fixture, &day);
    let activity = fixture.activity();
    assert_eq!((activity.entries.len(), activity.unreadable), (0, 1));
    fixture.sign("req-2");
    assert!(fixture.ledger.settle(SETTLE));
    assert_eq!(fixture.ledger.status().dropped, 2);
    // Deleting takes the link, not what it points to.
    fixture.unlock().delete_history().unwrap();
    assert!(fs::symlink_metadata(&day).is_err());
    assert_eq!(fs::read(&target).unwrap(), contents);
}

#[test]
fn a_linked_key_file_is_not_followed() {
    let fixture = Fixture::recording();
    let key = fixture.dir.ledger().join("history-key.json");
    let (target, contents) = replace_with_link(&fixture, &key);
    assert!(matches!(
        fixture.ledger.prepare(),
        Err(UnlockError::Fault(Fault::Disk(_)))
    ));
    assert_eq!(fs::read(&target).unwrap(), contents);
}

#[test]
fn a_linked_settings_file_is_not_followed() {
    let mut fixture = Fixture::recording();
    let settings = fixture.dir.ledger().join("settings.json");
    let (target, contents) = replace_with_link(&fixture, &settings);
    fixture.restart_after(1);
    let status = fixture.ledger.status();
    assert!(!status.recording && status.deletion_paused);
    assert!(matches!(status.fault, Some(Fault::Disk(_))));
    // Saving replaces the link and leaves its target alone.
    fixture.ledger.stop_recording().unwrap();
    assert!(fs::symlink_metadata(&settings).unwrap().is_file());
    assert_eq!(fs::read(&target).unwrap(), contents);
}

#[test]
fn a_lost_or_changed_key_is_reported_until_the_user_resets() {
    let fixture = Fixture::recording();
    let identity = fixture.dir.0.join("agent.json");
    let stranger = fixture.dir.ledger().join("notes.txt");
    fs::write(&identity, "identity").unwrap();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    fs::write(&stranger, "kept").unwrap();
    let locked = || {
        fixture
            .ledger
            .unlock("test", &UnlockCanceller::default())
            .err()
    };

    // Fingerprints changed: the device key opens nothing it made before.
    fixture.backend.device.store(0x33, Ordering::SeqCst);
    assert_eq!(locked(), Some(UnlockError::Unusable));
    // The key file is gone or damaged: no new key quietly takes its place.
    let key_file = fixture.dir.ledger().join("history-key.json");
    fs::write(&key_file, "{}").unwrap();
    assert_eq!(locked(), Some(UnlockError::Unusable));
    fs::remove_file(&key_file).unwrap();
    assert_eq!(locked(), Some(UnlockError::Unusable));
    assert!(!key_file.exists());
    // Without a key a record is dropped, not stored some other way.
    let before = fixture.ledger.status().dropped;
    fixture.sign("req-2");
    assert!(fixture.ledger.settle(SETTLE));
    assert_eq!(fixture.ledger.status().dropped, before + 2);
    assert_eq!(fixture.ledger.status().fault, Some(Fault::KeyMissing));

    fixture.ledger.reset().unwrap();
    assert!(fixture.activity().entries.is_empty());
    assert!(fixture.unlock().settings().recording);
    fixture.sign("req-3");
    assert_eq!(fixture.activity().entries.len(), 1);
    assert_eq!(fs::read(&identity).unwrap(), b"identity");
    assert_eq!(fs::read(&stranger).unwrap(), b"kept");
}

#[test]
fn deleting_history_keeps_the_key_and_the_settings() {
    let fixture = Fixture::recording();
    fixture.sign("req-1");
    let unlocked = fixture.unlock();
    unlocked.delete_history().unwrap();
    assert!(fixture.activity().entries.is_empty());
    assert_eq!(fixture.dir.files(), ["history-key.json", "settings.json"]);
    assert!(unlocked.settings().recording);
}

/// Sets `allow_tmux`, and the tag if there is one, as a text editor would.
fn edit_tmux(dir: &StateDir, tag: Option<&str>) {
    let path = dir.ledger().join("settings.json");
    let mut settings: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    settings["allow_tmux"] = true.into();
    if let Some(tag) = tag {
        settings["allow_tmux_tag"] = tag.into();
    }
    fs::write(path, serde_json::to_vec(&settings).unwrap()).unwrap();
}

#[test]
fn tmux_is_allowed_only_by_a_tag_from_an_unlocked_ledger() {
    let mut fixture = Fixture::recording();
    let zeros = oshioki_protocol::encode_base64url(&[0; 32]);
    for tag in [None, Some(""), Some("not base64!"), Some(zeros.as_str())] {
        edit_tmux(&fixture.dir, tag);
        fixture.restart_after(1);
        assert!(fixture.ledger.claims_tmux_allowed());
        assert!(!fixture.unlock().settings().allow_tmux, "{tag:?}");
    }

    fixture.unlock().set_allow_tmux(true).unwrap();
    fixture.restart_after(1);
    assert!(fixture.unlock().settings().allow_tmux);
    fixture.unlock().set_allow_tmux(false).unwrap();
    assert!(!fixture.unlock().settings().allow_tmux);
    assert!(!fixture.ledger.claims_tmux_allowed());
}

#[test]
fn a_reset_invalidates_old_tmux_tags() {
    let mut fixture = Fixture::recording();
    fixture.unlock().set_allow_tmux(true).unwrap();
    let path = fixture.dir.ledger().join("settings.json");
    let tagged = fs::read(&path).unwrap();
    fixture.ledger.reset().unwrap();
    assert!(!fixture.unlock().settings().allow_tmux);

    fs::write(&path, tagged).unwrap();
    fixture.restart_after(1);
    assert!(fixture.ledger.claims_tmux_allowed());
    assert!(!fixture.unlock().settings().allow_tmux);
}

#[test]
fn damaged_settings_record_nothing_and_can_be_replaced() {
    let mut fixture = Fixture::recording();
    fs::write(fixture.dir.ledger().join("settings.json"), "{").unwrap();
    fixture.restart_after(1);
    fixture.sign("req-1");
    let status = fixture.ledger.status();
    assert_eq!((status.recording, status.dropped), (false, 0));
    assert_eq!(status.fault, Some(Fault::Settings));
    assert!(fixture.ledger.prepare().is_err());
    fixture.ledger.stop_recording().unwrap();
    assert!(!fixture.unlock().settings().recording);
}

#[test]
fn a_touch_after_cancellation_does_not_unlock() {
    let fixture = Fixture::new();
    fixture.backend.cancel_late.store(true, Ordering::SeqCst);
    let unlocked = fixture.ledger.unlock("test", &UnlockCanceller::default());
    assert_eq!(unlocked.err(), Some(UnlockError::Cancelled));
}

/// The touch succeeds, and the cancellation comes while the unlock is still
/// waiting for a writer stuck on its disk.
#[test]
fn a_cancellation_after_the_touch_does_not_unlock() {
    let fixture = Fixture::new();
    fixture.ledger.prepare().unwrap();
    let canceller = UnlockCanceller::default();
    let (touched, touch) = mpsc::channel();
    let (release, released) = mpsc::channel();
    *fixture.backend.touch.lock().unwrap() = Some((touched, released));
    std::thread::scope(|scope| {
        let unlocking = scope.spawn(|| fixture.ledger.unlock("test", &canceller).err());
        touch.recv().unwrap();
        let stuck = fixture.ledger.0.inner.state();
        release.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        canceller.cancel();
        drop(stuck);
        assert_eq!(unlocking.join().unwrap(), Some(UnlockError::Cancelled));
    });
}

#[test]
fn a_device_without_an_enclave_is_refused() {
    let dir = StateDir::new();
    let ledger = Ledger::start_with_backend(&dir.0, Arc::new(Unsupported)).unwrap();
    assert_eq!(
        ledger.prepare(),
        Err(UnlockError::Fault(Fault::KeyUnsupported))
    );
    assert!(!dir.ledger().exists());
}

#[test]
fn ledger_files_are_private() {
    let fixture = Fixture::recording();
    fs::set_permissions(fixture.dir.ledger(), fs::Permissions::from_mode(0o755)).unwrap();
    fixture.sign("req-1");
    assert!(fixture.ledger.settle(SETTLE));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&fixture.dir.ledger()), 0o700);
    assert_eq!(fixture.dir.files().len(), 3);
    for name in fixture.dir.files() {
        assert_eq!(mode(&fixture.dir.ledger().join(&name)), 0o600, "{name}");
    }
}

/// The real enclave key, as far as it goes without a touch.
#[cfg(target_os = "macos")]
#[test]
fn an_enclave_key_records_without_a_touch_and_opens_only_with_one() {
    let dir = StateDir::new();
    let backend = Arc::new(super::EnclaveBackend::without_interaction());
    let ledger = Ledger::start_with_backend(&dir.0, backend).unwrap();
    if ledger.prepare() == Err(UnlockError::Fault(Fault::KeyCreate)) {
        eprintln!("skipping: this machine has no usable Secure Enclave");
        return;
    }
    // Recording is normally turned on from an unlocked Ledger.
    let mut state = ledger.0.inner.state();
    ledger
        .0
        .inner
        .change_settings(&mut state, |settings| {
            settings.recording = true;
            Ok(())
        })
        .unwrap();
    drop(state);
    let opened = command("req-1");
    ledger
        .recorder()
        .follow(
            ClaimedRequest::Command(&opened),
            hash(&opened.raw),
            Transport::Socket,
            true,
        )
        .ended(SIGNED);
    assert!(ledger.settle(SETTLE));
    assert_eq!(ledger.status().dropped, 0);
    assert_eq!(dir.day_files().len(), 1);
    dir.assert_absent(SECRET);

    assert_eq!(
        ledger.unlock("test", &UnlockCanceller::default()).err(),
        Some(UnlockError::NotInteractive)
    );
    let cancelled = UnlockCanceller::default();
    cancelled.cancel();
    assert_eq!(
        ledger.unlock("test", &cancelled).err(),
        Some(UnlockError::Cancelled)
    );
}
