use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use std::io::Write as _;
use tokio::io::AsyncReadExt as _;
use zeroize::Zeroizing;

use super::{
    super::{
        session::cancel_with,
        window_host::{self, Input, Window, install_if_eligible},
    },
    *,
};
use crate::ledger::{Fault, Ledger, UnlockCanceller, UnlockError};
use crate::ledger::{HistoryKeyBackend, ProtectedSecret};
use crate::ledger_gate::ApprovalReady;
use crate::ledger_terminal::{Attempt, LockReason, Request};
use std::path::PathBuf;
use tokio::{task::JoinHandle, time::Instant};

const LOCAL: u8 = 0;
const TMUX: u8 = 1;
const DETACHED: u8 = 2;
const UNFOCUSED: u8 = 3;
const SLEEPING: u8 = 4;
const SCREEN_LOCKED: u8 = 5;
const CHANGED_PEER: u8 = 6;
const APPLE_TERMINAL: u8 = 7;
const TMUX_WITHOUT_FOCUS: u8 = 8;
const SLOW_STAGES: u8 = 9;
static FIXTURE_TERMINAL_WORKER: TerminalWorker = TerminalWorker::new();

#[derive(Default)]
struct Controls {
    terminal: AtomicU8,
    offset: AtomicU64,
    calls: AtomicUsize,
    stalled: AtomicBool,
    key_entered: tokio::sync::Notify,
    key_cancelled: tokio::sync::Notify,
    late_touch: AtomicBool,
    pause_prepare: AtomicBool,
    preparing: tokio::sync::Notify,
    pause_inspection: AtomicBool,
    blocked_inspection: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    use_terminal_worker: AtomicBool,
    inspection_calls: AtomicUsize,
    inspecting: tokio::sync::Notify,
    resume_inspection: tokio::sync::Notify,
}

impl PeerChecks for Arc<Controls> {
    fn awake(&self) -> bool {
        self.terminal.load(Ordering::SeqCst) != SLEEPING
    }
    fn record_wake(&mut self) {}
    fn session_available(&self, _: &UnixStream) -> bool {
        self.terminal.load(Ordering::SeqCst) != SCREEN_LOCKED
    }
    fn same_peer(&self, _: &UnixStream) -> bool {
        self.terminal.load(Ordering::SeqCst) != CHANGED_PEER
    }
    fn inspect(
        &self,
        _: &UnixStream,
        _: bool,
        verify_fallback: bool,
    ) -> impl Future<Output = Result<Terminal, Refusal>> + Send + 'static {
        let controls = self.clone();
        async move {
            controls.inspection_calls.fetch_add(1, Ordering::SeqCst);
            if controls.terminal.load(Ordering::SeqCst) == SLOW_STAGES {
                tokio::time::sleep(Duration::from_millis(220)).await;
                tokio::time::sleep(Duration::from_millis(220)).await;
            }
            let blocked = controls.blocked_inspection.lock().unwrap().take();
            if let Some(blocked) = blocked {
                let entered = controls.clone();
                FIXTURE_TERMINAL_WORKER
                    .run(move || {
                        entered.inspecting.notify_one();
                        // A watchdog lets the regression fail even if the check
                        // is accidentally run inline on the test's Tokio worker.
                        let _ = blocked.recv_timeout(Duration::from_secs(3));
                    })
                    .await?;
            } else if controls.use_terminal_worker.load(Ordering::SeqCst) {
                controls.inspecting.notify_one();
                FIXTURE_TERMINAL_WORKER.run(|| ()).await?;
            }
            inspect_within_limit(async {
                if controls.pause_inspection.swap(false, Ordering::SeqCst) {
                    controls.inspecting.notify_one();
                    controls.resume_inspection.notified().await;
                }
                match controls.terminal.load(Ordering::SeqCst) {
                    DETACHED => Err(Refusal::NotLocalTerminal),
                    TMUX_WITHOUT_FOCUS => Err(Refusal::NoFocusReports),
                    UNFOCUSED => Ok(Terminal {
                        tmux: false,
                        focused: false,
                        verified_fallback: false,
                    }),
                    terminal => Ok(Terminal {
                        tmux: terminal == TMUX,
                        focused: true,
                        verified_fallback: verify_fallback
                            && matches!(terminal, APPLE_TERMINAL | TMUX),
                    }),
                }
            })
            .await
        }
    }
}

impl Clock for Arc<Controls> {
    fn now(&self) -> Instant {
        Instant::now() + Duration::from_secs(self.offset.load(Ordering::SeqCst))
    }
    fn unix(&self) -> i64 {
        super::super::unix_now()
    }
}

impl HistoryKeyBackend for Controls {
    fn protect(&self, secret: &[u8; 32]) -> Result<ProtectedSecret, Fault> {
        Ok(ProtectedSecret {
            blob: vec![1],
            public_key: vec![2],
            wrapped: secret.to_vec(),
        })
    }

    fn open(
        &self,
        key: &ProtectedSecret,
        _: &str,
        cancel: &UnlockCanceller,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.key_entered.notify_one();
        while self.stalled.load(Ordering::SeqCst) && !cancel.is_cancelled() {
            std::thread::sleep(Duration::from_millis(2));
        }
        if cancel.is_cancelled() {
            self.key_cancelled.notify_one();
            if !self.late_touch.load(Ordering::SeqCst) {
                return Err(UnlockError::Cancelled);
            }
            while self.stalled.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        Ok(Zeroizing::new(key.wrapped.clone()))
    }
}

static SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn session_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "ledger-view-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir(&path).unwrap();
    path
}

struct Fixture {
    controls: Arc<Controls>,
    gate: Arc<Gate>,
    ledger: Ledger,
    socket: UnixStream,
    task: JoinHandle<io::Result<()>>,
    path: PathBuf,
    _isolated: tokio::sync::MutexGuard<'static, ()>,
}

impl Fixture {
    async fn new() -> Self {
        let (server, socket) = UnixStream::pair().unwrap();
        Self::with_sockets(server, socket).await
    }

    async fn with_sockets(server: UnixStream, socket: UnixStream) -> Self {
        Self::start(server, socket, "test".into()).await
    }

    async fn start(server: UnixStream, socket: UnixStream, fingerprint: String) -> Self {
        // Each fixture is a separate agent. Keep them from competing for
        // the same process-wide worker slots as libtest runs in parallel.

        let isolated = SESSION.lock().await;
        let path = session_dir();
        let gate = Arc::new(Gate::default());
        let controls = Arc::new(Controls::default());
        let ledger = Ledger::start_with_backend(&path, controls.clone()).unwrap();
        let task = tokio::spawn(run_session(
            server,
            Agent::new(gate.clone(), path.join("agent.json"), fingerprint),
            ledger.clone(),
            controls.clone(),
            controls.clone(),
        ));
        Self {
            controls,
            gate,
            ledger,
            socket,
            task,
            path,
            _isolated: isolated,
        }
    }

    async fn read(&mut self) -> Screen {
        tokio::time::timeout(Duration::from_secs(3), async {
            let length = self.socket.read_u32().await.unwrap() as usize;
            assert!(length <= wire::VIEW_LIMIT);
            let mut body = vec![0; length];
            self.socket.read_exact(&mut body).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        })
        .await
        .unwrap()
    }

    async fn send(&mut self, command: Command) {
        self.socket
            .write_all(&wire::encode(&command, wire::COMMAND_LIMIT).unwrap())
            .await
            .unwrap();
    }

    async fn hello(&mut self) -> Screen {
        let initial = self.connect().await;
        self.report_focus(crate::ledger_terminal::FocusProbe::Enabled)
            .await;
        initial
    }

    async fn connect(&mut self) -> Screen {
        let Screen::Challenge(nonce) = self.read().await else {
            panic!("expected challenge")
        };
        self.send(Command::Answer(nonce)).await;
        self.read().await
    }

    async fn report_focus(&mut self, result: crate::ledger_terminal::FocusProbe) {
        self.send(Command::FocusProbe {
            version: wire::VERSION,
            result,
            focused: true,
        })
        .await;
    }

    async fn unlock(&mut self, number: u64) {
        self.send(Command::Request(Request::Unlock(Attempt(number))))
            .await;
        assert!(matches!(self.read().await, Screen::Unlocking(id) if id == number));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.controls.stalled.store(false, Ordering::SeqCst);
        self.task.abort();
        let _ = std::fs::remove_file(self.path.join("ledger/history-key.json"));
        let _ = std::fs::remove_dir(self.path.join("ledger"));
        let _ = std::fs::remove_file(self.path.join("prompt.lock"));
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[tokio::test]
async fn unlock_requires_a_focus_probe_or_verified_fallback() {
    use crate::ledger_terminal::FocusProbe::{Disabled, Enabled, Unanswered};
    for (probe, terminal, legacy, allowed) in [
        (Some(Enabled), LOCAL, false, true),
        (Some(Unanswered), APPLE_TERMINAL, false, true),
        (Some(Unanswered), TMUX, false, true), // Admitted tmux.
        (Some(Unanswered), LOCAL, false, false),
        (Some(Disabled), APPLE_TERMINAL, false, false),
        (None, APPLE_TERMINAL, false, false),
        (None, APPLE_TERMINAL, true, false),
    ] {
        let mut f = Fixture::new().await;
        if terminal == TMUX {
            f.ledger
                .unlock("test", &UnlockCanceller::default())
                .unwrap()
                .set_allow_tmux(true)
                .unwrap();
        }
        f.controls.terminal.store(terminal, Ordering::SeqCst);
        assert!(matches!(f.connect().await, Screen::Locked));
        if let Some(probe) = probe {
            f.report_focus(probe).await;
            if probe == Disabled {
                f.report_focus(Enabled).await;
            }
        } else if legacy {
            f.send(Command::FocusReporting(wire::VERSION)).await;
        }
        f.send(Command::Request(Request::Unlock(Attempt(1)))).await;
        let response = f.read().await;
        if allowed {
            assert!(
                matches!(response, Screen::Unlocking(1)),
                "{probe:?}, {terminal}"
            );
            assert!(
                matches!(f.read().await, Screen::Unlocked(1, _)),
                "{probe:?}, {terminal}"
            );
        } else {
            assert!(matches!(
                response,
                Screen::Refused(Refusal::NoFocusReports, Some(1))
            ));
            assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn opening_during_approval_answers_the_attempt_without_biometrics() {
    let mut f = Fixture::new().await;
    let pending = f.gate.register();
    assert!(matches!(f.hello().await, Screen::Waiting));
    f.send(Command::Request(Request::Unlock(Attempt(13)))).await;
    assert!(matches!(f.read().await, Screen::Wake(13)));
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
    drop(pending);
    assert!(matches!(f.read().await, Screen::Locked));
    f.unlock(14).await;
    assert!(matches!(f.read().await, Screen::Unlocked(14, _)));
}

#[tokio::test]
async fn rejects_wrong_nonce_before_allocating_a_viewer_or_prompting() {
    let mut f = Fixture::new().await;
    let Screen::Challenge(mut nonce) = f.read().await else {
        panic!("missing nonce")
    };
    nonce[0] ^= 1;
    f.send(Command::Answer(nonce)).await;
    assert!(f.socket.read_u8().await.is_err());
    assert!(f.gate.connect().is_some());
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn timeout_replies_by_number_and_cancel_allows_an_immediate_retry() {
    let mut f = Fixture::new().await;
    f.hello().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.unlock(1).await;
    f.controls.offset.store(31, Ordering::SeqCst);
    assert!(matches!(
        f.read().await,
        Screen::Refused(Refusal::TimedOut, Some(1))
    ));
    f.controls.stalled.store(false, Ordering::SeqCst);
    loop {
        f.send(Command::Request(Request::Unlock(Attempt(2)))).await;
        match f.read().await {
            Screen::Unlocking(2) => break,
            Screen::Refused(Refusal::Cancelled, Some(2)) => tokio::task::yield_now().await,
            _ => panic!("retry received an unexpected response"),
        }
    }
    assert!(matches!(f.read().await, Screen::Unlocked(2, _)));
    f.send(Command::Request(Request::Lock(LockReason::Key)))
        .await;
    assert!(matches!(f.read().await, Screen::Locked));
    f.unlock(3).await;
    assert!(
        matches!(f.read().await, Screen::Unlocked(3, _)),
        "own prompt lock must be reusable"
    );
}

#[tokio::test]
async fn admission_timeout_offers_retry_without_claiming_the_viewer() {
    let mut f = Fixture::new().await;
    f.controls.pause_inspection.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.hello().await,
        Screen::Refused(Refusal::TerminalCheckTimedOut, None)
    ));
    assert!(f.gate.connect().is_some());
    f.unlock(1).await;
    assert!(matches!(f.read().await, Screen::Unlocked(1, _)));
}

#[tokio::test]
async fn admission_refuses_tmux_without_focus_before_claiming_the_viewer() {
    let mut f = Fixture::new().await;
    f.controls
        .terminal
        .store(TMUX_WITHOUT_FOCUS, Ordering::SeqCst);
    assert!(matches!(
        f.connect().await,
        Screen::Refused(Refusal::NoFocusReports, None)
    ));
    assert!(f.gate.connect().is_some());
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn admission_retry_refuses_a_client_without_a_focus_probe() {
    let mut f = Fixture::new().await;
    f.controls.pause_inspection.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.connect().await,
        Screen::Refused(Refusal::TerminalCheckTimedOut, None)
    ));
    f.send(Command::FocusReporting(wire::VERSION)).await;
    f.send(Command::Request(Request::Unlock(Attempt(1)))).await;
    assert!(matches!(
        f.read().await,
        Screen::Refused(Refusal::NoFocusReports, Some(1))
    ));
    assert!(f.gate.connect().is_some());
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn slow_inspection_covers_open_history_with_a_retryable_refusal() {
    let mut f = Fixture::new().await;
    f.hello().await;
    f.unlock(1).await;
    assert!(matches!(f.read().await, Screen::Unlocked(1, _)));
    f.controls.pause_inspection.store(true, Ordering::SeqCst);
    f.controls.offset.store(2, Ordering::SeqCst);
    assert!(matches!(
        f.read().await,
        Screen::Refused(Refusal::TerminalCheckTimedOut, None)
    ));
    f.unlock(2).await;
    assert!(matches!(f.read().await, Screen::Unlocked(2, _)));
}

#[tokio::test]
async fn brief_inspection_contention_keeps_open_history_unlocked() {
    let mut f = Fixture::new().await;
    f.hello().await;
    f.unlock(1).await;
    assert!(matches!(f.read().await, Screen::Unlocked(1, _)));
    let slot = soon(FIXTURE_TERMINAL_WORKER.slot.acquire()).await.unwrap();
    f.controls.use_terminal_worker.store(true, Ordering::SeqCst);
    f.controls.offset.store(2, Ordering::SeqCst);
    soon(f.controls.inspecting.notified()).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), f.socket.read_u8())
            .await
            .is_err()
    );
    drop(slot);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), f.socket.read_u8())
            .await
            .is_err()
    );
    assert!(matches!(
        f.gate.connect_viewer(ViewerKind::Terminal),
        Err(ViewerKind::Terminal)
    ));
    f.send(Command::Request(Request::Lock(LockReason::Key)))
        .await;
    assert!(matches!(f.read().await, Screen::Locked));
}

#[tokio::test]
async fn tmux_tag_and_changed_peer_both_block_private_frames() {
    for terminal in [TMUX, CHANGED_PEER] {
        let mut f = Fixture::new().await;
        f.controls.stalled.store(true, Ordering::SeqCst);
        f.hello().await;
        f.unlock(1).await;
        f.controls.terminal.store(terminal, Ordering::SeqCst);
        f.controls.stalled.store(false, Ordering::SeqCst);
        assert!(match f.read().await {
            Screen::Refused(Refusal::TmuxNotAllowed, None) => terminal == TMUX,
            Screen::Locked => terminal == CHANGED_PEER,
            _ => false,
        });
    }
}

#[tokio::test]
async fn detach_focus_sleep_screen_lock_and_idle_cover_an_unlocked_view() {
    for terminal in [DETACHED, UNFOCUSED, SLEEPING, SCREEN_LOCKED, LOCAL] {
        let mut f = Fixture::new().await;
        f.hello().await;
        f.unlock(1).await;
        assert!(matches!(f.read().await, Screen::Unlocked(1, _)));
        f.controls.terminal.store(terminal, Ordering::SeqCst);
        if terminal == LOCAL {
            f.controls.offset.store(61, Ordering::SeqCst);
        }
        assert!(matches!(f.read().await, Screen::Locked));
    }
}

async fn soon<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), work)
        .await
        .unwrap()
}

async fn stalled_handoff(f: &mut Fixture) -> (crate::ledger_gate::PendingApproval, u64) {
    f.hello().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.unlock(1).await;
    soon(f.controls.key_entered.notified()).await;
    let pending = f.gate.register();
    let controls = f.controls.clone();
    let (screen, ()) =
        soon(async { tokio::join!(f.read(), controls.key_cancelled.notified()) }).await;
    let Screen::Handoff(token, 1) = screen else {
        panic!("expected handoff")
    };
    (pending, token)
}

#[tokio::test]
async fn arrival_cancels_the_live_call_then_review_and_skip_go_through_the_open_socket() {
    for (skip, expected) in [
        (false, ApprovalReady::Prompt),
        (true, ApprovalReady::Unreviewed),
    ] {
        let mut f = Fixture::new().await;
        let (pending, token) = stalled_handoff(&mut f).await;
        let checks = f.controls.inspection_calls.load(Ordering::SeqCst);
        f.send(Command::HandoffAction { token, skip }).await;
        assert_eq!(
            soon(pending.ready(super::super::unix_now() + 60)).await,
            expected
        );
        assert!(matches!(f.read().await, Screen::Waiting));
        assert_eq!(f.controls.inspection_calls.load(Ordering::SeqCst), checks);
        drop(pending);
        assert!(matches!(f.read().await, Screen::Locked));
    }
}

#[tokio::test]
async fn temporary_focus_loss_during_a_handoff_preserves_review_on_the_open_socket() {
    let mut f = Fixture::new().await;
    let (pending, token) = stalled_handoff(&mut f).await;
    f.send(Command::Request(Request::Lock(LockReason::FocusLost)))
        .await;
    f.send(Command::Focus(false)).await;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            pending.ready(super::super::unix_now() + 60),
        )
        .await
        .is_err()
    );
    f.send(Command::Focus(true)).await;
    f.send(Command::HandoffAction { token, skip: false }).await;
    assert_eq!(
        soon(pending.ready(super::super::unix_now() + 60)).await,
        ApprovalReady::Prompt
    );
    assert!(matches!(f.read().await, Screen::Waiting));
    drop(pending);
    assert!(matches!(f.read().await, Screen::Locked));
}

#[tokio::test]
async fn staying_away_after_early_focus_loss_still_releases_the_request() {
    let mut f = Fixture::new().await;
    let (pending, _) = stalled_handoff(&mut f).await;
    f.controls.terminal.store(UNFOCUSED, Ordering::SeqCst);
    f.send(Command::Request(Request::Lock(LockReason::FocusLost)))
        .await;
    f.send(Command::Focus(false)).await;
    let started = Instant::now();
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(6),
            pending.ready(super::super::unix_now() + 60),
        )
        .await
        .expect("a viewer that left held the request for a review"),
        ApprovalReady::Prompt
    );
    assert!(started.elapsed() >= Duration::from_millis(2500));
}

#[tokio::test]
async fn terminal_admission_has_one_budget_across_inspection_stages() {
    let mut f = Fixture::new().await;
    f.controls.terminal.store(SLOW_STAGES, Ordering::SeqCst);
    assert!(matches!(
        f.connect().await,
        Screen::Refused(Refusal::TerminalCheckTimedOut, None)
    ));
}

#[tokio::test]
async fn other_frames_do_not_extend_an_admission_retry_deadline() {
    let mut f = Fixture::new().await;
    f.controls.pause_inspection.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.hello().await,
        Screen::Refused(Refusal::TerminalCheckTimedOut, None)
    ));
    // The handshake uses the disk, so the clock can stop only after it.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    f.send(Command::Focus(false)).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        soon(f.socket.read_u8()).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn sleep_or_loss_of_console_session_releases_a_handoff_without_settling() {
    for terminal in [SLEEPING, SCREEN_LOCKED] {
        let mut f = Fixture::new().await;
        let (pending, _) = stalled_handoff(&mut f).await;
        f.controls.terminal.store(terminal, Ordering::SeqCst);
        let screen = tokio::time::timeout(Duration::from_millis(300), f.read())
            .await
            .expect("a hard lock waited for the focus grace period");
        assert!(matches!(screen, Screen::Waiting));
        assert_cancelled_handoff_grace(&pending).await;
    }
}

#[tokio::test]
async fn an_approval_covers_open_history_while_terminal_inspection_never_returns() {
    let mut f = Fixture::new().await;
    f.hello().await;
    f.unlock(1).await;
    assert!(matches!(f.read().await, Screen::Unlocked(1, _)));
    let (release, blocked) = std::sync::mpsc::channel();
    *f.controls.blocked_inspection.lock().unwrap() = Some(blocked);
    f.controls.offset.store(2, Ordering::SeqCst);
    soon(f.controls.inspecting.notified()).await;

    f.gate.age_touch_for_test();
    let pending = f.gate.register();
    tokio::time::timeout(Duration::from_millis(300), async {
        assert!(matches!(f.read().await, Screen::Waiting));
        assert_eq!(
            pending.ready(super::super::unix_now() + 60).await,
            ApprovalReady::Prompt
        );
    })
    .await
    .expect("the approval waited for a stuck terminal check");
    release
        .send(())
        .expect("the check finished before the approval was released");
}

#[tokio::test]
async fn reported_focus_loss_releases_a_handoff_while_inspection_never_returns() {
    let mut f = Fixture::new().await;
    let (pending, _) = stalled_handoff(&mut f).await;
    f.controls.pause_inspection.store(true, Ordering::SeqCst);
    soon(f.controls.inspecting.notified()).await;

    f.send(Command::Focus(false)).await;
    let screen = tokio::time::timeout(Duration::from_millis(300), f.read())
        .await
        .expect("reported focus loss waited for a stuck terminal check");
    assert!(matches!(screen, Screen::Waiting));
    assert_cancelled_handoff_grace(&pending).await;
}

async fn assert_cancelled_handoff_grace(pending: &crate::ledger_gate::PendingApproval) {
    let deadline = super::super::unix_now() + 60;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), pending.ready(deadline))
            .await
            .is_err()
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), pending.ready(deadline))
            .await
            .unwrap(),
        ApprovalReady::Prompt
    );
}

#[tokio::test]
async fn handoff_polls_terminal_focus_at_most_once_a_second() {
    let mut f = Fixture::new().await;
    let (_pending, _) = stalled_handoff(&mut f).await;
    let before = f.controls.inspection_calls.load(Ordering::SeqCst);
    soon(async {
        while f.controls.inspection_calls.load(Ordering::SeqCst) == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        f.controls.inspection_calls.load(Ordering::SeqCst),
        before + 1
    );
}

#[tokio::test]
async fn a_timed_out_check_keeps_its_worker_slot_until_it_exits() {
    static WORKER: TerminalWorker = TerminalWorker::new();
    let (started, entered) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel();
    let check = tokio::spawn(WORKER.run(move || {
        started.send(()).unwrap();
        let _ = held.recv();
        Terminal {
            tmux: false,
            focused: true,
            verified_fallback: false,
        }
    }));
    soon(entered).await.unwrap();
    assert!(matches!(
        soon(check).await.unwrap(),
        Err(Refusal::TerminalCheckTimedOut)
    ));
    assert!(matches!(
        WORKER
            .run(|| panic!("another stalled check was queued"))
            .await,
        Err(Refusal::TerminalCheckTimedOut)
    ));
    release.send(()).unwrap();
    drop(soon(WORKER.slot.acquire()).await.unwrap());
}

#[tokio::test]
async fn busy_inspection_waits_then_runs_when_the_slot_opens() {
    static WORKER: TerminalWorker = TerminalWorker::new();
    let slot = WORKER.slot.acquire().await.unwrap();
    let check = WORKER.run(|| 42);
    tokio::pin!(check);
    assert!(
        tokio::time::timeout(Duration::from_millis(40), &mut check)
            .await
            .is_err()
    );
    drop(slot);
    assert_eq!(soon(check).await.unwrap(), 42);
}

#[tokio::test]
async fn a_busy_inspection_times_out_without_starting_work() {
    static WORKER: TerminalWorker = TerminalWorker::new();
    let slot = WORKER.slot.acquire().await.unwrap();
    let check = WORKER.run(|| panic!("no slot was available"));
    assert!(matches!(
        soon(check).await,
        Err(Refusal::TerminalCheckTimedOut)
    ));
    drop(slot);
    assert_eq!(soon(WORKER.run(|| 42)).await.unwrap(), 42);
}

#[tokio::test(start_paused = true)]
async fn an_inspection_slot_released_at_the_deadline_does_not_start_work() {
    static WORKER: TerminalWorker = TerminalWorker::new();
    let slot = WORKER.slot.acquire().await.unwrap();
    let (started, ran) = tokio::sync::oneshot::channel();
    let check = WORKER.run(move || started.send(()).unwrap());
    tokio::pin!(check);
    tokio::select! {
        biased;
        result = &mut check => panic!("inspection returned while the slot was held: {result:?}"),
        () = tokio::task::yield_now() => {}
    }
    tokio::time::advance(TERMINAL_CHECK_LIMIT).await;
    drop(slot);
    assert!(matches!(check.await, Err(Refusal::TerminalCheckTimedOut)));
    assert!(ran.await.is_err());
}

#[tokio::test]
async fn stale_handoff_action_waits_for_verification_and_only_runs_if_it_passes() {
    for skip in [false, true] {
        for outcome in [Some(LOCAL), Some(DETACHED), None] {
            let mut f = Fixture::new().await;
            let (pending, token) = stalled_handoff(&mut f).await;
            f.controls.pause_inspection.store(true, Ordering::SeqCst);
            soon(f.controls.inspecting.notified()).await;
            f.send(Command::HandoffAction { token, skip }).await;
            let deadline = super::super::unix_now() + 60;
            assert!(
                tokio::time::timeout(Duration::from_millis(60), pending.ready(deadline))
                    .await
                    .is_err()
            );
            if let Some(terminal) = outcome {
                f.controls.terminal.store(terminal, Ordering::SeqCst);
                f.controls.resume_inspection.notify_one();
            }
            let expected = if skip && outcome != Some(DETACHED) {
                ApprovalReady::Unreviewed
            } else {
                ApprovalReady::Prompt
            };
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(4), pending.ready(deadline))
                    .await
                    .unwrap(),
                expected
            );
            assert!(matches!(f.read().await, Screen::Waiting));
        }
    }
}

#[tokio::test]
async fn a_second_request_refreshes_the_handoff_and_invalidates_the_old_skip() {
    let mut f = Fixture::new().await;
    let (first, old_token) = stalled_handoff(&mut f).await;
    let second = f.gate.register();
    let Screen::Handoff(new_token, 2) = f.read().await else {
        panic!("expected updated handoff")
    };
    assert_ne!(old_token, new_token);
    f.send(Command::HandoffAction {
        token: old_token,
        skip: true,
    })
    .await;
    let deadline = super::super::unix_now() + 60;
    assert!(
        tokio::time::timeout(Duration::from_millis(150), first.ready(deadline))
            .await
            .is_err()
    );
    assert!(!second.skipped());
    f.send(Command::HandoffAction {
        token: new_token,
        skip: true,
    })
    .await;
    assert_eq!(soon(first.ready(deadline)).await, ApprovalReady::Unreviewed);
    assert_eq!(
        soon(second.ready(deadline)).await,
        ApprovalReady::Unreviewed
    );
}

#[tokio::test]
async fn wake_from_an_approval_arriving_during_preflight_is_followed_by_locked() {
    let mut f = Fixture::new().await;
    assert!(matches!(f.hello().await, Screen::Locked));
    f.controls.pause_inspection.store(true, Ordering::SeqCst);
    f.send(Command::Request(Request::Unlock(Attempt(1)))).await;
    soon(f.controls.inspecting.notified()).await;
    let pending = f.gate.register();
    f.controls.resume_inspection.notify_one();
    assert!(matches!(f.read().await, Screen::Wake(1)));
    drop(pending);
    assert!(matches!(f.read().await, Screen::Locked));
}

#[tokio::test]
async fn focus_burst_keeps_the_connection_and_applies_the_latest_report() {
    let mut f = Fixture::new().await;
    assert!(matches!(f.hello().await, Screen::Locked));
    f.controls.pause_inspection.store(true, Ordering::SeqCst);
    f.send(Command::Request(Request::Unlock(Attempt(1)))).await;
    soon(f.controls.inspecting.notified()).await;
    let mut reports = Vec::new();
    for index in 0..20 {
        let frame = wire::encode(&Command::Focus(index % 2 == 0), wire::COMMAND_LIMIT).unwrap();
        reports.extend_from_slice(&frame);
    }
    f.socket.write_all(&reports).await.unwrap();
    // The reader can drain this batch while the session is paused.
    tokio::task::yield_now().await;
    f.controls.resume_inspection.notify_one();
    assert!(matches!(f.read().await, Screen::Refused(_, Some(1))));
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
    f.send(Command::Focus(true)).await;
    f.unlock(2).await;
}

#[tokio::test]
async fn an_approval_interrupts_a_large_view_write_after_the_short_write_deadline() {
    let (server, socket) = UnixStream::pair().unwrap();
    // Use a synthetic field to fill the real send queue with a private frame.
    let mut f = Fixture::start(server, socket, "v".repeat(wire::VIEW_LIMIT / 2)).await;
    f.hello().await;
    f.unlock(1).await;
    let size = soon(f.socket.read_u32()).await.unwrap() as usize;
    assert!(size >= wire::VIEW_LIMIT / 2);
    assert!(soon(f.socket.read_u8()).await.is_ok());
    // This receiver deliberately stops draining the frame past the deadline
    // for a short cover. The session must still be writing the private view.
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(!f.task.is_finished());
    f.gate.age_touch_for_test();
    let pending = f.gate.register();
    assert_eq!(
        soon(pending.ready(super::super::unix_now() + 60)).await,
        ApprovalReady::Prompt
    );
    let failure = soon(&mut f.task).await.unwrap().unwrap_err();
    assert_eq!(failure.to_string(), "Ledger locked during transfer");
}

#[tokio::test]
async fn disconnected_socket_releases_a_cancelled_call_without_skipping() {
    let mut f = Fixture::new().await;
    f.hello().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.unlock(1).await;
    soon(f.controls.key_entered.notified()).await;
    let pending = f.gate.register();
    f.socket.shutdown().await.unwrap();
    assert_cancelled_handoff_grace(&pending).await;
}

#[tokio::test]
async fn a_viewer_that_stops_reading_cannot_hold_an_ordinary_approval() {
    let (server, client) = std::os::unix::net::UnixStream::pair().unwrap();
    server.set_nonblocking(true).unwrap();
    client.set_nonblocking(true).unwrap();
    let mut fill = server.try_clone().unwrap();
    let mut f = Fixture::with_sockets(
        UnixStream::from_std(server).unwrap(),
        UnixStream::from_std(client).unwrap(),
    )
    .await;
    f.hello().await;
    f.unlock(1).await;
    assert!(matches!(f.read().await, Screen::Unlocked(1, _)));
    // Use the session's real kernel send queue. The client stops reading
    // and the cover produced by the subsequent approval cannot be written.
    let bytes = [0; 4096];
    loop {
        match fill.write(&bytes) {
            Ok(size) => assert!(size > 0),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("could not fill viewer socket: {error}"),
        }
    }
    while fill.write(&[0]).is_ok() {}
    f.gate.age_touch_for_test();
    let pending = f.gate.register();
    let deadline = super::super::unix_now() + 60;
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(100), pending.ready(deadline))
            .await
            .unwrap(),
        ApprovalReady::Prompt
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), &mut f.task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn listener_retries_a_transient_accept_failure() {
    let mut results = [Err(io::Error::other("transient")), Ok(42)].into_iter();
    let began = Instant::now();
    assert_eq!(
        accept_retry(|| std::future::ready(results.next().unwrap())).await,
        42
    );
    assert_eq!(began.elapsed(), Duration::from_secs(1));
}

#[test]
fn a_failed_cancellation_thread_runs_the_canceller_in_place() {
    let cancel = UnlockCanceller::default();
    let ran = Arc::new(AtomicBool::new(false));
    let ran_in_callback = ran.clone();
    cancel.on_cancel(move || ran_in_callback.store(true, Ordering::SeqCst));
    cancel_with(&cancel, |_| Err(io::Error::other("no worker available")));
    assert!(cancel.is_cancelled());
    assert!(ran.load(Ordering::SeqCst));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_software_agent_refuses_before_terminal_inspection() {
    let (server, mut client) = UnixStream::pair().unwrap();
    let gate = Arc::new(Gate::default());
    connect(
        server,
        Agent::new(gate.clone(), PathBuf::new(), String::new()),
        None,
    )
    .await
    .unwrap();
    let size = client.read_u32().await.unwrap();
    let mut bytes = vec![0; size as usize];
    client.read_exact(&mut bytes).await.unwrap();
    let response: Screen = serde_json::from_slice(&bytes).unwrap();
    assert!(matches!(
        response,
        Screen::Refused(Refusal::TouchIdUnavailable, None)
    ));
    assert!(gate.connect().is_some());
}

struct ScriptWindow {
    screens: mpsc::Sender<Screen>,
    opened: tokio::sync::Notify,
    controls: Arc<Controls>,
    reject_unlocking: AtomicBool,
    sheets_ended: std::sync::Mutex<Vec<bool>>,
}

impl Window for ScriptWindow {
    fn focused(&self) -> bool {
        self.controls.terminal.load(Ordering::SeqCst) != UNFOCUSED
    }
    fn awake(&self) -> bool {
        self.controls.terminal.load(Ordering::SeqCst) != SLEEPING
    }
    fn record_wake(&self) {}
    fn available(&self) -> bool {
        self.controls.terminal.load(Ordering::SeqCst) != SCREEN_LOCKED
    }

    fn opened(&self) {
        self.opened.notify_one();
    }

    fn sheet_ended(&self, touched: bool) {
        self.sheets_ended.lock().unwrap().push(touched);
        // After a touch the real window always takes the keyboard back.
        if touched {
            self.controls.terminal.store(LOCAL, Ordering::SeqCst);
        }
    }

    fn show(&self, screen: Screen) -> bool {
        if matches!(screen, Screen::Unlocking(_)) && self.reject_unlocking.load(Ordering::SeqCst) {
            return false;
        }
        self.screens.try_send(screen).is_ok()
    }
}

#[derive(Clone)]
struct ScriptHistory {
    ledger: Ledger,
    controls: Arc<Controls>,
}

impl History for ScriptHistory {
    fn prepare_for_viewer(&self) -> Result<crate::ledger::PreparedUnlock, UnlockError> {
        self.controls.preparing.notify_one();
        while self.controls.pause_prepare.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2));
        }
        self.ledger.prepare_unlock()
    }

    fn ledger(&self) -> &Ledger {
        &self.ledger
    }
}

struct WindowFixture {
    agent: Agent,
    ledger: Ledger,
    identity: PathBuf,
    controls: Arc<Controls>,
    window: Arc<ScriptWindow>,
    output: mpsc::Receiver<Screen>,
    events: mpsc::UnboundedSender<Input>,
    host: JoinHandle<()>,
    _isolated: tokio::sync::MutexGuard<'static, ()>,
}

impl WindowFixture {
    async fn new() -> Self {
        let isolated = SESSION.lock().await;
        let path = session_dir();
        let controls = Arc::new(Controls::default());
        let ledger = Ledger::start_with_backend(&path, controls.clone()).unwrap();
        let agent = Agent::new(
            Arc::new(Gate::default()),
            path.join("agent.json"),
            "test".into(),
        );
        let (screens, output) = mpsc::channel(4);
        let (events, input) = mpsc::unbounded_channel();
        let window = Arc::new(ScriptWindow {
            screens,
            opened: tokio::sync::Notify::new(),
            controls: controls.clone(),
            reject_unlocking: AtomicBool::new(false),
            sheets_ended: std::sync::Mutex::default(),
        });
        let host = tokio::spawn(window_host::run(
            window.clone(),
            agent.clone(),
            ScriptHistory {
                ledger: ledger.clone(),
                controls: controls.clone(),
            },
            controls.clone(),
            input,
        ));
        Self {
            agent,
            ledger,
            identity: path.join("agent.json"),
            controls,
            window,
            output,
            events,
            host,
            _isolated: isolated,
        }
    }

    fn input(&self, input: Input) {
        self.events.send(input).unwrap();
    }

    async fn screen(&mut self) -> Screen {
        soon(self.output.recv()).await.unwrap()
    }

    async fn open(&mut self) {
        self.input(Input::Open);
        assert!(matches!(self.screen().await, Screen::Locked));
        soon(self.window.opened.notified()).await;
        self.touch(1);
        assert!(matches!(self.screen().await, Screen::Unlocking(1)));
    }

    fn touch(&self, number: u64) {
        self.input(Input::Request(Command::Request(Request::Unlock(Attempt(
            number,
        )))));
    }

    async fn terminal(&self) -> (UnixStream, JoinHandle<io::Result<()>>) {
        let (server, mut socket) = UnixStream::pair().unwrap();
        let worker = tokio::spawn(run_session(
            server,
            self.agent.clone(),
            self.ledger.clone(),
            self.controls.clone(),
            self.controls.clone(),
        ));
        let Screen::Challenge(nonce) = read_screen(&mut socket).await else {
            panic!("missing terminal challenge")
        };
        socket
            .write_all(&wire::encode(&Command::Answer(nonce), wire::COMMAND_LIMIT).unwrap())
            .await
            .unwrap();
        (socket, worker)
    }
}

async fn read_screen(socket: &mut UnixStream) -> Screen {
    let size = soon(socket.read_u32()).await.unwrap() as usize;
    let mut body = vec![0; size];
    soon(socket.read_exact(&mut body)).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

impl Drop for WindowFixture {
    fn drop(&mut self) {
        self.controls.stalled.store(false, Ordering::SeqCst);
        self.controls.pause_prepare.store(false, Ordering::SeqCst);
        self.host.abort();
    }
}

#[tokio::test]
async fn a_menu_click_requests_opening_again_after_relock() {
    let mut f = WindowFixture::new().await;
    f.open().await;
    assert!(matches!(f.screen().await, Screen::Unlocked(1, _)));
    f.input(Input::Request(Command::Request(Request::Lock(
        LockReason::Key,
    ))));
    assert!(matches!(f.screen().await, Screen::Locked));
    f.input(Input::Open);
    soon(f.window.opened.notified()).await;
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_unlock_that_left_another_app_in_front_still_opens() {
    let mut f = WindowFixture::new().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.open().await;
    soon(f.controls.key_entered.notified()).await;
    f.controls.terminal.store(UNFOCUSED, Ordering::SeqCst);
    f.controls.stalled.store(false, Ordering::SeqCst);
    assert!(matches!(f.screen().await, Screen::Unlocked(1, _)));
    assert_eq!(*f.window.sheets_ended.lock().unwrap(), [true]);
}

#[tokio::test]
async fn window_relocks_for_notifications_idle_polling_and_recording_off() {
    for scenario in 0..7 {
        let mut f = WindowFixture::new().await;
        f.open().await;
        assert!(matches!(f.screen().await, Screen::Unlocked(1, _)));
        match scenario {
            0 => f.input(Input::Request(Command::Request(Request::Lock(
                LockReason::FocusLost,
            )))),
            1 => f.input(Input::Request(Command::Request(Request::Lock(
                LockReason::Suspended,
            )))),
            2 => f.controls.offset.store(61, Ordering::SeqCst),
            3 => f.controls.terminal.store(SCREEN_LOCKED, Ordering::SeqCst),
            4 => f.controls.terminal.store(SLEEPING, Ordering::SeqCst),
            5 => f.controls.terminal.store(UNFOCUSED, Ordering::SeqCst),
            6 => f.input(Input::Request(Command::Request(Request::Change(
                crate::ledger_view::Change::Recording(false),
            )))),
            _ => unreachable!(),
        }
        assert!(matches!(f.screen().await, Screen::Locked));
    }
}

#[tokio::test]
async fn approval_first_opens_without_a_history_prompt() {
    let mut f = WindowFixture::new().await;
    let pending = f.agent.gate.register();
    f.input(Input::Open);
    assert!(matches!(f.screen().await, Screen::Waiting));
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
    drop(pending);
    assert!(matches!(f.screen().await, Screen::Locked));
}

#[tokio::test]
async fn window_handoff_review_and_skip_reach_the_same_gate_as_terminal_actions() {
    for (skip, expected) in [
        (false, ApprovalReady::Prompt),
        (true, ApprovalReady::Unreviewed),
    ] {
        let mut f = WindowFixture::new().await;
        f.controls.stalled.store(true, Ordering::SeqCst);
        f.open().await;
        soon(f.controls.key_entered.notified()).await;
        let pending = f.agent.gate.register();
        let Screen::Handoff(token, 1) = f.screen().await else {
            panic!("missing handoff cover")
        };
        soon(f.controls.key_cancelled.notified()).await;
        soon(async {
            while *f.window.sheets_ended.lock().unwrap() != [false] {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        f.input(Input::Request(Command::HandoffAction { token, skip }));
        assert_eq!(
            soon(pending.ready(super::super::unix_now() + 60)).await,
            expected
        );
        assert!(matches!(f.screen().await, Screen::Waiting));
    }
}

#[tokio::test]
async fn an_unread_window_does_not_delay_an_ordinary_approval() {
    let mut f = WindowFixture::new().await;
    f.open().await;
    assert!(matches!(f.screen().await, Screen::Unlocked(1, _)));
    f.agent.gate.age_touch_for_test();
    // Saturate the bounded output and leave the cover unread.
    for _ in 0..f.window.screens.max_capacity() {
        f.window.screens.try_send(Screen::Locked).unwrap();
    }
    assert_eq!(f.window.screens.capacity(), 0);
    let pending = f.agent.gate.register();
    let ready = tokio::time::timeout(
        Duration::from_millis(200),
        pending.ready(super::super::unix_now() + 60),
    )
    .await
    .unwrap();
    assert_eq!(ready, ApprovalReady::Prompt);
}

#[tokio::test]
async fn only_one_window_or_terminal_can_connect_in_either_order() {
    let mut f = WindowFixture::new().await;
    f.open().await;
    let (mut socket, _) = f.terminal().await;
    assert!(matches!(
        read_screen(&mut socket).await,
        Screen::Refused(Refusal::OpenInWindow, None)
    ));
    drop(socket);
    f.input(Input::Close);
    drop(f);

    let mut f = WindowFixture::new().await;
    let (mut socket, _) = f.terminal().await;
    assert!(matches!(read_screen(&mut socket).await, Screen::Locked));
    f.input(Input::Open);
    assert!(matches!(
        f.screen().await,
        Screen::Refused(Refusal::OpenInTerminal, None)
    ));
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn close_and_reopen_never_delivers_a_late_backend_success() {
    let mut f = WindowFixture::new().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.controls.late_touch.store(true, Ordering::SeqCst);
    f.open().await;
    soon(f.controls.key_entered.notified()).await;
    f.input(Input::Close);
    f.input(Input::Open);
    assert!(matches!(f.screen().await, Screen::Locked));
    soon(f.controls.key_cancelled.notified()).await;
    f.controls.stalled.store(false, Ordering::SeqCst);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), f.output.recv())
            .await
            .is_err()
    );
    f.touch(2);
    assert!(matches!(f.screen().await, Screen::Unlocking(2)));
    assert!(matches!(f.screen().await, Screen::Unlocked(2, _)));
}

#[tokio::test]
async fn a_cancelled_touch_keeps_other_processes_from_prompting_at_once() {
    let mut f = WindowFixture::new().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.open().await;
    soon(f.controls.key_entered.notified()).await;
    f.input(Input::Request(Command::Request(Request::CancelUnlock)));
    assert!(matches!(f.screen().await, Screen::Locked));
    soon(f.controls.key_cancelled.notified()).await;
    // The finger may still be on its way to the sensor.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let other = crate::prompt_lock::try_lock(&f.identity).unwrap();
    assert!(other.is_none());
}

#[tokio::test]
async fn rejected_unlock_screen_cannot_start_a_key_call() {
    let mut f = WindowFixture::new().await;
    f.window.reject_unlocking.store(true, Ordering::SeqCst);
    f.input(Input::Open);
    assert!(matches!(f.screen().await, Screen::Locked));
    f.touch(1);
    assert!(matches!(f.screen().await, Screen::Locked));
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn closing_the_panel_redisplays_a_handoff_that_was_covered_by_it() {
    let mut f = WindowFixture::new().await;
    f.open().await;
    assert!(matches!(f.screen().await, Screen::Unlocked(1, _)));
    let first = f.agent.gate.register();
    let Screen::Handoff(token, 1) = f.screen().await else {
        panic!("missing first handoff")
    };
    f.input(Input::Request(Command::HandoffAction {
        token,
        skip: false,
    }));
    assert_eq!(
        soon(first.ready(super::super::unix_now() + 60)).await,
        ApprovalReady::Prompt
    );
    assert!(matches!(f.screen().await, Screen::Waiting));

    let second = f.agent.gate.register();
    let Screen::Handoff(token, 1) = f.screen().await else {
        panic!("missing second handoff")
    };
    drop(first);
    f.input(Input::ApprovalClosed);
    assert!(matches!(f.screen().await, Screen::Handoff(again, 1) if again == token));
    assert!(!second.skipped());
}

#[tokio::test]
async fn a_panel_that_opens_and_closes_during_preparation_refreshes_the_window() {
    let mut f = WindowFixture::new().await;
    f.controls.pause_prepare.store(true, Ordering::SeqCst);
    f.input(Input::Open);
    assert!(matches!(f.screen().await, Screen::Locked));
    f.touch(1);
    soon(f.controls.preparing.notified()).await;
    drop(f.agent.gate.register());
    f.input(Input::ApprovalClosed);
    f.controls.pause_prepare.store(false, Ordering::SeqCst);
    assert!(matches!(
        f.screen().await,
        Screen::Refused(Refusal::Cancelled, Some(1))
    ));
    assert!(matches!(f.screen().await, Screen::Locked));
    assert_eq!(f.controls.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unfocused_window_with_a_live_unlock_releases_the_handoff_without_lock_input() {
    let mut f = WindowFixture::new().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.open().await;
    soon(f.controls.key_entered.notified()).await;
    f.controls.terminal.store(UNFOCUSED, Ordering::SeqCst);
    let pending = f.agent.gate.register();
    soon(f.controls.key_cancelled.notified()).await;
    assert_cancelled_handoff_grace(&pending).await;
}

#[tokio::test]
async fn terminal_focus_loss_during_unlock_releases_only_after_the_handoff_settles() {
    let mut f = Fixture::new().await;
    f.hello().await;
    f.controls.stalled.store(true, Ordering::SeqCst);
    f.unlock(1).await;
    soon(f.controls.key_entered.notified()).await;
    f.send(Command::Focus(false)).await;
    let started = Instant::now();
    let pending = f.gate.register();
    assert!(matches!(f.read().await, Screen::Handoff(_, 1)));
    soon(f.controls.key_cancelled.notified()).await;
    let deadline = super::super::unix_now() + 60;
    assert!(
        tokio::time::timeout(Duration::from_millis(800), pending.ready(deadline))
            .await
            .is_err()
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), pending.ready(deadline))
            .await
            .unwrap(),
        ApprovalReady::Prompt
    );
    assert!(started.elapsed() >= Duration::from_secs(1));
}

#[tokio::test]
async fn touch_id_focus_loss_then_return_preserves_review_and_skip() {
    for (skip, expected) in [
        (false, ApprovalReady::Prompt),
        (true, ApprovalReady::Unreviewed),
    ] {
        let mut f = Fixture::new().await;
        f.hello().await;
        f.controls.stalled.store(true, Ordering::SeqCst);
        f.unlock(1).await;
        soon(f.controls.key_entered.notified()).await;
        f.send(Command::Focus(false)).await;
        let pending = f.gate.register();
        let Screen::Handoff(token, 1) = f.read().await else {
            panic!("missing handoff")
        };
        soon(f.controls.key_cancelled.notified()).await;
        let deadline = super::super::unix_now() + 60;
        assert!(
            tokio::time::timeout(Duration::from_millis(180), pending.ready(deadline))
                .await
                .is_err()
        );
        f.send(Command::Focus(true)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), pending.ready(deadline))
                .await
                .is_err()
        );
        f.send(Command::HandoffAction { token, skip }).await;
        assert_eq!(soon(pending.ready(deadline)).await, expected);
    }
}

#[tokio::test]
async fn install_failure_leaves_approvals_available() {
    let mut f = WindowFixture::new().await;
    f.input(Input::Failed);
    soon(&mut f.host).await.unwrap();
    let pending = f.agent.gate.register();
    assert_eq!(
        soon(pending.ready(super::super::unix_now() + 60)).await,
        ApprovalReady::Prompt
    );
    assert!(f.agent.gate.connect().is_some());
}

#[test]
fn software_auto_and_sheet_do_not_install_a_window() {
    use crate::SignerKind;
    assert_eq!(
        install_if_eligible(SignerKind::Enclave, false, true, || 42),
        Some(42)
    );
    for (signer, auto, app) in [
        (SignerKind::Software, false, true),
        (SignerKind::Enclave, true, true),
        (SignerKind::Enclave, false, false),
    ] {
        assert_eq!(
            install_if_eligible(signer, auto, app, || panic!("installed a window")),
            None::<()>
        );
    }
}
