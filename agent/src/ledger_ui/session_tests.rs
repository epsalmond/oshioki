use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use std::io::Write as _;
use tokio::io::AsyncReadExt as _;
use zeroize::Zeroizing;

use super::*;
use crate::ledger::{HistoryKeyBackend, ProtectedSecret};
use crate::ledger_gate::ApprovalReady;
use crate::ledger_terminal::LockReason;

const LOCAL: u8 = 0;
const TMUX: u8 = 1;
const DETACHED: u8 = 2;
const UNFOCUSED: u8 = 3;
const SLEEPING: u8 = 4;
const SCREEN_LOCKED: u8 = 5;
const CHANGED_PEER: u8 = 6;

#[derive(Default)]
struct Controls {
    terminal: AtomicU8,
    offset: AtomicU64,
    calls: AtomicUsize,
    stalled: AtomicBool,
    key_entered: tokio::sync::Notify,
    key_cancelled: tokio::sync::Notify,
    pause_inspection: AtomicBool,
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
    async fn inspect(&self, _: &UnixStream, _: bool) -> Result<Terminal, Refusal> {
        if self.pause_inspection.swap(false, Ordering::SeqCst) {
            self.inspecting.notify_one();
            self.resume_inspection.notified().await;
        }
        match self.terminal.load(Ordering::SeqCst) {
            DETACHED => Err(Refusal::NotLocalTerminal),
            UNFOCUSED => Ok(Terminal {
                tmux: false,
                focused: false,
            }),
            terminal => Ok(Terminal {
                tmux: terminal == TMUX,
                focused: true,
            }),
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
            return Err(UnlockError::Cancelled);
        }
        Ok(Zeroizing::new(key.wrapped.clone()))
    }
}

struct Fixture {
    controls: Arc<Controls>,
    gate: Arc<Gate>,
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
        static SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let isolated = SESSION.lock().await;
        let path = std::env::temp_dir().join(format!(
            "ledger-view-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&path).unwrap();
        let gate = Arc::new(Gate::default());
        let controls = Arc::new(Controls::default());
        let ledger = Ledger::start_with_backend(&path, controls.clone()).unwrap();
        let task = tokio::spawn(run_session(
            server,
            gate.clone(),
            ledger,
            (path.join("agent.json"), fingerprint),
            Arc::new(PromptReservation::default()),
            controls.clone(),
            controls.clone(),
        ));
        Self {
            controls,
            gate,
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
        let Screen::Challenge(nonce) = self.read().await else {
            panic!("expected challenge")
        };
        self.send(Command::Answer(nonce)).await;
        let initial = self.read().await;
        self.send(Command::FocusReporting(wire::VERSION)).await;
        initial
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
        f.send(Command::HandoffAction { token, skip }).await;
        assert_eq!(
            soon(pending.ready(super::super::unix_now() + 60)).await,
            expected
        );
        assert!(matches!(f.read().await, Screen::Waiting));
        drop(pending);
        assert!(matches!(f.read().await, Screen::Locked));
    }
}

#[tokio::test]
async fn focus_loss_during_a_handoff_releases_the_request_on_the_open_socket() {
    let mut f = Fixture::new().await;
    let (pending, _) = stalled_handoff(&mut f).await;
    f.controls.terminal.store(UNFOCUSED, Ordering::SeqCst);
    f.send(Command::Request(Request::Lock(LockReason::FocusLost)))
        .await;
    assert_eq!(
        soon(pending.ready(super::super::unix_now() + 60)).await,
        ApprovalReady::Prompt
    );
    assert!(matches!(f.read().await, Screen::Waiting));
    drop(pending);
    assert!(matches!(f.read().await, Screen::Locked));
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
    let pending = f.gate.register();
    f.socket.shutdown().await.unwrap();
    let deadline = super::super::unix_now() + 60;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), pending.ready(deadline))
            .await
            .unwrap(),
        ApprovalReady::Prompt
    );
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
        gate.clone(),
        None,
        PathBuf::new(),
        String::new(),
        Arc::new(PromptReservation::default()),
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
