//! Terminal admission, framing and bounded writes for Ledger.
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::AsyncWriteExt as _,
    net::{UnixStream, unix::OwnedWriteHalf},
    sync::{Semaphore, mpsc, watch},
};
use tracing::warn;

#[cfg(target_os = "macos")]
use crate::ledger::Ledger;
use crate::{
    ledger_gate::{Gate, ViewerKind},
    ledger_terminal::{Attempt, FocusProbe, Request},
    ledger_view::Refusal,
};

#[cfg(target_os = "macos")]
use super::session::SystemClock;
use super::{
    session::{
        Agent, Clock, Frontend, History, Launch, Session, Terminal, blocking, blocking_with_slot,
    },
    wire::{self, Command, Screen},
};

const WRITE_LIMIT: Duration = Duration::from_millis(200);
const VIEW_WRITE_LIMIT: Duration = Duration::from_secs(3);
const TERMINAL_CHECK_LIMIT: Duration = Duration::from_millis(350);
const ADMISSION_RETRY_LIMIT: Duration = Duration::from_secs(60);

pub(super) async fn inspect_within_limit<T>(
    check: impl Future<Output = Result<T, Refusal>>,
) -> Result<T, Refusal> {
    tokio::time::timeout(TERMINAL_CHECK_LIMIT, check)
        .await
        .map_err(|_| {
            warn!(
                kind = "terminal-check-timeout",
                "Ledger terminal check timed out"
            );
            Refusal::TerminalCheckTimedOut
        })?
}

pub(super) struct TerminalWorker {
    slot: Semaphore,
    warned: AtomicBool,
}

impl TerminalWorker {
    pub const fn new() -> Self {
        Self {
            slot: Semaphore::const_new(1),
            warned: AtomicBool::new(false),
        }
    }

    pub async fn run<T: Send + 'static>(
        &'static self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Refusal> {
        let deadline = tokio::time::Instant::now() + TERMINAL_CHECK_LIMIT;
        let check = async {
            let slot = self
                .slot
                .acquire()
                .await
                .map_err(|_| Refusal::NotLocalTerminal)?;
            // Acquisition and expiry can both be ready on the same poll.
            if tokio::time::Instant::now() >= deadline {
                return Err(Refusal::TerminalCheckTimedOut);
            }
            self.warned.store(false, Ordering::Relaxed);
            blocking_with_slot(slot, work)
                .await
                .map_err(|_| Refusal::NotLocalTerminal)
        };
        let result = tokio::time::timeout_at(deadline, check)
            .await
            .unwrap_or(Err(Refusal::TerminalCheckTimedOut));
        // A stalled worker can outlive its caller. Later waiters share its
        // warning until that worker gives up its slot.
        if matches!(result, Err(Refusal::TerminalCheckTimedOut))
            && !self.warned.swap(true, Ordering::Relaxed)
        {
            warn!(
                kind = "terminal-check-timeout",
                "Ledger terminal worker check timed out"
            );
        }
        result
    }
}

pub(super) trait PeerChecks: Send + Sync {
    fn awake(&self) -> bool;
    fn record_wake(&mut self);
    fn session_available(&self, socket: &UnixStream) -> bool;
    fn same_peer(&self, socket: &UnixStream) -> bool;
    fn inspect(
        &self,
        socket: &UnixStream,
        allow_tmux: bool,
        verify_fallback: bool,
    ) -> impl Future<Output = Result<Terminal, Refusal>> + Send + 'static;
}

struct Socket<P> {
    peer: P,
    writer: OwnedWriteHalf,
    focused: watch::Receiver<bool>,
}

impl<P: PeerChecks> Frontend for Socket<P> {
    fn awake(&self) -> bool {
        self.peer.awake()
    }
    fn record_wake(&mut self) {
        self.peer.record_wake();
    }
    fn session_available(&self) -> bool {
        self.peer.session_available(self.writer.as_ref())
    }
    fn inspect(
        &self,
        allow_tmux: bool,
        verify_fallback: bool,
    ) -> impl Future<Output = Result<Terminal, Refusal>> + Send + 'static {
        inspect_within_limit(
            self.peer
                .inspect(self.writer.as_ref(), allow_tmux, verify_fallback),
        )
    }
    fn reported_focus(&self) -> bool {
        *self.focused.borrow()
    }
    async fn focus_changed(&mut self) {
        let _ = self.focused.changed().await;
    }

    async fn send(&mut self, screen: Screen) -> io::Result<()> {
        send(&mut self.writer, &screen).await
    }

    async fn send_private(
        &mut self,
        mut screen: Screen,
        gate: &Arc<Gate>,
        attempt: u64,
    ) -> io::Result<bool> {
        if let Screen::Unlocked(_, snapshot) = &mut screen {
            snapshot.fit();
        }
        let Ok(frame) = wire::encode(&screen, wire::VIEW_LIMIT) else {
            send(
                &mut self.writer,
                &Screen::Refused(Refusal::Unavailable, None),
            )
            .await?;
            return Ok(false);
        };
        if !self.peer.same_peer(self.writer.as_ref()) {
            return Ok(false);
        }
        // A partial frame is discarded on disconnect.
        tokio::select! {
            biased;
            () = gate.until_covered(attempt) => Err(io::Error::other("Ledger locked during transfer")),
            result = tokio::time::timeout(VIEW_WRITE_LIMIT, self.writer.write_all(&frame)) => result?.map(|()| true),
        }
    }
}

async fn accept_retry<T, F: Future<Output = io::Result<T>>>(mut accept: impl FnMut() -> F) -> T {
    loop {
        let Ok(socket) = accept().await else {
            warn!(kind = "accept", "Ledger socket accept failed");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        return socket;
    }
}

#[cfg(target_os = "macos")]
pub async fn serve(listener: tokio::net::UnixListener, agent: Agent, ledger: Option<Ledger>) {
    let connections = Arc::new(Semaphore::new(2));
    loop {
        let socket =
            accept_retry(|| async { listener.accept().await.map(|(socket, _)| socket) }).await;
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let agent = agent.clone();
        let ledger = ledger.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = connect(socket, agent, ledger).await;
        });
    }
}

#[cfg(target_os = "macos")]
async fn connect(mut socket: UnixStream, agent: Agent, ledger: Option<Ledger>) -> io::Result<()> {
    let cred = socket.peer_cred()?;
    if cred.uid() != nix::unistd::geteuid().as_raw() || cred.pid().is_none_or(|pid| pid <= 1) {
        return send(
            &mut socket,
            &Screen::Refused(Refusal::NotLocalTerminal, None),
        )
        .await;
    }
    let Some(ledger) = ledger else {
        return send(
            &mut socket,
            &Screen::Refused(Refusal::TouchIdUnavailable, None),
        )
        .await;
    };
    if !oshioki_enclave::app_running() {
        return send(&mut socket, &Screen::Refused(Refusal::NoAppLoop, None)).await;
    }
    let (mut socket, peer) = blocking(move || {
        let peer = super::inspect::Peer::read(&socket);
        (socket, peer)
    })
    .await?;
    let peer = match peer {
        Ok(peer) => peer,
        Err(reason) => return send(&mut socket, &Screen::Refused(reason, None)).await,
    };
    run_session(socket, agent, ledger, peer, SystemClock).await
}

async fn run_session<P: PeerChecks, H: History, C: Clock>(
    mut socket: UnixStream,
    agent: Agent,
    history: H,
    peer: P,
    clock: C,
) -> io::Result<()> {
    let nonce = rand::random::<[u8; 32]>();
    send(&mut socket, &Screen::Challenge(nonce)).await?;
    let answer =
        tokio::time::timeout(Duration::from_secs(2), wire::read_command(&mut socket)).await??;
    if !matches!(answer, Command::Answer(reply) if reply == nonce) || !peer.same_peer(&socket) {
        return Err(io::Error::other("Ledger viewer challenge failed"));
    }
    let allow_tmux = tokio::time::timeout(
        Duration::from_secs(2),
        blocking({
            let history = history.clone();
            move || history.ledger().claims_tmux_allowed()
        }),
    )
    .await??;
    let Some(admission) = admit_terminal(&mut socket, &peer, allow_tmux).await? else {
        return Ok(());
    };
    let viewer = match agent.gate.connect_viewer(ViewerKind::Terminal) {
        Ok(viewer) => viewer,
        Err(kind) => {
            let refusal = match kind {
                ViewerKind::Terminal => Refusal::OtherViewer,
                ViewerKind::Window => Refusal::OpenInWindow,
            };
            return send(&mut socket, &Screen::Refused(refusal, admission.attempt)).await;
        }
    };
    let viewer = Arc::new(viewer);
    let reader_viewer = viewer.clone();
    let (reader, writer) = socket.into_split();
    let (focus_reports, focused) = watch::channel(admission.focused);
    let mut session = Session::new(
        Socket {
            peer,
            writer,
            focused,
        },
        history,
        clock,
        agent,
        viewer.clone(),
        allow_tmux,
        admission.reporting,
    );
    let (commands, mut inbox) = mpsc::channel(4);
    let read = tokio::spawn(async move {
        let mut reader = reader;
        let mut reporting = admission.reporting;
        while let Ok(command) = wire::read_command(&mut reader).await {
            match command {
                Command::FocusProbe {
                    version: wire::VERSION,
                    focused: value,
                    result,
                } => {
                    if reporting.is_some() {
                        continue;
                    }
                    reporting = Some(result);
                    focus_reports.send_replace(value);
                }
                Command::Focus(value) => {
                    // Focus is current state, even while the session is busy.
                    if reporting.is_some() {
                        focus_reports
                            .send_if_modified(|current| std::mem::replace(current, value) != value);
                    }
                    continue;
                }
                _ => {}
            }
            if commands.try_send(command).is_err() {
                break;
            }
        }
        reader_viewer.disconnect();
    });
    let launch = admission.attempt.map_or(Launch::Terminal, Launch::Unlock);
    let result = session.run(&mut inbox, launch).await;
    viewer.disconnect();
    read.abort();
    result
}

struct Admission {
    attempt: Option<u64>,
    focused: bool,
    reporting: Option<FocusProbe>,
}

async fn admit_terminal(
    socket: &mut UnixStream,
    peer: &impl PeerChecks,
    allow_tmux: bool,
) -> io::Result<Option<Admission>> {
    let mut admission = Admission {
        attempt: None,
        focused: true,
        reporting: None,
    };
    loop {
        // An active approval can have application focus. An eligible terminal
        // can still show its cover. Focus is required when asking for a touch.
        let Err(reason) = inspect_within_limit(peer.inspect(socket, allow_tmux, false)).await
        else {
            return Ok(Some(admission));
        };
        send(socket, &Screen::Refused(reason, admission.attempt)).await?;
        if reason != Refusal::TerminalCheckTimedOut {
            return Ok(None);
        }
        // Offer retry without taking the viewer slot before verification.
        let deadline = tokio::time::Instant::now() + ADMISSION_RETRY_LIMIT;
        loop {
            let Ok(command) = tokio::time::timeout_at(deadline, wire::read_command(socket)).await
            else {
                return Ok(None);
            };
            match command? {
                Command::FocusProbe {
                    version: wire::VERSION,
                    focused,
                    result,
                } => {
                    if admission.reporting.is_none() {
                        admission.reporting = Some(result);
                        admission.focused = focused;
                    }
                }
                Command::FocusProbe { .. } => {
                    return Err(io::Error::other("Ledger versions differ"));
                }
                Command::Focus(focused) if admission.reporting.is_some() => {
                    admission.focused = focused;
                }
                Command::Request(Request::Unlock(Attempt(attempt))) => {
                    if !matches!(
                        admission.reporting,
                        Some(FocusProbe::Enabled | FocusProbe::Unanswered)
                    ) {
                        send(
                            socket,
                            &Screen::Refused(Refusal::NoFocusReports, Some(attempt)),
                        )
                        .await?;
                        return Ok(None);
                    }
                    admission.attempt = Some(attempt);
                    break;
                }
                _ => {}
            }
        }
    }
}

async fn send(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    screen: &Screen,
) -> io::Result<()> {
    tokio::time::timeout(WRITE_LIMIT, wire::write_screen(writer, screen)).await?
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
