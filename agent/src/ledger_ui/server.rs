//! Agent-side Ledger sessions. A blocked viewer never writes from the approval
//! path. One task owns the viewer and a bounded blocking job owns each key call.
use std::{
    io,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::AsyncWriteExt as _,
    net::{UnixListener, UnixStream, unix::OwnedWriteHalf},
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
};
use tracing::warn;

use crate::{
    ledger::{Fault, Ledger, UnlockCanceller, UnlockError, UnlockedLedger},
    ledger_gate::{Gate, Phase, TOUCH_GRACE, UNLOCK_LIMIT, Viewer},
    ledger_terminal::{Attempt, IDLE_LIMIT, Request},
    ledger_view::{Change, Refusal, Settings},
    prompt_lock,
};

use super::{
    inspect::{Peer, Terminal},
    snapshot::Snapshot,
    wire::{self, Command, Screen},
};

const WRITE_LIMIT: Duration = Duration::from_millis(200);
const FOCUS_GRACE: Duration = Duration::from_secs(1);
const GATE_TICK: Duration = Duration::from_millis(100);
const TERMINAL_TICK: Duration = Duration::from_secs(1);
const DISK_LIMIT: Duration = Duration::from_secs(3);
static LEDGER_WORKERS: Semaphore = Semaphore::const_new(4);

pub async fn serve(
    listener: UnixListener,
    gate: Arc<Gate>,
    ledger: Option<Ledger>,
    identity_path: PathBuf,
    fingerprint: String,
) {
    let connections = Arc::new(Semaphore::new(2));
    while let Ok((socket, _)) = listener.accept().await {
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let gate = gate.clone();
        let ledger = ledger.clone();
        let identity_path = identity_path.clone();
        let fingerprint = fingerprint.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = connect(socket, gate, ledger, identity_path, fingerprint).await;
        });
    }
    warn!(kind = "accept", "Ledger socket stopped");
}

async fn connect(
    mut socket: UnixStream,
    gate: Arc<Gate>,
    ledger: Option<Ledger>,
    identity_path: PathBuf,
    fingerprint: String,
) -> io::Result<()> {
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
    let (mut socket, peer) = blocking(move || {
        let peer = Peer::read(&socket);
        (socket, peer)
    })
    .await?;
    let peer = match peer {
        Ok(peer) => peer,
        Err(reason) => return send(&mut socket, &Screen::Refused(reason, None)).await,
    };
    let allow_tmux = tokio::time::timeout(
        Duration::from_secs(2),
        blocking({
            let ledger = ledger.clone();
            move || ledger.claims_tmux_allowed()
        }),
    )
    .await??;
    // An active approval can have application focus. An eligible terminal
    // can still show its cover. Focus is required when asking for a touch.
    if let Err(reason) = peer.inspect(&socket, allow_tmux).await {
        return send(&mut socket, &Screen::Refused(reason, None)).await;
    }
    let Some(viewer) = gate.connect() else {
        return send(&mut socket, &Screen::Refused(Refusal::OtherViewer, None)).await;
    };
    let viewer = Arc::new(viewer);
    let reader_viewer = viewer.clone();
    let (reader, writer) = socket.into_split();
    let mut session = Session {
        viewer,
        gate,
        ledger,
        identity_path,
        fingerprint,
        peer,
        writer,
        allow_tmux,
        focus_protocol: false,
        unreadable: false,
        running: None,
        reading: None,
        seen: None,
        last_input: Instant::now(),
    };
    let (commands, mut inbox) = mpsc::channel(4);
    let read = tokio::spawn(async move {
        let mut reader = reader;
        while let Ok(command) = wire::read_command(&mut reader).await {
            if commands.try_send(command).is_err() {
                break;
            }
        }
        reader_viewer.disconnect();
    });
    let result = session.run(&mut inbox).await;
    session.viewer.disconnect();
    read.abort();
    result
}

async fn send(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    screen: &Screen,
) -> io::Result<()> {
    tokio::time::timeout(WRITE_LIMIT, wire::write_screen(writer, screen)).await?
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
    // Ledger work must not fill Tokio's blocking pool, which also runs
    // native signing. A timed-out worker keeps its slot until it returns.
    let slot = LEDGER_WORKERS
        .try_acquire()
        .map_err(|_| io::Error::other("Ledger is busy"))?;
    let (done, result) = oneshot::channel();
    std::thread::Builder::new()
        .name("ledger operation".into())
        .spawn(move || {
            let _slot = slot;
            let _ = done.send(work());
        })?;
    result
        .await
        .map_err(|_| io::Error::other("Ledger operation stopped"))
}

struct Unlock {
    id: u64,
    display: u64,
    until: Instant,
    cancel: Option<UnlockCanceller>,
    result: JoinHandle<Option<Result<UnlockedLedger, UnlockError>>>,
}

impl Unlock {
    fn cancel(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            // Invalidation must be able to enter while the unlock itself
            // is stuck. It never shares the approval work pool.
            let _ = std::thread::Builder::new()
                .name("ledger cancellation".into())
                .spawn(move || cancel.cancel());
        }
    }
}

impl Drop for Unlock {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct Reading {
    id: u64,
    display: u64,
    key: Arc<UnlockedLedger>,
    focus_until: Instant,
    inspect_at: Instant,
    needs_view: bool,
    refresh_at: Option<i64>,
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.key.revoke();
    }
}

struct Session {
    viewer: Arc<Viewer>,
    gate: Arc<Gate>,
    ledger: Ledger,
    identity_path: PathBuf,
    fingerprint: String,
    peer: Peer,
    writer: OwnedWriteHalf,
    allow_tmux: bool,
    focus_protocol: bool,
    unreadable: bool,
    running: Option<Unlock>,
    reading: Option<Reading>,
    seen: Option<Phase>,
    last_input: Instant,
}

impl Session {
    async fn run(&mut self, inbox: &mut mpsc::Receiver<Command>) -> io::Result<()> {
        let mut tick = tokio::time::interval(GATE_TICK);
        self.sync().await?;
        loop {
            tokio::select! {
                biased;
                command = inbox.recv() => match command {
                    Some(command) => self.command(command).await?,
                    None => return Ok(()),
                },
                () = self.gate.changed() => {},
                _ = tick.tick() => {},
            }
            self.sync().await?;
            self.refresh().await?;
        }
    }

    async fn send(&mut self, screen: Screen) -> io::Result<()> {
        send(&mut self.writer, &screen).await
    }

    async fn sync(&mut self) -> io::Result<()> {
        if let Some(unlock) = &mut self.running {
            let phase = self.viewer.phase();
            if unlock.result.is_finished() {
                let mut unlock = self.running.take().expect("unlock finished");
                let result = (&mut unlock.result)
                    .await
                    .map_err(|_| io::Error::other("Ledger unlock stopped"))?;
                unlock.cancel = None;
                if let Some(result) = result {
                    match result {
                        Ok(key) if self.viewer.phase() == Phase::Unlocked(unlock.id) => {
                            self.reading = Some(Reading {
                                id: unlock.id,
                                display: unlock.display,
                                key: Arc::new(key),
                                focus_until: Instant::now() + FOCUS_GRACE,
                                inspect_at: Instant::now(),
                                needs_view: true,
                                refresh_at: None,
                            });
                            self.last_input = Instant::now();
                        }
                        Err(error) if self.viewer.phase() == Phase::Idle => {
                            self.refuse(error, Some(unlock.display)).await?;
                        }
                        _ => {}
                    }
                }
            } else if phase == Phase::Unlocking(unlock.id) && Instant::now() >= unlock.until {
                let display = unlock.display;
                self.viewer.lock();
                unlock.cancel();
                self.seen = Some(Phase::Idle);
                self.send(Screen::Refused(Refusal::TimedOut, Some(display)))
                    .await?;
            } else if phase != Phase::Unlocking(unlock.id) && phase != Phase::Unlocked(unlock.id) {
                unlock.cancel();
            }
        }
        let phase = self.viewer.phase();
        if let Some(reading) = &self.reading
            && phase != Phase::Unlocked(reading.id)
        {
            self.reading = None;
        }
        if self.seen != Some(phase) {
            self.seen = Some(phase);
            match phase {
                Phase::Idle if self.unreadable => self.send(Screen::Unreadable(None)).await?,
                Phase::Idle => self.send(Screen::Locked).await?,
                Phase::Handoff => self.send(Screen::Handoff).await?,
                Phase::ApprovalWaiting => self.send(Screen::Waiting).await?,
                Phase::Unlocking(_) | Phase::Unlocked(_) => {}
            }
        }
        Ok(())
    }

    async fn command(&mut self, command: Command) -> io::Result<()> {
        match command {
            Command::FocusReporting(wire::VERSION) => self.focus_protocol = true,
            Command::FocusReporting(_) => return Err(io::Error::other("Ledger versions differ")),
            Command::Active => self.last_input = Instant::now(),
            Command::Request(Request::Unlock(attempt)) => self.unlock(attempt).await?,
            Command::Request(Request::Review) => {
                if self.viewer.phase() == Phase::Handoff
                    && self
                        .valid_terminal()
                        .await
                        .is_ok_and(|terminal| terminal.focused)
                {
                    self.viewer.review();
                }
            }
            Command::Request(Request::Lock(_) | Request::Skip | Request::CancelUnlock) => {
                self.lock();
            }
            Command::Request(Request::ResetHistory) if self.unreadable => self.reset().await?,
            Command::Request(request @ (Request::DeleteHistory | Request::Change(_))) => {
                self.settings(request).await?;
            }
            Command::Request(Request::ResetHistory) => {}
        }
        Ok(())
    }

    fn lock(&mut self) {
        self.reading = None;
        self.viewer.lock();
    }

    async fn valid_terminal(&self) -> Result<Terminal, Refusal> {
        if !self.focus_protocol {
            return Err(Refusal::NoFocusReports);
        }
        if !self.peer.awake() {
            return Err(Refusal::NotLocalTerminal);
        }
        self.peer
            .inspect(self.writer.as_ref(), self.allow_tmux)
            .await
    }

    async fn unlock(&mut self, Attempt(display): Attempt) -> io::Result<()> {
        if self.running.is_some() || self.unreadable {
            return self.sync().await;
        }
        self.peer.record_wake();
        let Some(epoch) = self.viewer.may_prepare() else {
            return self.sync().await;
        };
        let terminal = self.valid_terminal().await;
        if !terminal.is_ok_and(|terminal| terminal.focused) {
            let reason =
                terminal.map_or_else(std::convert::identity, |_| Refusal::NotLocalTerminal);
            return self.send(Screen::Refused(reason, Some(display))).await;
        }
        let prepared = tokio::time::timeout(
            Duration::from_secs(2),
            blocking({
                let ledger = self.ledger.clone();
                let identity_path = self.identity_path.clone();
                move || {
                    let Some(lock) =
                        prompt_lock::try_lock(&identity_path).map_err(|_| Refusal::Unavailable)?
                    else {
                        return Err(Refusal::OtherPrompt);
                    };
                    Ok((lock, ledger.prepare()))
                }
            }),
        )
        .await??;
        let (lock, prepared) = match prepared {
            Ok(prepared) => prepared,
            Err(reason) => return self.send(Screen::Refused(reason, Some(display))).await,
        };
        if let Err(error) = prepared {
            return self.refuse(error, Some(display)).await;
        }
        // Recheck after touching the disk, before reserving a biometric prompt.
        let terminal = self.valid_terminal().await;
        if !terminal.is_ok_and(|terminal| terminal.focused) {
            let reason =
                terminal.map_or_else(std::convert::identity, |_| Refusal::NotLocalTerminal);
            return self.send(Screen::Refused(reason, Some(display))).await;
        }
        let Some(id) = self.viewer.begin_unlock(epoch) else {
            self.sync().await?;
            if self.viewer.phase() == Phase::Idle {
                self.send(Screen::Refused(Refusal::Cancelled, Some(display)))
                    .await?;
            }
            return Ok(());
        };
        let cancel = UnlockCanceller::default();
        let result = tokio::spawn({
            let ledger = self.ledger.clone();
            let gate = self.gate.clone();
            let cancel = cancel.clone();
            async move {
                let outcome = blocking(move || {
                    let result = ledger.unlock_prepared("unlock Ledger history", &cancel);
                    (result, lock)
                })
                .await;
                let result = match outcome {
                    Ok((result, lock)) => {
                        // Keep out other prompting processes through the same
                        // grace window used for the in-process signing gate.
                        tokio::spawn(async move {
                            tokio::time::sleep(TOUCH_GRACE).await;
                            drop(lock);
                        });
                        result
                    }
                    Err(_) => Err(UnlockError::Denied),
                };
                gate.finish_unlock(id, result.is_ok()).then_some(result)
            }
        });
        self.running = Some(Unlock {
            id,
            display,
            until: Instant::now() + UNLOCK_LIMIT,
            cancel: Some(cancel),
            result,
        });
        self.seen = Some(Phase::Unlocking(id));
        self.send(Screen::Unlocking(display)).await
    }

    async fn refuse(&mut self, error: UnlockError, display: Option<u64>) -> io::Result<()> {
        self.seen = Some(Phase::Idle);
        let screen = match error {
            UnlockError::Unusable => {
                self.unreadable = true;
                Screen::Unreadable(display)
            }
            UnlockError::Cancelled => Screen::Refused(Refusal::Cancelled, display),
            UnlockError::NotInteractive | UnlockError::Fault(Fault::KeyUnsupported) => {
                Screen::Refused(Refusal::TouchIdUnavailable, display)
            }
            UnlockError::Fault(_) => Screen::Refused(Refusal::Unavailable, display),
            UnlockError::Denied | UnlockError::Unknown { .. } => {
                Screen::Refused(Refusal::Failed, display)
            }
        };
        self.send(screen).await
    }

    async fn refresh(&mut self) -> io::Result<()> {
        let now = Instant::now();
        if (self.running.is_some() || self.reading.is_some())
            && (!self.peer.awake() || !self.peer.session_available(self.writer.as_ref()))
        {
            // A biometric sheet can take application focus, but that does
            // not excuse a locked screen, sleep or a console-user change.
            self.lock();
            self.peer.record_wake();
            return self.sync().await;
        }
        let Some(reading) = &self.reading else {
            return Ok(());
        };
        if now.duration_since(self.last_input) >= IDLE_LIMIT {
            self.lock();
            return self.sync().await;
        }
        let due = reading
            .refresh_at
            .is_some_and(|at| crate::ledger_ui::unix_now() >= at);
        if now < reading.inspect_at && !reading.needs_view && !due {
            return Ok(());
        }
        let terminal = self.valid_terminal().await;
        let Some(reading) = &mut self.reading else {
            return Ok(());
        };
        let terminal = match terminal {
            Ok(terminal)
                if !terminal.focused && reading.needs_view && now < reading.focus_until =>
            {
                return Ok(());
            }
            Ok(terminal) if terminal.focused => terminal,
            _ => {
                self.lock();
                return self.sync().await;
            }
        };
        reading.inspect_at = now + TERMINAL_TICK;
        if !reading.needs_view && !due {
            return Ok(());
        }
        self.refresh_snapshot(terminal).await
    }

    async fn refresh_snapshot(&mut self, terminal: Terminal) -> io::Result<()> {
        let Some(reading) = &self.reading else {
            return Ok(());
        };
        let id = reading.id;
        let display = reading.display;
        let read = blocking({
            let key = reading.key.clone();
            let ledger = self.ledger.clone();
            let fingerprint = self.fingerprint.clone();
            move || snapshot(&key, &ledger, fingerprint, terminal.tmux)
        });
        let snapshot = tokio::select! {
            biased;
            () = self.gate.until_covered(id) => return self.sync().await,
            () = self.until_terminal_changes(terminal.tmux) => {
                self.lock();
                return self.sync().await;
            },
            result = tokio::time::timeout(DISK_LIMIT, read) => result??,
        };
        if self.viewer.phase() != Phase::Unlocked(id) {
            return self.sync().await;
        }
        let Some(snapshot) = snapshot else {
            self.lock();
            self.seen = Some(Phase::Idle);
            let refusal = if terminal.tmux {
                Refusal::TmuxNotAllowed
            } else {
                Refusal::Unavailable
            };
            return self.send(Screen::Refused(refusal, None)).await;
        };
        if !self
            .valid_terminal()
            .await
            .is_ok_and(|check| check.focused && check.tmux == terminal.tmux)
        {
            self.lock();
            return self.sync().await;
        }
        let reading = self.reading.as_mut().expect("reading still active");
        reading.needs_view = false;
        reading.refresh_at = snapshot
            .entries
            .iter()
            .map(|entry| {
                entry
                    .receipt
                    .at
                    .saturating_add(i64::from(snapshot.settings.retention_days) * 86_400)
            })
            .min();
        let Ok(frame) = wire::encode(
            &Screen::Unlocked(display, Box::new(snapshot)),
            wire::VIEW_LIMIT,
        ) else {
            self.lock();
            self.seen = Some(Phase::Idle);
            return self.send(Screen::Refused(Refusal::Unavailable, None)).await;
        };
        // If approval arrived while the frame was encoded, no private bytes
        // go out. A write interrupted midway closes the session and the
        // viewer discards the incomplete frame.
        tokio::select! {
            biased;
            () = self.gate.until_covered(id) => Err(io::Error::other("Ledger locked during transfer")),
            result = tokio::time::timeout(WRITE_LIMIT, self.writer.write_all(&frame)) => result?,
        }
    }

    async fn until_terminal_changes(&self, tmux: bool) {
        loop {
            tokio::time::sleep(TERMINAL_TICK).await;
            if !self
                .valid_terminal()
                .await
                .is_ok_and(|terminal| terminal.focused && terminal.tmux == tmux)
            {
                return;
            }
        }
    }

    async fn settings(&mut self, request: Request) -> io::Result<()> {
        let Some(reading) = &self.reading else {
            return Ok(());
        };
        let id = reading.id;
        if self.viewer.phase() != Phase::Unlocked(id) {
            return self.sync().await;
        }
        let terminal = self.valid_terminal().await;
        let Ok(terminal) = terminal else {
            return Ok(());
        };
        if !terminal.focused
            || (terminal.tmux && matches!(request, Request::Change(Change::AllowTmux(_))))
        {
            return Ok(());
        }
        let key = self
            .reading
            .as_ref()
            .expect("reading still active")
            .key
            .clone();
        let disabling = matches!(request, Request::Change(Change::Recording(false)));
        if disabling {
            self.lock();
            self.sync().await?;
        }
        let apply = blocking({
            let ledger = self.ledger.clone();
            let gate = self.gate.clone();
            move || {
                if disabling {
                    return ledger.stop_recording();
                }
                if !gate.is_unlocked(id) {
                    return Ok(());
                }
                match request {
                    Request::DeleteHistory => key.delete_history(),
                    Request::Change(Change::Recording(value)) => key.set_recording(value),
                    Request::Change(Change::RetentionDays(days)) => key.set_retention_days(days),
                    Request::Change(Change::CaptureCommands(value)) => {
                        key.set_capture_commands(value)
                    }
                    Request::Change(Change::AllowTmux(value)) => key.set_allow_tmux(value),
                    _ => Ok(()),
                }
            }
        });

        let apply = tokio::time::timeout(DISK_LIMIT, apply);
        let result = if disabling {
            apply.await??
        } else {
            tokio::select! {
                biased;
                () = self.gate.until_covered(id) => return self.sync().await,
                () = self.until_terminal_changes(terminal.tmux) => {
                    self.lock();
                    return self.sync().await;
                },
                result = apply => result??,
            }
        };
        if let Err(fault) = result {
            warn!(kind = fault.kind(), "Ledger settings could not be changed");
            self.lock();
            self.seen = Some(Phase::Idle);
            return self.send(Screen::Refused(Refusal::Unavailable, None)).await;
        }
        if let Request::Change(Change::AllowTmux(value)) = request {
            self.allow_tmux = value;
        }
        if let Some(reading) = &mut self.reading {
            reading.needs_view = true;
        }
        Ok(())
    }

    async fn reset(&mut self) -> io::Result<()> {
        if self.viewer.phase() == Phase::Idle
            && self
                .valid_terminal()
                .await
                .is_ok_and(|terminal| terminal.focused && !terminal.tmux)
        {
            let result = blocking({
                let ledger = self.ledger.clone();
                move || ledger.reset()
            })
            .await?;
            match result {
                Ok(()) => {
                    self.allow_tmux = false;
                    self.unreadable = false;
                    self.send(Screen::Locked).await?;
                }
                Err(fault) => self.refuse(fault.into(), None).await?,
            }
        }
        Ok(())
    }
}

fn snapshot(
    key: &UnlockedLedger,
    ledger: &Ledger,
    fingerprint: String,
    tmux: bool,
) -> Option<Snapshot> {
    let settings = key.settings();
    if tmux && !settings.allow_tmux {
        return None;
    }
    let status = ledger.status();
    let activity = key.activity_with_limit(wire::VIEW_LIMIT).ok()?;
    Some(Snapshot {
        fingerprint,
        entries: activity.entries,
        settings: Settings {
            recording: settings.recording,
            retention_days: settings
                .retention_days
                .unwrap_or(crate::ledger::MAX_RETENTION_DAYS),
            capture_commands: settings.capture_commands,
            allow_tmux: settings.allow_tmux,
        },
        dropped: status.dropped,
        unreadable: activity.unreadable as u64,
        dated_ahead: activity.dated_ahead as u64,
        deletion_paused: status.deletion_paused,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    #[tokio::test]
    async fn a_software_agent_refuses_before_terminal_inspection() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let gate = Arc::new(Gate::default());
        connect(server, gate.clone(), None, PathBuf::new(), String::new())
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
        assert!(
            gate.connect().is_some(),
            "a refusal did not reserve the viewer"
        );
    }
}
