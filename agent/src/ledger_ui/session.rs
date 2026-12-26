//! Unlock, receipt lifetime, and settings shared by both Ledger viewers.
use std::{
    fs::File,
    io,
    path::PathBuf,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use tokio::{
    sync::{Semaphore, SemaphorePermit, oneshot},
    task::JoinHandle,
    time::Instant,
};
use tracing::warn;

use super::{
    snapshot::Snapshot,
    wire::{self, Command, Screen},
};
use crate::{
    ledger::{Fault, Ledger, PreparedUnlock, UnlockCanceller, UnlockError, UnlockedLedger},
    ledger_gate::{Gate, Phase, Sheet, TOUCH_GRACE, UNLOCK_LIMIT, Viewer},
    ledger_terminal::{Attempt, FocusProbe, IDLE_LIMIT, LockReason, Request},
    ledger_view::{Change, Refusal, Settings},
    prompt_lock,
};

const FOCUS_GRACE: Duration = Duration::from_secs(1);
const GATE_TICK: Duration = Duration::from_millis(100);
const TERMINAL_TICK: Duration = Duration::from_secs(1);
const DISK_LIMIT: Duration = Duration::from_secs(3);
static LEDGER_WORKERS: Semaphore = Semaphore::const_new(4);

#[derive(Clone, Copy)]
pub(super) struct Terminal {
    pub tmux: bool,
    pub focused: bool,
    /// The agent verified Apple Terminal or tmux's own focus settings.
    pub verified_fallback: bool,
}

pub(super) trait Frontend: Send + Sync {
    fn awake(&self) -> bool;
    fn record_wake(&mut self);
    fn session_available(&self) -> bool;
    fn inspect(
        &self,
        allow_tmux: bool,
        verify_fallback: bool,
    ) -> impl Future<Output = Result<Terminal, Refusal>> + Send + 'static;
    fn reported_focus(&self) -> bool {
        true
    }
    fn handoff_input_focused(&self) -> bool {
        self.reported_focus()
    }
    fn focus_changed(&mut self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }
    fn unfocused_reason(&self) -> Refusal {
        Refusal::NotLocalTerminal
    }
    fn unlock_screen(&mut self, attempt: u64) -> impl Future<Output = io::Result<bool>> + Send {
        async move { self.send(Screen::Unlocking(attempt)).await.map(|()| true) }
    }
    fn send(&mut self, screen: Screen) -> impl Future<Output = io::Result<()>> + Send;
    fn send_private(
        &mut self,
        screen: Screen,
        gate: &Arc<Gate>,
        attempt: u64,
    ) -> impl Future<Output = io::Result<bool>> + Send;
    fn opened(&self) {}
    fn native_ledger_window(&self) -> bool {
        false
    }
    /// The system's touch sheet is gone and there is something to read.
    /// `touched` means the viewer has just unlocked with it.
    fn sheet_ended(&self, _touched: bool) {}
}

pub(super) trait History: Clone + Send + Sync + 'static {
    fn prepare_for_viewer(&self) -> Result<PreparedUnlock, UnlockError>;
    fn ledger(&self) -> &Ledger;
}

impl History for Ledger {
    fn prepare_for_viewer(&self) -> Result<PreparedUnlock, UnlockError> {
        self.prepare_unlock()
    }
    fn ledger(&self) -> &Ledger {
        self
    }
}

pub(super) trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    fn unix(&self) -> i64;
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(super) struct SystemClock;

#[cfg(target_os = "macos")]
impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn unix(&self) -> i64 {
        super::unix_now()
    }
}

#[derive(Clone)]
pub struct Agent {
    pub gate: Arc<Gate>,
    identity_path: PathBuf,
    fingerprint: String,
    prompt: Arc<PromptReservation>,
}

impl Agent {
    pub fn new(gate: Arc<Gate>, identity_path: PathBuf, fingerprint: String) -> Self {
        Self {
            gate,
            identity_path,
            fingerprint,
            prompt: Arc::default(),
        }
    }
}

pub(super) enum Launch {
    Terminal,
    Open,
    Unlock(u64),
}

pub(super) trait Inbox: Send {
    fn recv(&mut self) -> impl Future<Output = Option<Command>> + Send;
}

impl Inbox for tokio::sync::mpsc::Receiver<Command> {
    fn recv(&mut self) -> impl Future<Output = Option<Command>> + Send {
        Self::recv(self)
    }
}

impl Inbox for tokio::sync::mpsc::UnboundedReceiver<Command> {
    fn recv(&mut self) -> impl Future<Output = Option<Command>> + Send {
        Self::recv(self)
    }
}

type PromptGuard = Arc<nix::fcntl::Flock<File>>;

#[derive(Default)]
pub(super) struct PromptReservation(Mutex<Weak<nix::fcntl::Flock<File>>>);

impl PromptReservation {
    fn acquire(&self, path: &std::path::Path) -> io::Result<Option<PromptGuard>> {
        let mut cached = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(held) = cached.upgrade() {
            return Ok(Some(held));
        }
        let Some(lock) = prompt_lock::try_lock(path)? else {
            return Ok(None);
        };
        let lock = Arc::new(lock);
        *cached = Arc::downgrade(&lock);
        Ok(Some(lock))
    }
}

pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    let slot = LEDGER_WORKERS
        .try_acquire()
        .map_err(|_| io::Error::other("Ledger is busy"))?;
    blocking_with_slot(slot, work).await
}

pub(super) async fn blocking_with_slot<T: Send + 'static>(
    slot: SemaphorePermit<'static>,
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    // Ledger work must not fill Tokio's blocking pool, which also runs
    // native signing. A timed-out worker keeps its slot until it returns.
    let (done, result) = oneshot::channel();
    std::thread::Builder::new()
        .name("ledger operation".into())
        .spawn(move || {
            let value = work();
            drop(slot);
            let _ = done.send(value);
        })?;
    result
        .await
        .map_err(|_| io::Error::other("Ledger operation stopped"))
}

type UnlockJob = JoinHandle<(Option<Result<UnlockedLedger, UnlockError>>, bool)>;

pub(super) fn start_key_call(
    gate: &Arc<Gate>,
    id: u64,
    prepared: PreparedUnlock,
    lock: PromptGuard,
    window: bool,
) -> (UnlockCanceller, UnlockJob) {
    let cancel = UnlockCanceller::for_window(window);
    let result = tokio::spawn({
        let gate = gate.clone();
        let cancel = cancel.clone();
        async move {
            let handle = tokio::runtime::Handle::current();
            let completed = gate.clone();
            match blocking(move || {
                if !completed.can_touch(id) {
                    let result = completed
                        .finish_unlock(id, false, Sheet::NotShown)
                        .then_some(Err(UnlockError::Cancelled));
                    return (result, false);
                }
                let mut accepted = false;
                let mut system_sheet = false;
                let result = prepared.open("unlock Ledger history", &cancel, |success, touched| {
                    let (sheet, used_system_sheet) = cancel.prompt_outcome(touched);
                    system_sheet = used_system_sheet;
                    accepted = completed.finish_unlock(id, success, sheet);
                    // A finger may be on its way to a sensor that was cancelled,
                    // and `pair` in another process could take that touch.
                    if sheet != Sheet::NotShown {
                        handle.spawn(async move {
                            tokio::time::sleep(TOUCH_GRACE).await;
                            drop(lock);
                        });
                    }
                    accepted
                });
                (accepted.then_some(result), system_sheet)
            })
            .await
            {
                Ok(result) => result,
                Err(_) => (
                    gate.finish_unlock(id, false, Sheet::NotShown)
                        .then_some(Err(UnlockError::Denied)),
                    false,
                ),
            }
        }
    });
    (cancel, result)
}

struct Unlock {
    id: u64,
    display: u64,
    until: Instant,
    cancel: Option<UnlockCanceller>,
    result: UnlockJob,
}

impl Unlock {
    fn cancel(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            // Invalidation must be able to enter while the unlock itself
            // is stuck. It never shares the approval work pool.
            cancel_with(&cancel, |worker| {
                std::thread::Builder::new()
                    .name("ledger cancellation".into())
                    .spawn(move || worker.cancel())
                    .map(|_| ())
            });
        }
    }
}

pub(super) fn cancel_with(
    cancel: &UnlockCanceller,
    spawn: impl FnOnce(UnlockCanceller) -> io::Result<()>,
) {
    cancel.request_cancellation();
    if spawn(cancel.clone()).is_err() {
        cancel.cancel();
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

struct HandoffInspection {
    since: Instant,
    checked_at: Option<Instant>,
    worker: Option<JoinHandle<Result<Terminal, Refusal>>>,
    action: Option<(u64, bool)>,
}

impl HandoffInspection {
    fn new(now: Instant) -> Self {
        Self {
            since: now,
            checked_at: None,
            worker: None,
            action: None,
        }
    }
}

impl Drop for HandoffInspection {
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.abort();
        }
    }
}

pub(super) struct Session<F, H, C> {
    viewer: Arc<Viewer>,
    gate: Arc<Gate>,
    history: H,
    prompt: Arc<PromptReservation>,
    clock: C,
    identity_path: PathBuf,
    fingerprint: String,
    frontend: F,
    allow_tmux: bool,
    focus_probe: Option<FocusProbe>,
    unreadable: bool,
    running: Option<Unlock>,
    reading: Option<Reading>,
    seen: Option<Phase>,
    handoff: Option<HandoffInspection>,
    verified_focus_at: Option<Instant>,
    last_input: Instant,
}

impl<F: Frontend, H: History, C: Clock> Session<F, H, C> {
    pub(super) fn new(
        frontend: F,
        history: H,
        clock: C,
        agent: Agent,
        viewer: Arc<Viewer>,
        allow_tmux: bool,
        focus_probe: Option<FocusProbe>,
    ) -> Self {
        let last_input = clock.now();
        Self {
            viewer,
            gate: agent.gate,
            history,
            identity_path: agent.identity_path,
            fingerprint: agent.fingerprint,
            prompt: agent.prompt,
            clock,
            frontend,
            allow_tmux,
            focus_probe,
            unreadable: false,
            running: None,
            reading: None,
            seen: None,
            handoff: None,
            verified_focus_at: None,
            last_input,
        }
    }

    pub(super) async fn run(&mut self, inbox: &mut impl Inbox, launch: Launch) -> io::Result<()> {
        let mut tick = tokio::time::interval(GATE_TICK);
        if matches!(launch, Launch::Unlock(_)) && self.viewer.phase() == Phase::Idle {
            self.seen = Some(Phase::Idle);
        }
        self.sync().await?;
        match launch {
            Launch::Terminal => {}
            Launch::Open => self.frontend.opened(),
            Launch::Unlock(number) => self.unlock(Attempt(number)).await?,
        }
        loop {
            tokio::select! {
                biased;
                command = inbox.recv() => match command {
                    Some(command) => self.command(command).await?,
                    None => return Ok(()),
                },
                () = self.gate.changed() => {},
                () = self.frontend.focus_changed() => {},
                _ = tick.tick() => {},
            }
            self.sync().await?;
            self.refresh().await?;
        }
    }

    async fn send(&mut self, screen: Screen) -> io::Result<()> {
        self.frontend.send(screen).await
    }

    async fn sync(&mut self) -> io::Result<()> {
        if let Some(unlock) = &mut self.running {
            if matches!(self.viewer.phase(), Phase::Unlocking(id) | Phase::Unlocked(id) if id == unlock.id)
                && !self.frontend.reported_focus()
                && unlock
                    .cancel
                    .as_ref()
                    .is_some_and(UnlockCanceller::embedded_terminal)
            {
                self.viewer.away();
                self.viewer.lock();
                unlock.cancel();
            }
            let phase = self.viewer.phase();
            if unlock.result.is_finished() {
                let mut unlock = self.running.take().expect("unlock finished");
                let (result, system_sheet) = (&mut unlock.result)
                    .await
                    .map_err(|_| io::Error::other("Ledger unlock stopped"))?;
                unlock.cancel = None;
                // macOS may give the keyboard to another app when its sheet
                // closes. A sheet the viewer dismissed needs no answer.
                if system_sheet {
                    match (&result, self.viewer.phase()) {
                        (Some(Ok(_)), Phase::Unlocked(id)) if id == unlock.id => {
                            self.frontend.sheet_ended(true);
                        }
                        (_, Phase::Handoff(..)) => self.frontend.sheet_ended(false),
                        (Some(Err(error)), Phase::Idle)
                            if !matches!(error, UnlockError::Cancelled) =>
                        {
                            self.frontend.sheet_ended(false);
                        }
                        _ => {}
                    }
                }
                if let Some(result) = result {
                    match result {
                        Ok(key) if self.viewer.phase() == Phase::Unlocked(unlock.id) => {
                            self.reading = Some(Reading {
                                id: unlock.id,
                                display: unlock.display,
                                key: Arc::new(key),
                                focus_until: self.clock.now() + FOCUS_GRACE,
                                inspect_at: self.clock.now(),
                                needs_view: true,
                                refresh_at: None,
                            });
                            self.last_input = self.clock.now();
                        }
                        Err(error) if self.viewer.phase() == Phase::Idle => {
                            self.refuse(error, Some(unlock.display)).await?;
                        }
                        _ => {}
                    }
                }
            } else if phase == Phase::Unlocking(unlock.id) && self.clock.now() >= unlock.until {
                let display = unlock.display;
                self.viewer.timeout_unlock(unlock.id);
                unlock.cancel();
                self.seen = Some(Phase::Idle);
                self.send(Screen::Refused(Refusal::TimedOut, Some(display)))
                    .await?;
            } else if phase != Phase::Unlocking(unlock.id) && phase != Phase::Unlocked(unlock.id) {
                unlock.cancel();
            }
        }
        let phase = self.viewer.phase();
        if !matches!(phase, Phase::Handoff(..)) {
            self.handoff = None;
        }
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
                Phase::Handoff(token, count) => {
                    self.handoff
                        .get_or_insert_with(|| HandoffInspection::new(self.clock.now()));
                    self.send(Screen::Handoff(token, count)).await?;
                }
                Phase::ApprovalWaiting => self.send(Screen::Waiting).await?,
                Phase::Unlocking(_) | Phase::Unlocked(_) => {}
            }
        }
        Ok(())
    }

    async fn command(&mut self, command: Command) -> io::Result<()> {
        match command {
            Command::FocusProbe {
                version: wire::VERSION,
                result,
                ..
            } => {
                self.focus_probe.get_or_insert(result);
            }
            Command::FocusProbe { .. } => return Err(io::Error::other("Ledger versions differ")),
            Command::OpenWindow => {
                self.sync().await?;
                self.frontend.opened();
            }
            Command::ApprovalClosed => {
                self.seen = None;
                if let Some(reading) = &mut self.reading {
                    reading.needs_view = true;
                }
            }
            Command::Active => self.last_input = self.clock.now(),
            Command::Request(Request::Unlock(attempt)) => self.unlock(attempt).await?,
            Command::HandoffAction { token, skip } => {
                if matches!(self.seen, Some(Phase::Handoff(shown, _)) if shown == token)
                    && self.frontend.handoff_input_focused()
                {
                    let now = self.clock.now();
                    let handoff = self
                        .handoff
                        .get_or_insert_with(|| HandoffInspection::new(now));
                    // The latest choice wins while the terminal is checked.
                    handoff.action = Some((token, skip));
                }
            }
            Command::Request(Request::Lock(reason)) => {
                let phase = self.viewer.phase();
                if reason == LockReason::FocusLost
                    && matches!(phase, Phase::Handoff(..))
                    && self.handoff.as_ref().is_none_or(|handoff| {
                        self.clock.now().duration_since(handoff.since) < FOCUS_GRACE
                    })
                {
                    return Ok(());
                }
                if matches!(
                    reason,
                    LockReason::Closed | LockReason::Suspended | LockReason::FocusLost
                ) {
                    self.viewer.away();
                }
                self.lock();
                if matches!(
                    self.viewer.phase(),
                    Phase::ApprovalWaiting | Phase::Handoff(..)
                ) {
                    self.seen = None;
                }
            }
            Command::Request(Request::CancelUnlock) => self.lock(),
            Command::Request(Request::ResetHistory) if self.unreadable => self.reset().await?,
            Command::Request(request @ (Request::DeleteHistory | Request::Change(_))) => {
                self.settings(request).await?;
            }
            Command::Answer(_)
            | Command::Focus(_)
            | Command::FocusReporting(_)
            | Command::Request(Request::ResetHistory | Request::Review | Request::Skip) => {}
        }
        Ok(())
    }

    fn lock(&mut self) {
        self.reading = None;
        self.viewer.lock();
    }

    async fn cover_inspection_timeout(&mut self) -> io::Result<()> {
        self.viewer.away();
        self.lock();
        if self.viewer.phase() != Phase::Idle {
            return self.sync().await;
        }
        self.seen = Some(Phase::Idle);
        self.send(Screen::Refused(Refusal::TerminalCheckTimedOut, None))
            .await
    }

    async fn valid_terminal(&self) -> Result<Terminal, Refusal> {
        self.inspection_preconditions()?;
        let mut terminal = verify_terminal(self.inspection(), self.focus_probe).await?;
        terminal.focused &= self.frontend.reported_focus();
        Ok(terminal)
    }

    fn inspection(&self) -> impl Future<Output = Result<Terminal, Refusal>> + Send + 'static {
        self.frontend.inspect(
            self.allow_tmux,
            self.focus_probe == Some(FocusProbe::Unanswered),
        )
    }

    fn inspection_preconditions(&self) -> Result<(), Refusal> {
        if !matches!(
            self.focus_probe,
            Some(FocusProbe::Enabled | FocusProbe::Unanswered)
        ) {
            return Err(Refusal::NoFocusReports);
        }
        if !self.frontend.awake() {
            return Err(self.frontend.unfocused_reason());
        }
        Ok(())
    }

    async fn inspect_unlocked(&self, attempt: u64) -> Option<Result<Terminal, Refusal>> {
        tokio::select! {
            biased;
            () = self.gate.until_covered(attempt) => None,
            terminal = self.valid_terminal() => Some(terminal),
        }
    }

    async fn unlock(&mut self, Attempt(display): Attempt) -> io::Result<()> {
        if self.unreadable {
            return self.send(Screen::Unreadable(Some(display))).await;
        }
        if self
            .running
            .as_ref()
            .is_some_and(|unlock| !unlock.result.is_finished())
        {
            return self
                .send(Screen::Refused(Refusal::Cancelled, Some(display)))
                .await;
        }
        self.sync().await?;
        self.frontend.record_wake();
        self.viewer.present();
        let Some(epoch) = self.viewer.may_prepare() else {
            return self.unlock_blocked(display).await;
        };
        let terminal = self.valid_terminal().await;
        if !terminal.is_ok_and(|terminal| terminal.focused) {
            let reason =
                terminal.map_or_else(std::convert::identity, |_| self.frontend.unfocused_reason());
            return self.send(Screen::Refused(reason, Some(display))).await;
        }
        let prepared = tokio::time::timeout(
            Duration::from_secs(2),
            blocking({
                let history = self.history.clone();
                let prompt = self.prompt.clone();
                let identity_path = self.identity_path.clone();
                move || {
                    let Some(lock) = prompt
                        .acquire(&identity_path)
                        .map_err(|_| Refusal::Unavailable)?
                    else {
                        return Err(Refusal::OtherPrompt);
                    };
                    Ok((lock, history.prepare_for_viewer()))
                }
            }),
        )
        .await;
        let (lock, prepared) = match prepared {
            Ok(Ok(Ok(prepared))) => prepared,
            Ok(Ok(Err(reason))) => return self.send(Screen::Refused(reason, Some(display))).await,
            _ => {
                return self
                    .send(Screen::Refused(Refusal::Unavailable, Some(display)))
                    .await;
            }
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return self.refuse(error, Some(display)).await,
        };
        // Recheck after touching the disk, before reserving a biometric prompt.
        let terminal = self.valid_terminal().await;
        if !terminal.is_ok_and(|terminal| terminal.focused) {
            let reason =
                terminal.map_or_else(std::convert::identity, |_| self.frontend.unfocused_reason());
            return self.send(Screen::Refused(reason, Some(display))).await;
        }
        let Some(id) = self.viewer.begin_unlock(epoch) else {
            return self.unlock_blocked(display).await;
        };
        self.verified_focus_at = Some(self.clock.now());
        let shown = self.frontend.unlock_screen(display).await;
        if !matches!(shown, Ok(true)) {
            self.viewer.lock();
            self.gate.finish_unlock(id, false, Sheet::NotShown);
            self.seen = None;
            return shown.map(|_| ());
        }
        let (cancel, result) = start_key_call(
            &self.gate,
            id,
            prepared,
            lock,
            self.frontend.native_ledger_window(),
        );
        self.running = Some(Unlock {
            id,
            display,
            until: self.clock.now() + UNLOCK_LIMIT,
            cancel: Some(cancel),
            result,
        });
        self.seen = Some(Phase::Unlocking(id));
        Ok(())
    }

    async fn unlock_blocked(&mut self, display: u64) -> io::Result<()> {
        if self.viewer.phase() == Phase::ApprovalWaiting {
            self.seen = Some(Phase::ApprovalWaiting);
            return self.send(Screen::Wake(display)).await;
        }
        self.send(Screen::Refused(Refusal::Cancelled, Some(display)))
            .await?;
        if matches!(self.viewer.phase(), Phase::Handoff(..)) {
            self.seen = None;
            self.sync().await?;
        }
        Ok(())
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
            UnlockError::TouchFailed | UnlockError::Denied | UnlockError::Unknown { .. } => {
                Screen::Refused(Refusal::Failed, display)
            }
        };
        self.send(screen).await
    }

    async fn refresh(&mut self) -> io::Result<()> {
        let now = self.clock.now();
        if (self.running.is_some() || self.reading.is_some())
            && (!self.frontend.awake() || !self.frontend.session_available())
        {
            self.viewer.away();
            // A biometric sheet can take application focus, but that does
            // not excuse a locked screen, sleep or a console-user change.
            self.lock();
            self.frontend.record_wake();
            return self.sync().await;
        }
        if matches!(self.viewer.phase(), Phase::Handoff(..)) {
            self.refresh_handoff(now).await;
            return self.sync().await;
        }
        let Some(reading) = &self.reading else {
            return Ok(());
        };
        if now.duration_since(self.last_input) >= IDLE_LIMIT {
            self.lock();
            return self.sync().await;
        }
        let due = reading.refresh_at.is_some_and(|at| self.clock.unix() >= at);
        if now < reading.inspect_at && !reading.needs_view && !due {
            return Ok(());
        }
        let Some(terminal) = self.inspect_unlocked(reading.id).await else {
            return self.sync().await;
        };
        let Some(reading) = &mut self.reading else {
            return Ok(());
        };
        let terminal = match terminal {
            Ok(terminal)
                if !terminal.focused && reading.needs_view && now < reading.focus_until =>
            {
                return Ok(());
            }
            Ok(terminal) if terminal.focused => {
                self.verified_focus_at = Some(now);
                terminal
            }
            Err(Refusal::TerminalCheckTimedOut) => return self.cover_inspection_timeout().await,
            _ => {
                self.viewer.away();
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

    async fn refresh_handoff(&mut self, now: Instant) {
        let handoff = self
            .handoff
            .get_or_insert_with(|| HandoffInspection::new(now));
        let settled = now.duration_since(handoff.since) >= FOCUS_GRACE;
        // The Ledger touch sheet can take focus during cancellation. Give the
        // terminal a chance to regain it before releasing a waiting approval.
        if !self.frontend.awake()
            || !self.frontend.session_available()
            || (settled && !self.frontend.reported_focus())
        {
            self.viewer.away();
            self.lock();
            self.handoff = None;
            return;
        }
        if handoff.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let worker = handoff.worker.take().expect("inspection completed");
            match worker.await {
                Ok(Ok(terminal)) if terminal.focused && self.frontend.reported_focus() => {
                    self.verified_focus_at = Some(now);
                }
                Ok(Err(Refusal::TerminalCheckTimedOut)) => {
                    // Retry on the usual schedule. A timeout neither verifies
                    // a queued action nor establishes that the viewer left.
                    self.verified_focus_at = None;
                }
                _ => {
                    self.verified_focus_at = None;
                    handoff.action = None;
                    if settled {
                        self.viewer.away();
                        self.lock();
                        self.handoff = None;
                        return;
                    }
                }
            }
        }
        // Review and Skip can use the latest successful verification. If it
        // is stale, keep the action only for the screen token it came from.
        if self
            .verified_focus_at
            .is_some_and(|at| now.duration_since(at) < TERMINAL_TICK)
            && let Some((token, skip)) = handoff.action.take()
            && self.frontend.handoff_input_focused()
        {
            self.viewer.handoff_action(token, skip);
            return;
        }
        if handoff.worker.is_none()
            && (settled || handoff.action.is_some())
            && handoff
                .checked_at
                .is_none_or(|at| now.duration_since(at) >= TERMINAL_TICK)
        {
            handoff.checked_at = Some(now);
            if self.inspection_preconditions().is_err() {
                self.viewer.away();
                self.lock();
                self.handoff = None;
                return;
            }
            let inspection = verify_terminal(self.inspection(), self.focus_probe);
            self.handoff.as_mut().expect("handoff still active").worker =
                Some(tokio::spawn(inspection));
        }
    }

    async fn refresh_snapshot(&mut self, terminal: Terminal) -> io::Result<()> {
        let Some(reading) = &self.reading else {
            return Ok(());
        };
        let id = reading.id;
        let display = reading.display;
        let read = blocking({
            let key = reading.key.clone();
            let ledger = self.history.ledger().clone();
            let fingerprint = self.fingerprint.clone();
            move || snapshot(&key, &ledger, fingerprint, terminal.tmux)
        });
        let snapshot = tokio::select! {
            biased;
            () = self.gate.until_covered(id) => return self.sync().await,
            refusal = self.until_terminal_changes(terminal.tmux) => return self.cover_terminal_change(refusal).await,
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
        let Some(checked) = self.inspect_unlocked(id).await else {
            return self.sync().await;
        };
        if !checked.is_ok_and(|check| check.focused && check.tmux == terminal.tmux) {
            return self.cover_terminal_change(checked.err()).await;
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
        if !self
            .frontend
            .send_private(
                Screen::Unlocked(display, Box::new(snapshot)),
                &self.gate,
                id,
            )
            .await?
        {
            self.lock();
            self.sync().await?;
        }
        Ok(())
    }

    async fn cover_terminal_change(&mut self, refusal: Option<Refusal>) -> io::Result<()> {
        if refusal == Some(Refusal::TerminalCheckTimedOut) {
            return self.cover_inspection_timeout().await;
        }
        self.lock();
        self.sync().await
    }

    async fn until_terminal_changes(&self, tmux: bool) -> Option<Refusal> {
        loop {
            tokio::time::sleep(TERMINAL_TICK).await;
            let check = self.valid_terminal().await;
            if !check.is_ok_and(|terminal| terminal.focused && terminal.tmux == tmux) {
                return check.err();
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
        let Some(terminal) = self.inspect_unlocked(id).await else {
            return self.sync().await;
        };
        if matches!(terminal, Err(Refusal::TerminalCheckTimedOut)) {
            return self.cover_inspection_timeout().await;
        }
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
            let ledger = self.history.ledger().clone();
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
                refusal = self.until_terminal_changes(terminal.tmux) => return self.cover_terminal_change(refusal).await,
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
                let ledger = self.history.ledger().clone();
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

async fn verify_terminal(
    inspection: impl Future<Output = Result<Terminal, Refusal>>,
    probe: Option<FocusProbe>,
) -> Result<Terminal, Refusal> {
    let terminal = inspection.await?;
    super::policy::require_focus_reports(probe, terminal.verified_fallback)?;
    Ok(terminal)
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
        truncated: activity.truncated,
    })
}
