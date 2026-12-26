//! Lifecycle of an in-process window sharing the terminal's Ledger session.

use std::{io, sync::Arc};

use tokio::{sync::mpsc, task::JoinHandle};
use tracing::warn;

use crate::{
    SignerKind,
    ledger_gate::{Gate, Phase, Viewer, ViewerKind},
    ledger_terminal::{Attempt, LockReason, Request},
    ledger_view::Refusal,
};

use super::{
    session::{Agent, Clock, Frontend, History, Launch, Session, Terminal},
    wire::{Command, Screen},
};

pub(super) fn install_if_eligible<T>(
    signer: SignerKind,
    auto: bool,
    app_running: bool,
    install: impl FnOnce() -> T,
) -> Option<T> {
    (signer == SignerKind::Enclave && !auto && app_running).then(install)
}

pub(super) enum Input {
    Open,
    ApprovalClosed,
    Close,
    Request(Command),
    Failed,
}

pub(super) trait Window: Send + Sync + 'static {
    fn focused(&self) -> bool;
    fn awake(&self) -> bool;
    fn record_wake(&self);
    fn available(&self) -> bool;
    fn opened(&self);
    fn sheet_ended(&self, touched: bool);
    fn set_attached(&self, _attached: bool) {}
    fn show(&self, screen: Screen) -> bool;

    fn show_private(&self, screen: Screen, gate: &Arc<Gate>, attempt: u64) -> bool {
        gate.is_unlocked(attempt) && self.show(screen)
    }
}

struct WindowFrontend<W>(Arc<W>);

impl<W: Window> Frontend for WindowFrontend<W> {
    fn awake(&self) -> bool {
        self.0.awake()
    }

    fn record_wake(&mut self) {
        self.0.record_wake();
    }

    fn session_available(&self) -> bool {
        self.0.available()
    }

    fn inspect(
        &self,
        _: bool,
        _: bool,
    ) -> impl Future<Output = Result<Terminal, Refusal>> + Send + 'static {
        std::future::ready(if self.0.available() {
            Ok(Terminal {
                tmux: false,
                focused: self.0.focused(),
                verified_fallback: false,
            })
        } else {
            Err(Refusal::WindowUnavailable)
        })
    }

    fn handoff_input_focused(&self) -> bool {
        self.0.focused()
    }

    fn unfocused_reason(&self) -> Refusal {
        Refusal::WindowUnavailable
    }

    fn unlock_screen(&mut self, attempt: u64) -> impl Future<Output = io::Result<bool>> + Send {
        std::future::ready(Ok(self.0.show(Screen::Unlocking(attempt))))
    }

    fn send(&mut self, screen: Screen) -> impl Future<Output = io::Result<()>> + Send {
        self.0.show(screen);
        std::future::ready(Ok(()))
    }

    fn send_private(
        &mut self,
        screen: Screen,
        gate: &Arc<Gate>,
        attempt: u64,
    ) -> impl Future<Output = io::Result<bool>> + Send {
        std::future::ready(Ok(self.0.show_private(screen, gate, attempt)))
    }

    fn opened(&self) {
        self.0.opened();
    }

    fn native_ledger_window(&self) -> bool {
        true
    }

    fn sheet_ended(&self, touched: bool) {
        self.0.sheet_ended(touched);
    }
}

struct OpenSession<W: Window> {
    window: Arc<W>,
    viewer: Arc<Viewer>,
    commands: mpsc::UnboundedSender<Command>,
    worker: JoinHandle<io::Result<()>>,
}

impl<W: Window> Drop for OpenSession<W> {
    fn drop(&mut self) {
        self.viewer.disconnect();
        self.worker.abort();
        self.window.set_attached(false);
    }
}

fn start<W: Window, H: History, C: Clock + Clone + Send + 'static>(
    window: &Arc<W>,
    agent: &Agent,
    history: &H,
    clock: &C,
    launch: Launch,
) -> Option<OpenSession<W>> {
    let viewer = match agent.gate.connect_viewer(ViewerKind::Window) {
        Ok(viewer) => viewer,
        Err(kind) => {
            let refusal = match kind {
                ViewerKind::Terminal => Refusal::OpenInTerminal,
                ViewerKind::Window => Refusal::OtherViewer,
            };
            let display = match launch {
                Launch::Unlock(number) => Some(number),
                Launch::Open | Launch::Terminal => None,
            };
            window.show(Screen::Refused(refusal, display));
            return None;
        }
    };
    let viewer = Arc::new(viewer);
    let mut session = Session::new(
        WindowFrontend(window.clone()),
        history.clone(),
        clock.clone(),
        agent.clone(),
        viewer.clone(),
        false,
        Some(crate::ledger_terminal::FocusProbe::Enabled),
    );
    let (commands, mut inbox) = mpsc::unbounded_channel();
    window.set_attached(true);
    let worker = tokio::spawn(async move { session.run(&mut inbox, launch).await });
    Some(OpenSession {
        window: window.clone(),
        viewer,
        commands,
        worker,
    })
}

pub(super) async fn run<W: Window, H: History, C: Clock + Clone + Send + 'static>(
    window: Arc<W>,
    agent: Agent,
    history: H,
    clock: C,
    mut events: mpsc::UnboundedReceiver<Input>,
) {
    let mut active: Option<OpenSession<W>> = None;
    loop {
        tokio::select! {
            biased;
            event = events.recv() => match event {
                None => break,
                Some(Input::Failed) => {
                    warn!(kind = "window-install", "Oshioki window unavailable");
                    break;
                }
                Some(Input::Open) => {
                    if let Some(open) = &active {
                        let _ = open.commands.send(Command::OpenWindow);
                    } else {
                        active = start(&window, &agent, &history, &clock, Launch::Open);
                    }
                }
                Some(Input::ApprovalClosed) => {
                    if let Some(open) = &active {
                        let _ = open.commands.send(Command::ApprovalClosed);
                    }
                }
                Some(Input::Close) => {
                    active = None;
                }
                Some(Input::Request(command)) => {
                    if let Some(open) = &active {
                        if let Command::Request(Request::Lock(reason)) = command {
                            if reason != LockReason::Key
                                && (reason != LockReason::FocusLost || !matches!(open.viewer.phase(), Phase::Handoff(..)))
                            {
                                open.viewer.away();
                            }
                            // Invalidate preflight even if the session is
                            // waiting for a disk operation to finish.
                            open.viewer.lock();
                        }
                        let _ = open.commands.send(command);
                    } else if let Command::Request(Request::Unlock(Attempt(number))) = command {
                        active = start(&window, &agent, &history, &clock, Launch::Unlock(number));
                    }
                }
            },
            result = async {
                match &mut active {
                    Some(open) => (&mut open.worker).await,
                    None => std::future::pending().await,
                }
            } => {
                active = None;
                if !matches!(result, Ok(Ok(()))) {
                    window.show(Screen::Refused(Refusal::Unavailable, None));
                }
            }
        }
    }
    drop(active);
    window.show(Screen::Locked);
}
