//! The production `AppKit` frontend. It only enqueues input and drains the
//! enclave bridge's latest-screen mailbox.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use tokio::{sync::mpsc, task::JoinHandle};
use tracing::warn;

use crate::{
    SignerKind,
    ledger::Ledger,
    ledger_gate::Gate,
    ledger_terminal::{Attempt, LockReason as SessionLock, Request as SessionRequest},
    ledger_view::LedgerView,
    ledger_window::{LedgerWindow, LockReason, Request, UnlockAttempt},
};

use super::{
    session::{Agent, SystemClock},
    window_host::{self, Input, Window, install_if_eligible},
    wire::{Command, Screen},
};

pub struct WindowTask {
    events: mpsc::UnboundedSender<Input>,
    task: JoinHandle<()>,
}

impl WindowTask {
    pub async fn stop(self) {
        let _ = self.events.send(Input::Shutdown);
        let _ = self.task.await;
    }
}

pub fn start(
    agent: Agent,
    ledger: Option<Ledger>,
    signer: SignerKind,
    auto: bool,
) -> Option<WindowTask> {
    let ledger = ledger?;
    install_if_eligible(signer, auto, oshioki_enclave::app_running(), || {
        let (events, inbox) = mpsc::unbounded_channel();
        let input = events.clone();
        let Ok(window) = LedgerWindow::install(move |request| {
            let _ = input.send(convert(request));
        }) else {
            warn!(kind = "window-install", "Ledger window unavailable");
            return None;
        };
        let window = Arc::new(NativeWindow {
            window,
            sleep: AtomicU64::new(oshioki_enclave::ledger_terminal::sleep_ticks()),
        });
        let task = tokio::spawn(window_host::run(window, agent, ledger, SystemClock, inbox));
        Some(WindowTask { events, task })
    })
    .flatten()
}

fn convert(event: Request) -> Input {
    let request = match event {
        Request::Opened => return Input::Open,
        Request::InstallFailed => return Input::Failed,
        Request::Lock(LockReason::Closed) => return Input::Close,
        Request::Lock(LockReason::Shutdown) => return Input::Shutdown,
        Request::Handoff { token, skip } => {
            return Input::Request(Command::HandoffAction { token, skip });
        }
        Request::Active => return Input::Request(Command::Active),
        Request::Unlock(attempt) => SessionRequest::Unlock(Attempt(attempt.number())),
        Request::Change(change) => SessionRequest::Change(change),
        Request::DeleteHistory => SessionRequest::DeleteHistory,
        Request::ResetHistory => SessionRequest::ResetHistory,
        Request::Lock(reason) => SessionRequest::Lock(match reason {
            LockReason::Button => SessionLock::Key,
            LockReason::FocusLost => SessionLock::FocusLost,
            _ => SessionLock::Suspended,
        }),
    };
    Input::Request(Command::Request(request))
}

struct NativeWindow {
    window: LedgerWindow,
    sleep: AtomicU64,
}

impl Window for NativeWindow {
    fn focused(&self) -> bool {
        self.window.is_focused()
    }

    fn awake(&self) -> bool {
        let current = oshioki_enclave::ledger_terminal::sleep_ticks();
        current.abs_diff(self.sleep.load(Ordering::Relaxed)) < 100_000_000
    }

    fn record_wake(&self) {
        self.sleep.store(
            oshioki_enclave::ledger_terminal::sleep_ticks(),
            Ordering::Relaxed,
        );
    }

    fn available(&self) -> bool {
        oshioki_enclave::ledger_terminal::console_active() && !oshioki_enclave::screen_is_locked()
    }

    fn opened(&self) {
        self.window.ready_to_unlock();
    }

    fn show(&self, screen: Screen) -> bool {
        let (view, attempt) = match screen {
            Screen::Challenge(_) | Screen::Unlocked(..) => return false,
            Screen::Locked => (LedgerView::Locked, None),
            Screen::Waiting => (LedgerView::ApprovalWaiting, None),
            Screen::Wake(attempt) => (LedgerView::ApprovalWaiting, Some(attempt)),
            Screen::Unlocking(attempt) => (LedgerView::Unlocking, Some(attempt)),
            Screen::Handoff(token, count) => return self.window.show_handoff(count, token),
            Screen::Refused(reason, attempt) => (LedgerView::Refused(reason), attempt),
            Screen::Unreadable(attempt) => (LedgerView::Unreadable, attempt),
        };
        self.window
            .show(view, attempt.map(UnlockAttempt::from_number))
    }
    fn show_private(&self, screen: Screen, gate: &Arc<Gate>, attempt: u64) -> bool {
        let Screen::Unlocked(display, mut snapshot) = screen else {
            return false;
        };
        let gate = gate.clone();
        snapshot.limit_for_window();
        self.window.show_private(
            snapshot.view(),
            UnlockAttempt::from_number(display),
            move || gate.is_unlocked(attempt),
        )
    }
}
