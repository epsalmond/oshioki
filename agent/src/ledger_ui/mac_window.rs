//! The production `AppKit` frontend. It only enqueues input and drains the
//! enclave bridge's latest-screen mailbox.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use tokio::sync::mpsc;
use tracing::warn;

use crate::{
    SignerKind,
    ledger::Ledger,
    ledger_gate::Gate,
    ledger_terminal::{Attempt, LockReason as SessionLock, Request as SessionRequest},
    ledger_view::{LedgerView, Refusal},
    ledger_window::{LedgerWindow, LockReason, Request, UnlockAttempt},
};

use super::{
    session::{Agent, SystemClock},
    window_host::{self, Input, Window, install_if_eligible},
    wire::{Command, Screen},
};

pub fn start(agent: Agent, ledger: Option<Ledger>, signer: SignerKind, auto: bool) {
    let Some(ledger) = ledger else { return };
    install_if_eligible(signer, auto, oshioki_enclave::app_running(), || {
        let (events, inbox) = mpsc::unbounded_channel();
        let input = events.clone();
        let Ok(window) = LedgerWindow::install(move |request| {
            if matches!(request, Request::Preferences) {
                oshioki_enclave::show_preferences();
                return;
            }
            let _ = input.send(convert(request));
        }) else {
            warn!(kind = "window-install", "Oshioki window unavailable");
            return;
        };
        let window = Arc::new(NativeWindow {
            window,
            sleep: AtomicU64::new(oshioki_enclave::ledger_terminal::sleep_ticks()),
        });
        tokio::spawn(window_host::run(window, agent, ledger, SystemClock, inbox));
    });
}

fn convert(event: Request) -> Input {
    let request = match event {
        Request::Opened => return Input::Open,
        Request::InstallFailed => return Input::Failed,
        Request::Lock(LockReason::Closed | LockReason::Shutdown) => return Input::Close,
        Request::ApprovalClosed => return Input::ApprovalClosed,
        Request::Handoff { token, skip } => {
            return Input::Request(Command::HandoffAction { token, skip });
        }
        Request::Active | Request::Preferences => return Input::Request(Command::Active),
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

    fn set_attached(&self, attached: bool) {
        self.window.set_attached(attached);
    }

    fn opened(&self) {
        self.window.ready_to_unlock();
    }

    fn sheet_ended(&self, touched: bool) {
        self.window.sheet_ended(touched);
    }

    fn show(&self, screen: Screen) -> bool {
        match presentation(&screen) {
            Some(Presentation::Cover(view, attempt)) => self.window.show(view, attempt),
            Some(Presentation::Handoff { token, count }) => self.window.show_handoff(count, token),
            None => false,
        }
    }

    fn show_private(&self, screen: Screen, gate: &Arc<Gate>, attempt: u64) -> bool {
        let Screen::Unlocked(display, snapshot) = screen else {
            return false;
        };
        let gate = gate.clone();
        self.window.show_private(
            snapshot.limit_for_window(),
            UnlockAttempt::from_number(display),
            move || gate.is_unlocked(attempt),
        )
    }
}

enum Presentation {
    Cover(LedgerView, Option<UnlockAttempt>),
    Handoff { token: u64, count: usize },
}

fn presentation(screen: &Screen) -> Option<Presentation> {
    let (view, attempt) = match screen {
        Screen::Challenge(_) | Screen::Unlocked(..) => return None,
        Screen::Locked => (LedgerView::Locked, None),
        Screen::Waiting => (LedgerView::ApprovalWaiting, None),
        Screen::Wake(attempt) => (LedgerView::ApprovalWaiting, Some(*attempt)),
        Screen::Unlocking(attempt) => (LedgerView::Unlocking, Some(*attempt)),
        Screen::Handoff(token, count) => {
            return Some(Presentation::Handoff {
                token: *token,
                count: *count,
            });
        }
        Screen::Refused(reason, attempt) => {
            let reason = match reason {
                Refusal::NotLocalTerminal
                | Refusal::TerminalCheckTimedOut
                | Refusal::TmuxNotAllowed
                | Refusal::NoFocusReports => Refusal::WindowUnavailable,
                other => *other,
            };
            (LedgerView::Refused(reason), *attempt)
        }
        Screen::Unreadable(attempt) => (LedgerView::Unreadable, *attempt),
    };
    Some(Presentation::Cover(
        view,
        attempt.map(UnlockAttempt::from_number),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_preserves_numbered_attempts_and_handoff_tokens() {
        assert!(matches!(
            convert(Request::Unlock(UnlockAttempt::from_number(42))),
            Input::Request(Command::Request(SessionRequest::Unlock(Attempt(42))))
        ));
        assert!(matches!(
            convert(Request::ApprovalClosed),
            Input::ApprovalClosed
        ));
        assert!(matches!(
            convert(Request::Handoff {
                token: u64::MAX,
                skip: true
            }),
            Input::Request(Command::HandoffAction {
                token: u64::MAX,
                skip: true
            })
        ));
        assert!(matches!(
            presentation(&Screen::Handoff(u64::MAX, 2)),
            Some(Presentation::Handoff {
                token: u64::MAX,
                count: 2
            })
        ));
        assert!(matches!(presentation(&Screen::Wake(42)),
            Some(Presentation::Cover(LedgerView::ApprovalWaiting, Some(attempt))) if attempt.number() == 42));
    }

    #[test]
    fn the_window_uses_retryable_window_copy_for_terminal_refusals() {
        use crate::ledger_view::CoverAction;
        for reason in [
            Refusal::NotLocalTerminal,
            Refusal::TmuxNotAllowed,
            Refusal::NoFocusReports,
        ] {
            let Some(Presentation::Cover(
                view @ LedgerView::Refused(Refusal::WindowUnavailable),
                _,
            )) = presentation(&Screen::Refused(reason, None))
            else {
                panic!("expected window refusal")
            };
            assert!(view.cover().unwrap().actions == [CoverAction::Unlock]);
        }
    }
}
