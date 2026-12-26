//! Drives the real Ledger window through its real event loop: requests come
//! from its buttons, and views go back from another thread. Nothing reaches
//! the screen, and no key, touch or agent is involved.

#[cfg(not(target_os = "macos"))]
fn main() {
    println!("ledger_window: SKIP (macOS only)");
}

#[cfg(target_os = "macos")]
#[path = "../examples/ledger_scenarios/mod.rs"]
mod ledger_scenarios;

#[cfg(target_os = "macos")]
fn main() {
    oshioki_enclave::run_app(|| {
        // Over SSH without a logged-in desktop there is no event loop.
        if oshioki_enclave::app_running() {
            live::run();
            println!("ledger_window: ok");
        } else {
            println!("ledger_window: SKIP (no graphical session)");
        }
    });
}

#[cfg(target_os = "macos")]
mod live {
    use std::sync::mpsc::{self, Receiver};
    use std::time::Duration;

    use oshioki_agent::{
        ledger_view::{Change, LedgerView, Refusal},
        ledger_window::{LedgerWindow, LockReason, Request, UnlockAttempt},
    };
    use oshioki_enclave::HiddenLedger;

    use super::ledger_scenarios::Scenario;

    /// Appears only in contents.
    const PRIVATE: &str = "/usr/bin/systemctl";
    const UNLOCK: &str = "Unlock with Touch ID";

    fn contents() -> LedgerView {
        LedgerView::unlocked(&Scenario::Everyday.facts())
    }

    fn next(requests: &Receiver<Request>) -> Request {
        requests
            .recv_timeout(Duration::from_secs(5))
            .expect("the window asked for something")
    }

    fn unlock(screen: &HiddenLedger, requests: &Receiver<Request>) -> UnlockAttempt {
        assert!(screen.click(UNLOCK));
        let Request::Unlock(attempt) = next(requests) else {
            panic!("the button asks for an unlock");
        };
        attempt
    }

    pub fn run() {
        let screen = HiddenLedger::new();
        let (send, requests) = mpsc::channel();
        let window = LedgerWindow::install(move |request| {
            let _ = send.send(request);
        })
        .expect("the window installs");
        assert!(LedgerWindow::install(|_| {}).is_err(), "one viewer only");
        assert!(screen.shows("Oshioki is locked"));
        assert!(!window.show(contents(), None), "contents need an attempt");

        let first = unlock(&screen, &requests);
        assert!(!window.show(LedgerView::Unlocking, None), "needs one too");
        assert!(window.show(LedgerView::Unlocking, Some(first)));
        assert!(screen.shows("Touch ID to open Oshioki"));
        assert!(window.show(contents(), Some(first)));
        assert!(screen.shows(PRIVATE));

        assert!(screen.click("Lock"));
        assert!(next(&requests) == Request::Lock(LockReason::Button));
        assert!(!screen.shows(PRIVATE));
        assert!(!window.show(contents(), Some(first)), "a late success");
        assert!(!window.show(LedgerView::Unlocking, Some(first)));
        assert!(!window.show(LedgerView::Locked, Some(first)));
        assert!(screen.shows("Oshioki is locked"));

        // The old attempt can neither ride on a new one nor end it.
        let second = unlock(&screen, &requests);
        assert!(!window.show(contents(), Some(first)));
        assert!(window.show(LedgerView::Unlocking, Some(second)));
        assert!(!window.show(LedgerView::Locked, Some(first)));
        assert!(!window.show(LedgerView::Refused(Refusal::Cancelled), Some(first)));
        assert!(screen.shows("Touch ID to open Oshioki"));
        assert!(window.show(contents(), Some(second)));
        assert!(screen.shows(PRIVATE));

        assert!(screen.click("Settings"));
        assert!(screen.click("Delete history…"));
        assert!(screen.click("Delete history"));
        assert!(next(&requests) == Request::DeleteHistory);
        assert!(screen.click(""), "the first setting's switch");
        assert!(next(&requests) == Request::Change(Change::Recording(false)));

        // A request wins over contents sent just before it.
        window.show(contents(), Some(second));
        window.show(LedgerView::ApprovalWaiting, None);
        assert!(screen.shows("Approval waiting"));
        assert!(!screen.shows(PRIVATE));
        assert!(!screen.click(UNLOCK), "nothing to press during a request");
        assert!(!window.show(contents(), Some(second)));

        // A lock with no unlock behind it applies, whatever is going on.
        window.lock();
        let third = unlock(&screen, &requests);
        assert!(window.show(LedgerView::Unlocking, Some(third)));
        window.lock();
        assert!(screen.shows("Oshioki is locked"));
        assert!(!window.show(contents(), Some(third)));
        assert!(!screen.shows(PRIVATE));

        window.open();
        assert!(!screen.anything_on_screen());
        drop(window);
        assert!(!screen.shows("Oshioki is locked"), "dropping removes it");
    }
}
