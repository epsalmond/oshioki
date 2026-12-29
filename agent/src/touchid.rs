//! The native approval lifecycle is shared by both request lanes.
//!
//! * One request at a time. A locked screen waits until unlock or expiry.
//! * On macOS 12+ `AppKit` centers one panel above other windows across
//!   Spaces, including full-screen Spaces. It uses light/dark colors and
//!   named controls. The panel takes keyboard focus once for immediate Escape.
//! * A panel that becomes invisible after presentation waits in place. A
//!   display change can reposition it without reclaiming focus. Either
//!   interruption invalidates the context and restarts the visible review.
//! * A fresh context arms Touch ID only after one second of visible review
//!   and after the command end has been in view. Only biometric authorization
//!   permits one signature, over the existing challenge for the exact bytes.
//!   Signing disables interaction and the context is invalidated afterwards.
//! * Deny or Escape while the panel is key produces no signature or published verdict.
//!   Setup/presentation failures log a reason and use a fresh system sheet;
//!   `OSHIOKI_APPROVAL_UI=sheet` uses the sheet directly. Signing failures are
//!   errors.
//! * The deadline tears down either prompt and publishes nothing. A late
//!   timer names the attempt that started it and cannot reach the next one.
//!
//! The traits keep platform calls outside this state machine.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::sync::{Mutex, MutexGuard};
use tracing::info;

use crate::{
    ledger_gate::{ApprovalReady, PendingApproval},
    remaining_until,
};

/// How often a waiting request re-checks a locked screen.
const LOCK_POLL: Duration = Duration::from_secs(1);

/// Reports whether this Mac's screen is locked.
pub trait ScreenLock: Send + Sync + 'static {
    fn is_locked(&self) -> bool;
}

/// Dismisses the native prompt currently on screen, if any.
///
/// Cancellations are numbered because a deadline timer cannot always be
/// stopped: aborting a task that has already reached its last few instructions
/// does nothing. A timer for a request that was just answered can still fire,
/// and an unnumbered cancellation would land on the next request instead,
/// tearing down a sheet nobody had seen and publishing a denial for it.
pub trait PromptCancel: Send + Sync + 'static {
    /// Starts an attempt and returns its number.
    fn begin(&self) -> u64;
    /// Dismisses that attempt's sheet, and only that attempt's.
    fn cancel(&self, attempt: u64);
}

/// Why an attempt produced no signature.
pub enum AttemptError {
    /// The sheet was dismissed (Escape, system cancel), or nobody answered it.
    Canceled,
    /// The operator explicitly clicked Deny in the approval window.
    ExplicitlyDenied,
    /// The request expired while the native prompt was running.
    Expired,
    /// The key or the enclave refused. Not an answer, and not retryable.
    Failed(anyhow::Error),
}

/// What one request's prompt came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    Approved(T),
    /// Dismissed without an explicit Deny click (Escape or system sheet cancel).
    Denied,
    /// Explicitly denied via the approval window's Deny control.
    ExplicitlyDenied,
    /// The viewer did not release this request for review.
    Unreviewed,
    /// The deadline passed with no answer. Publish nothing.
    Expired,
}

/// Serializes Touch ID sheets and enforces the request deadline around them.
pub struct TouchIdPrompt {
    screen: Box<dyn ScreenLock>,
    canceller: Arc<dyn PromptCancel>,
    poll: Duration,
    sheet: Mutex<()>,
}

/// Reserves the native prompt through the end of biometric interaction.
pub struct PromptPermit<'a> {
    _sheet: MutexGuard<'a, ()>,
}

struct PromptAttempt {
    canceller: Arc<dyn PromptCancel>,
    attempt: u64,
    active: bool,
}

impl PromptAttempt {
    fn new(canceller: Arc<dyn PromptCancel>, attempt: u64) -> Self {
        Self {
            canceller,
            attempt,
            active: true,
        }
    }

    fn finish(&mut self) {
        self.active = false;
    }
}

impl Drop for PromptAttempt {
    fn drop(&mut self) {
        if self.active {
            self.canceller.cancel(self.attempt);
        }
    }
}

impl TouchIdPrompt {
    pub fn new(screen: Box<dyn ScreenLock>, canceller: Arc<dyn PromptCancel>) -> Self {
        Self {
            screen,
            canceller,
            poll: LOCK_POLL,
            sheet: Mutex::new(()),
        }
    }

    /// Try to reserve the complete native review-and-Touch-ID sequence. A
    /// second native request fails closed immediately instead of waiting for a
    /// review window that the operator cannot safely correlate.
    pub fn try_acquire(&self) -> Option<PromptPermit<'_>> {
        self.sheet
            .try_lock()
            .ok()
            .map(|sheet| PromptPermit { _sheet: sheet })
    }

    /// Shortens the lock poll interval. Tests only; a real agent waits seconds.
    #[cfg(test)]
    fn with_poll(mut self, poll: Duration) -> Self {
        self.poll = poll;
        self
    }

    /// Runs `sign` behind one Touch ID sheet and reports what came of it.
    ///
    /// `sign` blocks for the whole interaction, so it runs on a blocking
    /// thread. Waiting for an earlier sheet, and waiting for the screen to
    /// unlock, both happen before `sign` is called at all: a request whose
    /// deadline passes while it waits never raises a sheet.
    pub async fn ask<T, F>(&self, request_id: &str, expires_at: i64, sign: F) -> Result<Outcome<T>>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, AttemptError> + Send + 'static,
    {
        self.ask_numbered(request_id, expires_at, move |_| sign())
            .await
    }

    /// Runs a prompt with an existing serialization permit.
    pub async fn ask_with_permit<T, F>(
        &self,
        permit: PromptPermit<'_>,
        request_id: &str,
        expires_at: i64,
        sign: F,
    ) -> Result<Outcome<T>>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, AttemptError> + Send + 'static,
    {
        self.ask_attempt(permit, request_id, expires_at, None, move |_| sign())
            .await
    }

    /// Supplies the attempt number to a native presenter shared across requests.
    pub async fn ask_numbered<T, F>(
        &self,
        request_id: &str,
        expires_at: i64,
        sign: F,
    ) -> Result<Outcome<T>>
    where
        T: Send + 'static,
        F: FnOnce(u64) -> Result<T, AttemptError> + Send + 'static,
    {
        self.ask_gated(request_id, expires_at, None, sign).await
    }

    pub async fn ask_gated<T, F>(
        &self,
        request_id: &str,
        expires_at: i64,
        approval: Option<&PendingApproval>,
        sign: F,
    ) -> Result<Outcome<T>>
    where
        T: Send + 'static,
        F: FnOnce(u64) -> Result<T, AttemptError> + Send + 'static,
    {
        if let Some(approval) = approval {
            match approval.ready(expires_at).await {
                ApprovalReady::Unreviewed => return Ok(Outcome::Unreviewed),
                ApprovalReady::Expired => return Ok(Outcome::Expired),
                ApprovalReady::Prompt => {}
            }
        }
        let permit = PromptPermit {
            _sheet: self.sheet.lock().await,
        };
        self.ask_attempt(permit, request_id, expires_at, approval, sign)
            .await
    }

    async fn ask_attempt<T, F>(
        &self,
        _permit: PromptPermit<'_>,
        request_id: &str,
        expires_at: i64,
        approval: Option<&PendingApproval>,
        sign: F,
    ) -> Result<Outcome<T>>
    where
        T: Send + 'static,
        F: FnOnce(u64) -> Result<T, AttemptError> + Send + 'static,
    {
        let mut waited_for_the_screen = false;
        let remaining = loop {
            let Some(remaining) = remaining_until(expires_at) else {
                if waited_for_the_screen {
                    info!(
                        request_id,
                        "the screen stayed locked until the request expired"
                    );
                }
                return Ok(Outcome::Expired);
            };
            if !self.screen.is_locked() {
                break remaining;
            }
            if !waited_for_the_screen {
                waited_for_the_screen = true;
                info!(
                    request_id,
                    "the screen is locked, so the Touch ID prompt waits for it to unlock"
                );
            }
            tokio::time::sleep(self.poll.min(remaining)).await;
        };
        if waited_for_the_screen {
            info!(
                request_id,
                "the screen unlocked, raising the Touch ID prompt"
            );
        }

        // The sheet blocks a thread that cannot see the clock, so the deadline
        // arrives from here: invalidating the context tears the sheet down.
        let expired = Arc::new(AtomicBool::new(false));
        if let Some(approval) = approval {
            match approval.ready(expires_at).await {
                ApprovalReady::Unreviewed => return Ok(Outcome::Unreviewed),
                ApprovalReady::Expired => return Ok(Outcome::Expired),
                ApprovalReady::Prompt => {}
            }
        }
        let attempt = self.canceller.begin();
        let mut prompt_attempt = PromptAttempt::new(Arc::clone(&self.canceller), attempt);
        let deadline_at = tokio::time::Instant::now() + remaining;
        let deadline = tokio::spawn({
            let expired = Arc::clone(&expired);
            let canceller = Arc::clone(&self.canceller);
            async move {
                tokio::time::sleep_until(deadline_at).await;
                expired.store(true, Ordering::SeqCst);
                canceller.cancel(attempt);
            }
        });
        let signed = tokio::task::spawn_blocking(move || sign(attempt)).await;
        deadline.abort();
        prompt_attempt.finish();

        let signed = signed.context("the Touch ID prompt thread panicked")?;
        // An answer that arrives after the deadline is not a verdict: the hook
        // stopped listening, and a late approval must not be published as one.
        if expired.load(Ordering::SeqCst) || remaining_until(expires_at).is_none() {
            return Ok(Outcome::Expired);
        }
        match signed {
            Ok(value) => Ok(Outcome::Approved(value)),
            Err(AttemptError::Expired) => Ok(Outcome::Expired),
            Err(AttemptError::Canceled) => Ok(Outcome::Denied),
            Err(AttemptError::ExplicitlyDenied) => Ok(Outcome::ExplicitlyDenied),
            Err(AttemptError::Failed(error)) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AttemptError, Outcome, PromptCancel, ScreenLock, TouchIdPrompt};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::time::Duration;

    #[derive(Default)]
    struct Screen {
        locked: AtomicBool,
        polls: AtomicUsize,
    }

    impl Screen {
        fn locked() -> Arc<Self> {
            let screen = Arc::new(Self::default());
            screen.locked.store(true, Ordering::SeqCst);
            screen
        }
    }

    impl ScreenLock for Arc<Screen> {
        fn is_locked(&self) -> bool {
            self.polls.fetch_add(1, Ordering::SeqCst);
            self.locked.load(Ordering::SeqCst)
        }
    }

    /// Models the real canceller: an attempt number, and a flag the sheet
    /// checks when it comes up.
    #[derive(Default)]
    struct Canceller {
        state: std::sync::Mutex<(u64, bool)>,
        cancels: AtomicUsize,
    }

    impl Canceller {
        /// What the sheet sees when it is raised, as `arm` does on a Mac.
        fn cancelled(&self) -> bool {
            self.state.lock().unwrap().1
        }

        fn attempt(&self) -> u64 {
            self.state.lock().unwrap().0
        }
    }

    impl PromptCancel for Arc<Canceller> {
        fn begin(&self) -> u64 {
            let mut state = self.state.lock().unwrap();
            state.0 += 1;
            state.1 = false;
            state.0
        }

        fn cancel(&self, attempt: u64) {
            let mut state = self.state.lock().unwrap();
            if state.0 != attempt {
                return;
            }
            state.1 = true;
            self.cancels.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn prompt(screen: &Arc<Screen>, canceller: &Arc<Canceller>) -> TouchIdPrompt {
        TouchIdPrompt::new(
            Box::new(Arc::clone(screen)),
            Arc::new(Arc::clone(canceller)),
        )
        .with_poll(Duration::from_millis(10))
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    /// The ordinary path: the sheet is answered and the signature is the
    /// approval.
    #[tokio::test]
    async fn a_completed_signature_is_an_approval() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let outcome = prompt(&screen, &canceller)
            .ask("req-1", now() + 30, || Ok(vec![1_u8, 2, 3]))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Approved(vec![1, 2, 3]));
        assert_eq!(canceller.cancels.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn with_no_viewer_the_gate_preserves_the_prompt_call_order() {
        use crate::ledger_gate::Gate;
        use std::sync::Mutex;

        struct Trace(Arc<Mutex<Vec<&'static str>>>);
        impl ScreenLock for Trace {
            fn is_locked(&self) -> bool {
                self.0.lock().unwrap().push("screen");
                false
            }
        }
        impl PromptCancel for Trace {
            fn begin(&self) -> u64 {
                self.0.lock().unwrap().push("begin");
                7
            }
            fn cancel(&self, _attempt: u64) {
                self.0.lock().unwrap().push("cancel");
            }
        }

        let gate = Arc::new(Gate::default());
        let pending = gate.register();
        for gate in [None, Some(&pending)] {
            let trace = Arc::new(Mutex::new(Vec::new()));
            let prompt = TouchIdPrompt::new(
                Box::new(Trace(trace.clone())),
                Arc::new(Trace(trace.clone())),
            );
            let signing = trace.clone();
            let outcome = prompt
                .ask_gated("ordinary", now() + 30, gate, move |attempt| {
                    assert_eq!(attempt, 7);
                    signing.lock().unwrap().push("sign");
                    Ok(())
                })
                .await
                .unwrap();
            assert_eq!(outcome, Outcome::Approved(()));
            assert_eq!(*trace.lock().unwrap(), ["screen", "begin", "sign"]);
        }
    }

    #[tokio::test]
    async fn dropping_an_active_prompt_cancels_its_sheet() {
        let screen = Arc::new(Screen::default());
        let canceller = Arc::new(Canceller::default());
        let prompt = Arc::new(prompt(&screen, &canceller));
        let task = tokio::spawn({
            let prompt = Arc::clone(&prompt);
            async move {
                let _ = prompt
                    .ask("req-drop", now() + 30, || {
                        std::thread::sleep(Duration::from_secs(5));
                        Ok(vec![1, 2, 3])
                    })
                    .await;
            }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while canceller.attempt() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
        tokio::time::timeout(Duration::from_secs(1), async {
            while canceller.cancels.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(canceller.cancelled());
    }

    /// A dismissed sheet is a denial, and the hook should hear it at once.
    #[tokio::test]
    async fn a_dismissed_sheet_denies() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let outcome: Outcome<Vec<u8>> = prompt(&screen, &canceller)
            .ask("req-1", now() + 30, || Err(AttemptError::Canceled))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Denied);
    }

    /// A broken key is not an answer. It has to reach the caller as an error so
    /// the operator is told to re-pair, and no verdict is published.
    #[tokio::test]
    async fn a_failed_signature_is_not_a_verdict() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let error = prompt(&screen, &canceller)
            .ask("req-1", now() + 30, || {
                Err::<Vec<u8>, _>(AttemptError::Failed(anyhow::anyhow!("biometry changed")))
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("biometry changed"));
    }

    /// A request that expired while it waited for an earlier sheet is never
    /// shown: nothing is signed and nothing is published.
    #[tokio::test]
    async fn an_expired_request_raises_no_sheet() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let outcome: Outcome<Vec<u8>> = prompt(&screen, &canceller)
            .ask("req-1", now() - 1, || panic!("the sheet must not appear"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Expired);
    }

    /// A locked screen holds the sheet back until the operator is there to see
    /// it. The wait is a poll, so the request goes through as soon as it can.
    #[tokio::test]
    async fn a_locked_screen_delays_the_sheet_until_unlock() {
        let (screen, canceller) = (Screen::locked(), Arc::new(Canceller::default()));
        let unlock = tokio::spawn({
            let screen = Arc::clone(&screen);
            async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                screen.locked.store(false, Ordering::SeqCst);
            }
        });
        let outcome = prompt(&screen, &canceller)
            .ask("req-1", now() + 30, || Ok(vec![7_u8]))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Approved(vec![7]));
        assert!(screen.polls.load(Ordering::SeqCst) > 1);
        unlock.await.unwrap();
    }

    /// A screen still locked at the deadline denies nothing: the request dies
    /// unanswered, and the hook fails closed on its own.
    #[tokio::test]
    async fn a_screen_locked_past_the_deadline_yields_no_verdict() {
        let (screen, canceller) = (Screen::locked(), Arc::new(Canceller::default()));
        let outcome: Outcome<Vec<u8>> = prompt(&screen, &canceller)
            .ask("req-1", now() + 1, || panic!("the sheet must not appear"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Expired);
    }

    /// The deadline reaches a sheet that is already up: the prompt is torn down
    /// and the cancellation it causes is a timeout, not a denial.
    #[tokio::test]
    async fn the_deadline_tears_down_a_waiting_sheet() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let (torn_down, sheet_gone) = std::sync::mpsc::channel();
        let watcher = Arc::clone(&canceller);
        let outcome: Outcome<Vec<u8>> = prompt(&screen, &canceller)
            .ask("req-1", now() + 1, move || {
                while watcher.cancels.load(Ordering::SeqCst) == 0 {
                    std::thread::sleep(Duration::from_millis(5));
                }
                torn_down.send(()).unwrap();
                Err(AttemptError::Canceled)
            })
            .await
            .unwrap();
        sheet_gone.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(outcome, Outcome::Expired);
        assert_eq!(canceller.cancels.load(Ordering::SeqCst), 1);
    }

    /// A deadline timer for a request that was just answered can still fire:
    /// aborting a task in its last instructions does nothing. That cancel must
    /// not reach the next request, whose sheet nobody has seen yet.
    #[tokio::test]
    async fn a_late_cancel_from_a_finished_attempt_leaves_the_next_one_alone() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let prompt = prompt(&screen, &canceller);
        let outcome = prompt
            .ask("req-1", now() + 30, || Ok(vec![1_u8]))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Approved(vec![1]));

        // The first request's timer, firing while the next request is already
        // under way. The sheet then checks the flag, as the enclave does when
        // it arms a fresh context.
        let stale = canceller.attempt();
        let watcher = Arc::clone(&canceller);
        let outcome = prompt
            .ask("req-2", now() + 30, move || {
                watcher.cancel(stale);
                if watcher.cancelled() {
                    return Err(AttemptError::Canceled);
                }
                Ok(vec![2_u8])
            })
            .await
            .unwrap();
        assert_eq!(
            outcome,
            Outcome::Approved(vec![2]),
            "a stale cancellation denied a request nobody was shown"
        );
    }

    /// Two requests at once share one fingerprint reader. The second sheet only
    /// appears after the first is answered.
    #[tokio::test]
    async fn only_one_sheet_is_up_at_a_time() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let prompt = Arc::new(prompt(&screen, &canceller));
        let live = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut sheets = Vec::new();
        for _ in 0..4 {
            let (prompt, live, peak) = (Arc::clone(&prompt), Arc::clone(&live), Arc::clone(&peak));
            sheets.push(tokio::spawn(async move {
                prompt
                    .ask("req-1", now() + 30, move || {
                        let concurrent = live.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(concurrent, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        live.fetch_sub(1, Ordering::SeqCst);
                        Ok(vec![0_u8])
                    })
                    .await
                    .unwrap()
            }));
        }
        for sheet in sheets {
            assert_eq!(sheet.await.unwrap(), Outcome::Approved(vec![0]));
        }
        assert_eq!(peak.load(Ordering::SeqCst), 1);
    }

    /// Native callers reserve the token before their review window. A second
    /// caller is rejected immediately rather than stacking behind the first.
    #[test]
    fn native_sequence_token_is_nonblocking_and_exclusive() {
        let (screen, canceller) = (Arc::new(Screen::default()), Arc::new(Canceller::default()));
        let prompt = prompt(&screen, &canceller);
        let first = prompt.try_acquire().expect("first sequence is admitted");
        assert!(prompt.try_acquire().is_none());
        drop(first);
        assert!(prompt.try_acquire().is_some());
    }
}
