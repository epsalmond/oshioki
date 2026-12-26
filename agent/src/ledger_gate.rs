//! Arbitration between a Ledger viewer and native approval claims.
//!
//! The state lock protects only numbers and flags. Disk access, terminal
//! inspection, socket writes and `LocalAuthentication` all run outside it.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{sync::Notify, time::Instant};

use crate::remaining_until;

pub const UNLOCK_LIMIT: Duration = Duration::from_secs(30);
pub(crate) const TOUCH_GRACE: Duration = Duration::from_secs(3);
const CANCEL_LIMIT: Duration = Duration::from_secs(5);
const REVIEW_LIMIT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Unlocking(u64),
    Unlocked(u64),
    Handoff(u64),
    ApprovalWaiting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Permission {
    Prompt,
    Hold,
    Unanswered,
}

struct Handoff {
    id: u64,
    reviewer: Option<u64>,
    abandoned: bool,
    ready_at: Instant,
    reviewed: bool,
}

#[derive(Default)]
struct State {
    next: u64,
    viewer: Option<u64>,
    viewer_available: bool,
    running: Option<u64>,
    abandon_at: Option<Instant>,
    abandoned: bool,
    timed_out: bool,
    phase: Option<Phase>,
    touch_ended: Option<Instant>,
    handoff: Option<Handoff>,
    approval_epoch: u64,
    requests: HashMap<u64, Permission>,
}

impl State {
    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn phase(&self) -> Phase {
        if let Some(handoff) = &self.handoff
            && handoff.reviewer.is_some()
            && handoff.reviewer == self.viewer
        {
            Phase::Handoff(handoff.id)
        } else if !self.requests.is_empty() {
            Phase::ApprovalWaiting
        } else {
            self.phase.unwrap_or(Phase::Idle)
        }
    }

    fn begin(&mut self, now: Instant) -> Option<u64> {
        self.advance(now);
        if self.phase() != Phase::Idle || self.running.is_some() {
            return None;
        }
        let attempt = self.number();
        self.running = Some(attempt);
        self.abandoned = false;
        self.timed_out = false;
        self.abandon_at = None;
        self.phase = Some(Phase::Unlocking(attempt));
        Some(attempt)
    }

    fn register(&mut self, now: Instant) -> u64 {
        self.advance(now);
        self.approval_epoch += 1;
        let recent = self.touch_ended.filter(|ended| now < *ended + TOUCH_GRACE);
        let running = self.running.is_some() && !self.abandoned;
        if self.handoff.is_none() && (running || recent.is_some()) {
            let id = self.number();
            let ready_at = if running {
                let until = self.abandon_at.unwrap_or(now + CANCEL_LIMIT);
                self.abandon_at = Some(until);
                until
            } else {
                recent.unwrap_or(now)
            };
            self.handoff = Some(Handoff {
                id,
                reviewer: self.viewer.filter(|_| self.viewer_available),
                abandoned: false,
                ready_at,
                reviewed: false,
            });
        }
        self.phase = None;
        let request = self.number();
        let permission = if self
            .handoff
            .as_ref()
            .is_some_and(|handoff| !handoff.abandoned)
        {
            Permission::Hold
        } else {
            Permission::Prompt
        };
        self.requests.insert(request, permission);
        request
    }

    fn finish(&mut self, attempt: u64, success: bool, touched: bool, now: Instant) -> bool {
        self.advance(now);
        if self.running != Some(attempt) {
            return false;
        }
        self.running = None;
        let abandoned = std::mem::take(&mut self.abandoned);
        self.abandon_at = None;
        if abandoned {
            return false;
        }
        if let Some(handoff) = &mut self.handoff {
            handoff.ready_at = now;
        }
        self.touch_ended = (touched && !self.timed_out).then_some(now);
        let wanted = self.phase == Some(Phase::Unlocking(attempt));
        if wanted {
            self.phase = success.then_some(Phase::Unlocked(attempt));
        }
        self.advance(now);
        wanted
    }

    fn release_at(&self) -> Option<Instant> {
        let handoff = self.handoff.as_ref()?;
        if let Some(abandon_at) = self.abandon_at {
            Some(abandon_at)
        } else if handoff.reviewer.is_none() {
            Some(
                self.touch_ended
                    .map_or(handoff.ready_at, |ended| ended + TOUCH_GRACE),
            )
        } else if handoff.reviewed {
            Some(handoff.ready_at)
        } else {
            Some(handoff.ready_at + REVIEW_LIMIT)
        }
    }

    fn advance(&mut self, now: Instant) {
        if self.abandon_at.is_some_and(|deadline| now >= deadline) {
            self.abandon_at = None;
            self.abandoned = true;
            if let Some(handoff) = &mut self.handoff {
                handoff.abandoned = true;
            }
        }
        if self.release_at().is_some_and(|deadline| now >= deadline) {
            self.end_handoff(Permission::Prompt);
        }
    }

    fn end_handoff(&mut self, permission: Permission) {
        if self.handoff.take().is_some() {
            // A pending cancellation still needs its bound after Skip.
            self.touch_ended = None;
            for held in self.requests.values_mut() {
                if *held == Permission::Hold {
                    *held = permission;
                }
            }
        }
    }
}

#[derive(Default)]
pub struct Gate {
    state: Mutex<State>,
    changed: Notify,
}

impl Gate {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn connect(self: &Arc<Self>) -> Option<Viewer> {
        let mut state = self.state();
        if state.viewer.is_some() {
            return None;
        }
        let id = state.number();
        state.viewer = Some(id);
        state.viewer_available = true;
        Some(Viewer {
            gate: Arc::clone(self),
            id,
        })
    }

    #[must_use]
    pub fn register(self: &Arc<Self>) -> PendingApproval {
        let id = self.state().register(Instant::now());
        self.changed.notify_waiters();
        PendingApproval {
            gate: Arc::clone(self),
            id,
        }
    }

    /// Completes the blocking call even if the original viewer has left.
    pub fn finish_unlock(&self, attempt: u64, success: bool, touched: bool) -> bool {
        let accepted = self
            .state()
            .finish(attempt, success, touched, Instant::now());
        self.changed.notify_waiters();
        accepted
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn can_touch(&self, attempt: u64) -> bool {
        // The worker may be scheduled after the viewer or a request has
        // already cancelled the reserved attempt.
        self.state().phase == Some(Phase::Unlocking(attempt))
    }

    pub fn is_unlocked(&self, attempt: u64) -> bool {
        self.state().phase() == Phase::Unlocked(attempt)
    }

    pub async fn until_covered(&self, attempt: u64) {
        loop {
            let change = self.changed.notified();
            tokio::pin!(change);
            change.as_mut().enable();
            if !self.is_unlocked(attempt) {
                return;
            }
            change.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn age_touch_for_test(&self) {
        self.state().touch_ended = None;
    }

    pub async fn changed(&self) {
        self.changed.notified().await;
    }
}

/// A viewer token is shared by all frontends. Dropping it withdraws handoff
/// consent and drops the covered state even if socket output is stuck.
pub struct Viewer {
    gate: Arc<Gate>,
    id: u64,
}

impl Viewer {
    pub fn phase(&self) -> Phase {
        let mut state = self.gate.state();
        state.advance(Instant::now());
        if state.viewer == Some(self.id) {
            state.phase()
        } else {
            Phase::Idle
        }
    }

    /// Captures the request state before starting disk or terminal work.
    pub fn may_prepare(&self) -> Option<u64> {
        let state = self.gate.state();
        (state.viewer == Some(self.id) && state.phase() == Phase::Idle)
            .then_some(state.approval_epoch)
    }

    pub fn begin_unlock(&self, epoch: u64) -> Option<u64> {
        let mut state = self.gate.state();
        if state.viewer != Some(self.id) || state.approval_epoch != epoch {
            return None;
        }
        state.begin(Instant::now())
    }

    pub fn lock(&self) {
        let mut state = self.gate.state();
        if state.viewer == Some(self.id) {
            state.phase = None;
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn timeout_unlock(&self, attempt: u64) {
        let mut state = self.gate.state();
        if state.viewer == Some(self.id) {
            if state.running == Some(attempt) {
                state.timed_out = true;
                state.phase = None;
            } else if state.phase == Some(Phase::Unlocked(attempt)) {
                // The key call can finish between the viewer's timeout
                // check and its decision to cover the display.
                state.phase = None;
                state.touch_ended = None;
            }
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }

    pub fn handoff_action(&self, token: u64, skip: bool) {
        let now = Instant::now();
        let mut state = self.gate.state();
        state.advance(now);
        if state.viewer == Some(self.id)
            && let Some(handoff) = &mut state.handoff
            && handoff.id == token
            && handoff.reviewer == Some(self.id)
        {
            if skip {
                state.end_handoff(Permission::Unanswered);
            } else {
                handoff.reviewed = true;
                state.advance(now);
            }
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }

    pub fn present(&self) {
        let mut state = self.gate.state();
        if state.viewer == Some(self.id) {
            state.viewer_available = true;
        }
    }

    pub fn away(&self) {
        let mut state = self.gate.state();
        if state.viewer == Some(self.id) {
            state.viewer_available = false;
        }
        if let Some(handoff) = &mut state.handoff
            && handoff.reviewer == Some(self.id)
        {
            handoff.reviewer = None;
            state.advance(Instant::now());
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }

    pub fn disconnect(&self) {
        self.away();
        let mut state = self.gate.state();
        if state.viewer == Some(self.id) {
            state.viewer = None;
            state.phase = None;
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.disconnect();
    }
}

pub struct PendingApproval {
    gate: Arc<Gate>,
    id: u64,
}

/// An unreviewed request completes its claim with no decision. This is
/// distinct from a prompt error, which could make a dropped claim retryable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalReady {
    Prompt,
    Unreviewed,
    Expired,
}

impl PendingApproval {
    pub fn skipped(&self) -> bool {
        self.gate.state().requests[&self.id] == Permission::Unanswered
    }

    pub async fn ready(&self, expires_at: i64) -> ApprovalReady {
        loop {
            let changed = self.gate.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let now = Instant::now();
            let (permission, release) = {
                let mut state = self.gate.state();
                state.advance(now);
                (state.requests[&self.id], state.release_at())
            };
            match permission {
                Permission::Prompt if remaining_until(expires_at).is_none() => {
                    return ApprovalReady::Expired;
                }
                Permission::Prompt => return ApprovalReady::Prompt,
                Permission::Unanswered => return ApprovalReady::Unreviewed,
                Permission::Hold => {
                    let Some(remaining) = remaining_until(expires_at) else {
                        return ApprovalReady::Expired;
                    };
                    let wait = release.map_or(remaining, |until| {
                        remaining.min(until.saturating_duration_since(now))
                    });
                    let _ = tokio::time::timeout(wait, changed).await;
                }
            }
        }
    }
}

impl Drop for PendingApproval {
    fn drop(&mut self) {
        let mut state = self.gate.state();
        state.requests.remove(&self.id);
        if state.requests.is_empty() {
            state.handoff = None;
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Arc<Gate>, Viewer, u64) {
        let gate = Arc::new(Gate::default());
        let viewer = gate.connect().unwrap();
        let attempt = viewer.begin_unlock(viewer.may_prepare().unwrap()).unwrap();
        (gate, viewer, attempt)
    }

    fn expires() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp() + 60
    }

    #[tokio::test(start_paused = true)]
    async fn quit_crash_and_escape_only_wait_for_a_real_touch() {
        for (success, touched, ends) in [
            (true, true, true),
            (true, true, false),
            (false, true, true),
            (false, false, false),
        ] {
            let (gate, viewer, attempt) = setup();
            if !touched {
                viewer.lock();
            }
            gate.finish_unlock(attempt, success, touched);
            if ends {
                viewer.disconnect();
            } else {
                drop(viewer);
            }
            let at = Instant::now();
            assert_eq!(
                gate.register().ready(expires()).await,
                ApprovalReady::Prompt
            );
            assert_eq!(
                at.elapsed(),
                if touched { TOUCH_GRACE } else { Duration::ZERO }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_unlock_is_abandoned_and_later_requests_prompt() {
        let (gate, viewer, attempt) = setup();
        let held = gate.register();
        viewer.disconnect();
        let at = Instant::now();
        assert_eq!(held.ready(expires()).await, ApprovalReady::Prompt);
        assert_eq!(at.elapsed(), CANCEL_LIMIT);
        for _ in 0..2 {
            assert_eq!(
                gate.register().ready(expires()).await,
                ApprovalReady::Prompt
            );
        }
        drop(held);
        let next = gate.connect().unwrap();
        assert!(next.begin_unlock(next.may_prepare().unwrap()).is_none());
        assert!(!gate.finish_unlock(attempt, true, true));
        assert!(next.begin_unlock(next.may_prepare().unwrap()).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn handoff_releases_after_ten_seconds_and_escape_cannot_skip_it() {
        let (gate, viewer, attempt) = setup();
        let first = gate.register();
        let second = gate.register();
        viewer.lock();
        assert!(!gate.finish_unlock(attempt, false, false));
        let at = Instant::now();
        assert_eq!(first.ready(expires()).await, ApprovalReady::Prompt);
        assert_eq!(at.elapsed(), REVIEW_LIMIT);
        assert_eq!(second.ready(expires()).await, ApprovalReady::Prompt);
    }

    #[tokio::test(start_paused = true)]
    async fn only_skip_for_the_current_handoff_answers_without_prompting() {
        let (gate, viewer, attempt) = setup();
        let first = gate.register();
        let second = gate.register();
        let Phase::Handoff(token) = viewer.phase() else {
            panic!("handoff must be visible")
        };
        viewer.handoff_action(token + 1, true);
        assert!(!first.skipped());
        assert_eq!(second.ready(0).await, ApprovalReady::Expired);
        viewer.handoff_action(token, true);
        assert_eq!(first.ready(expires()).await, ApprovalReady::Unreviewed);
        assert!(!gate.finish_unlock(attempt, false, false));
        assert_eq!(
            gate.register().ready(expires()).await,
            ApprovalReady::Prompt
        );
    }

    #[tokio::test(start_paused = true)]
    async fn review_cannot_start_signing_before_cancellation_finishes() {
        let (gate, viewer, attempt) = setup();
        let held = gate.register();
        let Phase::Handoff(token) = viewer.phase() else {
            panic!("handoff must be visible")
        };
        viewer.handoff_action(token, false);
        assert_eq!(viewer.phase(), Phase::Handoff(token));
        assert!(!gate.finish_unlock(attempt, true, true));
        assert_eq!(held.ready(expires()).await, ApprovalReady::Prompt);
    }

    #[tokio::test(start_paused = true)]
    async fn completion_crossing_the_timeout_does_not_stick_in_unlocked() {
        let (gate, viewer, attempt) = setup();
        assert!(gate.finish_unlock(attempt, true, true));
        viewer.timeout_unlock(attempt);
        assert_eq!(viewer.phase(), Phase::Idle);
        assert_eq!(
            gate.register().ready(expires()).await,
            ApprovalReady::Prompt
        );
    }

    #[test]
    fn pending_requests_and_a_second_viewer_exclude_an_unlock() {
        let gate = Arc::new(Gate::default());
        let pending = gate.register();
        let viewer = gate.connect().unwrap();
        assert_eq!(viewer.phase(), Phase::ApprovalWaiting);
        assert!(viewer.may_prepare().is_none());
        assert!(gate.connect().is_none());
        drop(pending);
        let epoch = viewer.may_prepare().unwrap();
        drop(gate.register());
        assert!(viewer.begin_unlock(epoch).is_none());
    }
}
