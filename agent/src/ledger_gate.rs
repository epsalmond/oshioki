//! Arbitration between a Ledger viewer and native approval claims.
//!
//! The state lock protects only numbers and flags. Disk access, terminal
//! inspection, socket writes and `LocalAuthentication` all run outside it.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use tokio::sync::Notify;

use crate::remaining_until;

pub const UNLOCK_LIMIT: Duration = Duration::from_secs(30);
pub(crate) const TOUCH_GRACE: Duration = Duration::from_secs(3);
const HANDOFF_LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Unlocking(u64),
    Unlocked(u64),
    Handoff,
    ApprovalWaiting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Permission {
    Prompt,
    Hold(Instant),
    Unanswered,
}

struct Handoff {
    until: Instant,
    reviewed: bool,
}

#[derive(Default)]
struct State {
    next: u64,
    viewer: Option<u64>,
    // The blocking call can outlive the screen or viewer that started it.
    running: Option<u64>,
    phase: Option<Phase>,
    touch_ended: Option<Instant>,
    handoff: Option<Handoff>,
    handoff_consumed: bool,
    approval_epoch: u64,
    requests: HashMap<u64, Permission>,
}

impl State {
    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn phase(&self) -> Phase {
        if self.handoff.is_some() {
            Phase::Handoff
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
        self.handoff_consumed = false;
        self.phase = Some(Phase::Unlocking(attempt));
        Some(attempt)
    }

    fn register(&mut self, now: Instant) -> u64 {
        self.advance(now);
        self.approval_epoch += 1;
        let recent_touch = self
            .touch_ended
            .is_some_and(|ended| now.saturating_duration_since(ended) < TOUCH_GRACE);
        if self.handoff.is_none()
            && !self.handoff_consumed
            && self.viewer.is_some()
            && self.requests.is_empty()
            && (self.running.is_some() || recent_touch)
        {
            self.handoff = Some(Handoff {
                until: now + HANDOFF_LIMIT,
                reviewed: false,
            });
        }
        self.phase = None;
        let permission = if let Some(handoff) = &self.handoff {
            Permission::Hold(handoff.until)
        } else if self.running.is_some() || recent_touch {
            // A vanished viewer cannot review. A stuck unlock must never
            // overlap native signing, even after the hold has ended.
            Permission::Unanswered
        } else {
            Permission::Prompt
        };
        let request = self.number();
        self.requests.insert(request, permission);
        request
    }

    fn finish(&mut self, attempt: u64, success: bool, now: Instant) -> bool {
        if self.running != Some(attempt) {
            return false;
        }
        self.running = None;
        self.touch_ended = Some(now);
        let wanted = self.phase == Some(Phase::Unlocking(attempt));
        if wanted {
            self.phase = success.then_some(Phase::Unlocked(attempt));
        }
        self.advance(now);
        wanted
    }

    fn advance(&mut self, now: Instant) {
        if let Some(handoff) = &self.handoff {
            if now >= handoff.until {
                self.end_handoff(Permission::Unanswered);
            } else if handoff.reviewed && self.running.is_none() {
                self.end_handoff(Permission::Prompt);
            }
        }
    }

    fn end_handoff(&mut self, permission: Permission) {
        if self.handoff.take().is_some() {
            self.handoff_consumed = true;
            if permission == Permission::Prompt {
                self.touch_ended = None;
            }
            for held in self.requests.values_mut() {
                if matches!(held, Permission::Hold(_)) {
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
    pub fn finish_unlock(&self, attempt: u64, success: bool) -> bool {
        let accepted = self.state().finish(attempt, success, Instant::now());
        self.changed.notify_waiters();
        accepted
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
            state.end_handoff(Permission::Unanswered);
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }

    pub fn review(&self) {
        let mut state = self.gate.state();
        if state.viewer == Some(self.id)
            && let Some(handoff) = &mut state.handoff
        {
            handoff.reviewed = true;
            state.advance(Instant::now());
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }

    pub fn disconnect(&self) {
        let mut state = self.gate.state();
        if state.viewer == Some(self.id) {
            state.viewer = None;
            state.phase = None;
            state.end_handoff(Permission::Unanswered);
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
}

impl PendingApproval {
    pub fn requires_review(&self) -> bool {
        let state = self.gate.state();
        state.requests[&self.id] != Permission::Prompt
    }

    pub async fn ready(&self, expires_at: i64) -> ApprovalReady {
        loop {
            let changed = self.gate.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let now = Instant::now();
            let permission = {
                let mut state = self.gate.state();
                state.advance(now);
                state.requests[&self.id]
            };
            match permission {
                Permission::Prompt => return ApprovalReady::Prompt,
                Permission::Unanswered => return ApprovalReady::Unreviewed,
                Permission::Hold(until) => {
                    let Some(remaining) = remaining_until(expires_at) else {
                        return ApprovalReady::Unreviewed;
                    };
                    let wait = remaining.min(until.saturating_duration_since(now));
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
            state.end_handoff(Permission::Unanswered);
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attached() -> (Arc<Gate>, Viewer) {
        let gate = Arc::new(Gate::default());
        let viewer = gate.connect().unwrap();
        (gate, viewer)
    }

    fn begin(viewer: &Viewer) -> u64 {
        viewer.begin_unlock(viewer.may_prepare().unwrap()).unwrap()
    }

    fn expires() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp() + 60
    }

    #[tokio::test]
    async fn request_first_refuses_the_open_without_reserving_a_touch() {
        let (gate, viewer) = attached();
        let request = gate.register();
        assert_eq!(viewer.phase(), Phase::ApprovalWaiting);
        assert!(viewer.may_prepare().is_none());
        assert_eq!(request.ready(expires()).await, ApprovalReady::Prompt);
        drop(request);
        assert_eq!(viewer.phase(), Phase::Idle);
        assert!(gate.state().running.is_none());
    }

    #[tokio::test]
    async fn two_requests_share_a_handoff_and_late_success_opens_nothing() {
        let (gate, viewer) = attached();
        let attempt = begin(&viewer);
        let first = gate.register();
        assert_eq!(viewer.phase(), Phase::Handoff);
        let second = gate.register();
        assert!(first.requires_review() && second.requires_review());
        viewer.review();
        assert_eq!(
            viewer.phase(),
            Phase::Handoff,
            "review cannot bypass cancellation"
        );
        assert!(!gate.finish_unlock(attempt, true));
        assert_eq!(viewer.phase(), Phase::ApprovalWaiting);
        assert_eq!(first.ready(expires()).await, ApprovalReady::Prompt);
        assert_eq!(second.ready(expires()).await, ApprovalReady::Prompt);
    }

    #[tokio::test]
    async fn a_request_during_cancellation_is_held_and_disconnect_skips_it() {
        let (gate, viewer) = attached();
        let attempt = begin(&viewer);
        viewer.lock();
        let claim = gate.register();
        assert_eq!(viewer.phase(), Phase::Handoff);
        viewer.disconnect();
        assert_eq!(claim.ready(expires()).await, ApprovalReady::Unreviewed);
        let replacement = gate.connect().unwrap();
        assert!(replacement.may_prepare().is_none());
        assert!(!gate.finish_unlock(attempt, true));
        drop(claim);
        let next = begin(&replacement);
        assert!(!gate.finish_unlock(attempt, true));
        assert_eq!(replacement.phase(), Phase::Unlocking(next));
    }

    #[tokio::test]
    async fn a_hung_cancel_expires_the_group_and_cannot_keep_starting_new_handoffs() {
        let (gate, viewer) = attached();
        let attempt = begin(&viewer);
        let claim = gate.register();
        let at = Instant::now();
        gate.state().advance(at + HANDOFF_LIMIT);
        assert_eq!(claim.ready(expires()).await, ApprovalReady::Unreviewed);
        drop(claim);
        assert_eq!(
            gate.register().ready(expires()).await,
            ApprovalReady::Unreviewed
        );
        assert!(!gate.finish_unlock(attempt, false));
        gate.state().touch_ended = at.checked_sub(TOUCH_GRACE);
        assert_eq!(
            gate.register().ready(expires()).await,
            ApprovalReady::Prompt
        );
    }

    #[tokio::test]
    async fn short_grace_holds_a_request_but_an_ordinary_open_view_locks_without_review() {
        for (elapsed, phase) in [
            (Duration::ZERO, Phase::Handoff),
            (TOUCH_GRACE, Phase::ApprovalWaiting),
        ] {
            let (gate, viewer) = attached();
            let attempt = begin(&viewer);
            assert!(gate.finish_unlock(attempt, true));
            gate.state().touch_ended = Instant::now().checked_sub(elapsed);
            let request = gate.register();
            assert_eq!(viewer.phase(), phase);
            assert!(!gate.is_unlocked(attempt));
            if phase == Phase::Handoff {
                assert!(request.requires_review());
                viewer.lock();
                assert_eq!(request.ready(expires()).await, ApprovalReady::Unreviewed);
            } else {
                assert_eq!(request.ready(expires()).await, ApprovalReady::Prompt);
            }
        }
    }

    #[test]
    fn a_mac_viewer_and_a_cli_viewer_compete_for_the_same_slot() {
        let (gate, first) = attached();
        assert!(gate.connect().is_none());
        first.disconnect();
        let second = gate.connect().unwrap();
        let attempt = begin(&second);
        first.lock();
        drop(first);
        assert_eq!(second.phase(), Phase::Unlocking(attempt));
    }

    #[test]
    fn a_request_that_started_and_finished_during_preflight_consumes_that_open() {
        let (gate, viewer) = attached();
        let epoch = viewer.may_prepare().unwrap();
        drop(gate.register());
        assert!(viewer.begin_unlock(epoch).is_none());
    }
}
