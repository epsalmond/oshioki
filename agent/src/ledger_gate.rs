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
    Handoff(u64, usize),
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

/// How a history unlock call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sheet {
    /// macOS was never asked for a touch.
    NotShown,
    /// The sheet went away with no touch reported. A finger may still be on
    /// its way: macOS can cancel a sheet before it reports the touch.
    Ended,
    Touched,
}

struct Touch {
    ended: Instant,
    skipped: bool,
    reported: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) enum ViewerKind {
    #[default]
    Terminal,
    #[cfg(any(target_os = "macos", test))]
    Window,
}

#[derive(Default)]
struct State {
    next: u64,
    viewer: Option<u64>,
    viewer_kind: ViewerKind,
    viewer_available: bool,
    running: Option<u64>,
    abandon_at: Option<Instant>,
    abandoned: bool,
    skipped_unlock: bool,
    phase: Option<Phase>,
    touch: Option<Touch>,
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
            let waiting = self
                .requests
                .values()
                .filter(|&&permission| permission == Permission::Hold)
                .count();
            Phase::Handoff(handoff.id, waiting)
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
        self.skipped_unlock = false;
        self.abandon_at = None;
        self.phase = Some(Phase::Unlocking(attempt));
        Some(attempt)
    }

    fn register(&mut self, now: Instant) -> u64 {
        self.advance(now);
        self.approval_epoch += 1;
        let recent = self
            .touch
            .as_ref()
            .filter(|touch| now < touch.ended + TOUCH_GRACE);
        let running = self.running.is_some() && !self.abandoned;
        if self.handoff.is_none() && (running || recent.is_some()) {
            // A skip covers its own unlock. Opening Ledger again starts afresh.
            let after_skip = if running {
                self.skipped_unlock
            } else {
                recent.is_some_and(|touch| touch.skipped)
            };
            // With no unlock left to cancel and no touch reported, the request
            // waits out the grace and then opens without asking for a review.
            let reviewable = running || recent.is_some_and(|touch| touch.reported);
            let ready_at = if running {
                let until = self.abandon_at.unwrap_or(now + CANCEL_LIMIT);
                self.abandon_at = Some(until);
                until
            } else {
                recent.map_or(now, |touch| touch.ended)
            };
            self.handoff = Some(Handoff {
                id: self.number(),
                reviewer: self
                    .viewer
                    .filter(|_| self.viewer_available && reviewable && !after_skip),
                abandoned: false,
                ready_at,
                reviewed: false,
            });
        } else if self
            .handoff
            .as_ref()
            .is_some_and(|handoff| !handoff.abandoned && handoff.reviewer.is_some())
        {
            let token = self.number();
            if let Some(handoff) = &mut self.handoff {
                handoff.id = token;
            }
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

    fn finish(&mut self, attempt: u64, success: bool, sheet: Sheet, now: Instant) -> bool {
        self.advance(now);
        if self.running != Some(attempt) {
            return false;
        }
        self.running = None;
        let abandoned = std::mem::take(&mut self.abandoned);
        self.abandon_at = None;
        if sheet != Sheet::NotShown {
            self.touch = Some(Touch {
                ended: now,
                skipped: self.skipped_unlock,
                reported: sheet == Sheet::Touched,
            });
        }
        if abandoned {
            return false;
        }
        if let Some(handoff) = &mut self.handoff {
            handoff.ready_at = now;
        }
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
        } else if handoff.abandoned || handoff.reviewed {
            Some(handoff.ready_at)
        } else if handoff.reviewer.is_none() {
            // The OS can cancel a sheet before it reports a touch. Give the
            // finger time to leave the sensor after the call ends either way.
            Some(handoff.ready_at + TOUCH_GRACE)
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
            if permission == Permission::Unanswered {
                self.skipped_unlock = self.running.is_some();
                if let Some(touch) = &mut self.touch {
                    touch.skipped = true;
                }
            }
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
        self.connect_viewer(ViewerKind::Terminal).ok()
    }

    pub(crate) fn connect_viewer(self: &Arc<Self>, kind: ViewerKind) -> Result<Viewer, ViewerKind> {
        let mut state = self.state();
        if state.viewer.is_some() {
            return Err(state.viewer_kind);
        }
        let id = state.number();
        state.viewer = Some(id);
        state.viewer_kind = kind;
        state.viewer_available = true;
        Ok(Viewer {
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
    pub fn finish_unlock(&self, attempt: u64, success: bool, sheet: Sheet) -> bool {
        let accepted = self.state().finish(attempt, success, sheet, Instant::now());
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
        self.state().touch = None;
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
            state.approval_epoch += 1;
        }
        drop(state);
        self.gate.changed.notify_waiters();
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn timeout_unlock(&self, attempt: u64) {
        let mut state = self.gate.state();
        // Completion may cross the timeout after the viewer checks its phase.
        if state.viewer == Some(self.id)
            && (state.running == Some(attempt) || state.phase == Some(Phase::Unlocked(attempt)))
        {
            state.phase = None;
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
        if state.requests.remove(&self.id) == Some(Permission::Hold)
            && !state
                .requests
                .values()
                .any(|&permission| permission == Permission::Hold)
        {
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
    async fn quit_crash_and_escape_wait_whenever_a_sheet_was_shown() {
        for (success, sheet, ends) in [
            (true, Sheet::Touched, true),
            (true, Sheet::Touched, false),
            (false, Sheet::Touched, true),
            (false, Sheet::Ended, true),
            (false, Sheet::Ended, false),
            (false, Sheet::NotShown, false),
        ] {
            let (gate, viewer, attempt) = setup();
            if sheet != Sheet::Touched {
                viewer.lock();
            }
            gate.finish_unlock(attempt, success, sheet);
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
                if sheet == Sheet::NotShown {
                    Duration::ZERO
                } else {
                    TOUCH_GRACE
                }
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
        assert!(!gate.finish_unlock(attempt, true, Sheet::Touched));
        assert!(next.begin_unlock(next.may_prepare().unwrap()).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn leaving_waits_after_a_cancelled_unlock_even_without_a_touch() {
        for leaves_before_end in [false, true] {
            let (gate, viewer, attempt) = setup();
            let held = gate.register();
            if leaves_before_end {
                viewer.away();
            }
            assert!(!gate.finish_unlock(attempt, false, Sheet::Ended));
            if !leaves_before_end {
                viewer.away();
            }
            let ended = Instant::now();
            assert_eq!(held.ready(expires()).await, ApprovalReady::Prompt);
            assert_eq!(ended.elapsed(), TOUCH_GRACE);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_after_an_untouched_escape_waits_without_asking_for_review() {
        let (gate, viewer, attempt) = setup();
        viewer.lock();
        assert!(!gate.finish_unlock(attempt, false, Sheet::Ended));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let arrived = Instant::now();
        let held = gate.register();
        assert_eq!(viewer.phase(), Phase::ApprovalWaiting);
        assert_eq!(held.ready(expires()).await, ApprovalReady::Prompt);
        assert_eq!(arrived.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn reopening_right_after_a_skip_offers_review_again() {
        let (gate, viewer, attempt) = setup();
        let first = gate.register();
        let Phase::Handoff(token, _) = viewer.phase() else {
            panic!("missing handoff")
        };
        assert!(!gate.finish_unlock(attempt, false, Sheet::Ended));
        viewer.handoff_action(token, true);
        assert_eq!(first.ready(expires()).await, ApprovalReady::Unreviewed);
        drop(first);
        let again = viewer.begin_unlock(viewer.may_prepare().unwrap()).unwrap();
        let second = gate.register();
        assert!(matches!(viewer.phase(), Phase::Handoff(_, 1)));
        assert!(!gate.finish_unlock(again, false, Sheet::Ended));
        let at = Instant::now();
        assert_eq!(second.ready(expires()).await, ApprovalReady::Prompt);
        assert_eq!(at.elapsed(), REVIEW_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn withdrawing_the_interrupting_request_keeps_the_grace_for_the_next() {
        let (gate, _viewer, attempt) = setup();
        drop(gate.register());
        assert!(!gate.finish_unlock(attempt, false, Sheet::Ended));
        let at = Instant::now();
        assert_eq!(
            gate.register().ready(expires()).await,
            ApprovalReady::Prompt
        );
        assert_eq!(at.elapsed(), TOUCH_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_handoff_releases_at_the_cancellation_limit_even_with_a_viewer() {
        let (gate, _viewer, _) = setup();
        let at = Instant::now();
        assert_eq!(
            gate.register().ready(expires()).await,
            ApprovalReady::Prompt
        );
        assert_eq!(at.elapsed(), CANCEL_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn handoff_releases_after_ten_seconds_and_escape_cannot_skip_it() {
        let (gate, viewer, attempt) = setup();
        let first = gate.register();
        let second = gate.register();
        viewer.lock();
        assert!(!gate.finish_unlock(attempt, false, Sheet::Ended));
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
        let Phase::Handoff(token, _) = viewer.phase() else {
            panic!("handoff must be visible")
        };
        viewer.handoff_action(token + 1, true);
        assert!(!first.skipped());
        assert_eq!(second.ready(0).await, ApprovalReady::Expired);
        viewer.handoff_action(token, true);
        assert_eq!(first.ready(expires()).await, ApprovalReady::Unreviewed);
        assert!(!gate.finish_unlock(attempt, false, Sheet::Ended));
        let at = Instant::now();
        assert_eq!(
            gate.register().ready(expires()).await,
            ApprovalReady::Prompt
        );
        assert_eq!(at.elapsed(), TOUCH_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn review_cannot_start_signing_before_cancellation_finishes() {
        let (gate, viewer, attempt) = setup();
        let held = gate.register();
        let Phase::Handoff(token, _) = viewer.phase() else {
            panic!("handoff must be visible")
        };
        viewer.handoff_action(token, false);
        assert_eq!(viewer.phase(), Phase::Handoff(token, 1));
        assert!(!gate.finish_unlock(attempt, true, Sheet::Touched));
        assert_eq!(held.ready(expires()).await, ApprovalReady::Prompt);
    }

    #[tokio::test(start_paused = true)]
    async fn completion_crossing_the_timeout_still_starts_touch_grace() {
        for timeout_first in [false, true] {
            let (gate, viewer, attempt) = setup();
            if timeout_first {
                viewer.timeout_unlock(attempt);
                assert!(!gate.finish_unlock(attempt, true, Sheet::Touched));
            } else {
                assert!(gate.finish_unlock(attempt, true, Sheet::Touched));
                viewer.timeout_unlock(attempt);
            }
            assert_eq!(viewer.phase(), Phase::Idle);
            viewer.away();
            let start = Instant::now();
            assert_eq!(
                gate.register().ready(expires()).await,
                ApprovalReady::Prompt
            );
            assert_eq!(start.elapsed(), TOUCH_GRACE);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn skip_ends_only_its_group_and_later_requests_wait_out_touch_grace() {
        for skip_first in [false, true] {
            let (gate, viewer, attempt) = setup();
            let first = gate.register();
            let Phase::Handoff(token, _) = viewer.phase() else {
                panic!("missing handoff")
            };
            if skip_first {
                viewer.handoff_action(token, true);
            }
            assert!(!gate.finish_unlock(attempt, false, Sheet::Touched));
            if !skip_first {
                viewer.handoff_action(token, true);
            }
            assert_eq!(first.ready(expires()).await, ApprovalReady::Unreviewed);

            tokio::time::sleep(Duration::from_secs(1)).await;
            let arrived = Instant::now();
            let second = gate.register();
            assert_eq!(viewer.phase(), Phase::ApprovalWaiting);
            assert_eq!(second.ready(expires()).await, ApprovalReady::Prompt);
            assert_eq!(
                arrived.elapsed(),
                TOUCH_GRACE.saturating_sub(Duration::from_secs(1))
            );
        }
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
