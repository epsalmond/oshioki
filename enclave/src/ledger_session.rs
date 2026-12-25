//! Decides which screens may reach the Ledger window. Safe and free of
//! `AppKit`, so its rules are tested on every platform.

/// Identifies one unlock the user asked for. Contents must name the attempt
/// that produced them, so a late success can never open a window that has
/// since locked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnlockAttempt(u64);

/// One screen waiting to be shown.
pub enum Pending<T, U> {
    /// Nothing private.
    Covered(T),
    /// Nothing private, and only meaningful while an unlock is wanted.
    Unlocking(T),
    Unlocked(U),
}

/// The newest screen wins. An older one that was never shown is dropped, which
/// also wipes it.
pub struct Session<T, U> {
    issued: u64,
    live: Option<UnlockAttempt>,
    pending: Option<Pending<T, U>>,
}

impl<T, U> Default for Session<T, U> {
    fn default() -> Self {
        Self {
            issued: 0,
            live: None,
            pending: None,
        }
    }
}

impl<T, U> Session<T, U> {
    pub fn unlock_requested(&mut self) -> UnlockAttempt {
        self.issued += 1;
        let attempt = UnlockAttempt(self.issued);
        self.live = Some(attempt);
        attempt
    }

    /// The window locked itself. Contents already on their way are dropped.
    pub fn locked(&mut self) {
        self.live = None;
        if !matches!(self.pending, Some(Pending::Covered(_))) {
            self.pending = None;
        }
    }

    pub fn cover(&mut self, screen: T) {
        self.live = None;
        self.pending = Some(Pending::Covered(screen));
    }

    /// Returns whether an unlock is still wanted.
    pub fn unlocking(&mut self, screen: T) -> bool {
        if self.live.is_some() {
            self.pending = Some(Pending::Unlocking(screen));
        }
        self.live.is_some()
    }

    /// Returns whether the contents belong to the live attempt. If not, they
    /// are dropped here.
    pub fn unlocked(&mut self, attempt: UnlockAttempt, contents: U) -> bool {
        let accepted = self.live == Some(attempt);
        if accepted {
            self.pending = Some(Pending::Unlocked(contents));
        }
        accepted
    }

    pub fn take(&mut self) -> Option<Pending<T, U>> {
        self.pending.take()
    }
}

#[cfg(test)]
mod tests {
    use super::{Pending, Session};

    type Test = Session<&'static str, &'static str>;

    #[test]
    fn contents_need_the_attempt_the_user_started() {
        let mut session = Test::default();
        let first = session.unlock_requested();
        assert!(session.unlocking("touch"));
        session.locked();
        assert!(session.take().is_none(), "the lock drops the stale screen");
        assert!(!session.unlocking("touch"));
        assert!(!session.unlocked(first, "late"));

        let second = session.unlock_requested();
        assert!(
            !session.unlocked(first, "late"),
            "a new unlock must not admit the old one's success"
        );
        assert!(session.unlocked(second, "history"));
        assert!(matches!(session.take(), Some(Pending::Unlocked("history"))));
        assert!(session.unlocked(second, "refreshed"));
    }

    #[test]
    fn a_lock_or_a_request_beats_contents_on_their_way() {
        let mut session = Test::default();
        let attempt = session.unlock_requested();
        assert!(session.unlocked(attempt, "history"));
        session.locked();
        assert!(session.take().is_none());

        let attempt = session.unlock_requested();
        assert!(session.unlocked(attempt, "history"));
        session.cover("approval waiting");
        assert!(!session.unlocked(attempt, "history"));
        session.locked();
        assert!(matches!(
            session.take(),
            Some(Pending::Covered("approval waiting"))
        ));
    }
}
