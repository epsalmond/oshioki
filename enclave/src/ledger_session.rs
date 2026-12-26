//! Decides which screens may reach the Ledger window. Safe and free of
//! `AppKit`, so its rules are tested on every platform.

/// Identifies one unlock the user asked for, numbered like
/// `PromptCanceller::begin`: each new one makes every earlier one stale.
/// Whatever answers an unlock names it, so a late answer can neither open a
/// window that has since locked nor cancel the unlock that replaced it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnlockAttempt(u64);

#[cfg(target_os = "macos")]
impl UnlockAttempt {
    pub fn number(self) -> u64 {
        self.0
    }

    pub fn from_number(number: u64) -> Self {
        Self(number)
    }
}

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
    /// The newest attempt's number.
    attempt: u64,
    /// Whether that attempt is still wanted: the user is waiting for it, or
    /// reading under it.
    live: bool,
    pending: Option<Pending<T, U>>,
}

impl<T, U> Default for Session<T, U> {
    fn default() -> Self {
        Self {
            attempt: 0,
            live: false,
            pending: None,
        }
    }
}

impl<T, U> Session<T, U> {
    /// Starts an attempt. There is none to start while a cover waits to be
    /// shown, because the user pressed a button on a screen already replaced,
    /// perhaps by a request.
    pub fn begin(&mut self) -> Option<UnlockAttempt> {
        if self.is_covering() {
            return None;
        }
        self.attempt = self.attempt.wrapping_add(1);
        self.live = true;
        Some(UnlockAttempt(self.attempt))
    }

    /// Whether the user is waiting for an unlock or reading under one.
    pub fn is_live(&self) -> bool {
        self.live
    }

    /// Whether a screen without contents waits to be shown.
    pub fn is_covering(&self) -> bool {
        matches!(self.pending, Some(Pending::Covered(_)))
    }

    fn wants(&self, attempt: UnlockAttempt) -> bool {
        self.live && self.attempt == attempt.0
    }

    /// The window locked itself. Contents already on their way are dropped.
    /// Returns whether that ended an attempt.
    pub fn locked(&mut self) -> bool {
        if !self.is_covering() {
            self.pending = None;
        }
        std::mem::take(&mut self.live)
    }

    #[cfg(target_os = "macos")]
    pub fn discard(&mut self) {
        self.live = false;
        self.pending = None;
    }

    /// Always shown, and ends whatever attempt there is.
    pub fn cover(&mut self, screen: T) {
        self.live = false;
        self.pending = Some(Pending::Covered(screen));
    }

    /// Ends `attempt` with a screen that has no contents. Like the two below,
    /// it drops the screen and returns false when `attempt` is stale.
    pub fn ended(&mut self, attempt: UnlockAttempt, screen: T) -> bool {
        let wanted = self.wants(attempt);
        if wanted {
            self.cover(screen);
        }
        wanted
    }

    pub fn unlocking(&mut self, attempt: UnlockAttempt, screen: T) -> bool {
        let wanted = self.wants(attempt);
        if wanted {
            self.pending = Some(Pending::Unlocking(screen));
        }
        wanted
    }

    pub fn unlocked(&mut self, attempt: UnlockAttempt, contents: U) -> bool {
        let wanted = self.wants(attempt);
        if wanted {
            self.pending = Some(Pending::Unlocked(contents));
        }
        wanted
    }

    pub fn take(&mut self) -> Option<Pending<T, U>> {
        self.pending.take()
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::{Pending, Session, UnlockAttempt};

    type Test = Session<&'static str, Rc<()>>;

    fn begin(session: &mut Test) -> UnlockAttempt {
        session.begin().expect("nothing is waiting to be shown")
    }

    /// What the window would show next, once.
    fn shown(session: &mut Test) -> Option<&'static str> {
        session.take().map(|pending| match pending {
            Pending::Covered(screen) | Pending::Unlocking(screen) => screen,
            Pending::Unlocked(_) => "contents",
        })
    }

    /// Sends a success and proves that a refused one left nothing behind.
    fn success(session: &mut Test, attempt: UnlockAttempt) -> bool {
        let contents = Rc::new(());
        let accepted = session.unlocked(attempt, Rc::clone(&contents));
        assert_eq!(
            Rc::strong_count(&contents),
            if accepted { 2 } else { 1 },
            "refused contents are dropped at once"
        );
        accepted
    }

    fn open(session: &mut Test) -> UnlockAttempt {
        let attempt = begin(session);
        assert!(session.unlocking(attempt, "touch"));
        assert!(success(session, attempt));
        assert_eq!(shown(session), Some("contents"));
        attempt
    }

    #[test]
    fn attempts_are_numbered_like_prompts() {
        let mut session = Test::default();
        assert_eq!(begin(&mut session), UnlockAttempt(1));
        assert_eq!(begin(&mut session), UnlockAttempt(2));
        session.attempt = u64::MAX;
        assert_eq!(begin(&mut session), UnlockAttempt(0));
    }

    #[test]
    fn a_late_answer_before_the_next_unlock_does_not_stop_it() {
        let mut session = Test::default();
        let first = begin(&mut session);
        assert!(session.locked(), "the user cancelled");
        assert!(!session.ended(first, "locked"));
        assert!(!session.ended(first, "refused"));
        assert!(!session.unlocking(first, "touch"));
        assert!(!success(&mut session, first));
        assert!(shown(&mut session).is_none());

        let second = begin(&mut session);
        assert!(session.unlocking(second, "touch"));
        assert!(success(&mut session, second));
        assert_eq!(shown(&mut session), Some("contents"));
    }

    #[test]
    fn a_late_answer_after_the_next_unlock_does_not_end_it() {
        let mut session = Test::default();
        let first = begin(&mut session);
        assert!(session.locked(), "the user cancelled");
        let second = begin(&mut session);
        assert!(!session.ended(first, "locked"));
        assert!(!session.ended(first, "refused"));
        assert!(!session.unlocking(first, "touch"));
        assert!(!success(&mut session, first));
        assert!(shown(&mut session).is_none());
        assert!(session.is_live());

        assert!(session.unlocking(second, "touch"));
        assert!(!session.ended(first, "locked"));
        assert_eq!(shown(&mut session), Some("touch"));
        assert!(success(&mut session, second));
        assert!(!session.ended(first, "locked"));
        assert_eq!(shown(&mut session), Some("contents"));
        assert!(success(&mut session, second), "contents can be refreshed");
    }

    #[test]
    fn a_success_after_any_lock_is_stale() {
        let locks: [fn(&mut Test, UnlockAttempt); 4] = [
            |session, _| assert!(session.locked()),
            |session, _| session.cover("locked"),
            |session, _| session.cover("approval waiting"),
            |session, attempt| assert!(session.ended(attempt, "refused")),
        ];
        for lock in locks {
            // While waiting for the touch, with contents on their way, and
            // while reading.
            for stage in 0..3 {
                let mut session = Test::default();
                let attempt = begin(&mut session);
                assert!(stage == 0 || success(&mut session, attempt));
                assert!(stage < 2 || shown(&mut session).is_some());
                lock(&mut session, attempt);
                assert!(!success(&mut session, attempt));
                assert!(!session.unlocking(attempt, "touch"));
                assert!(!session.ended(attempt, "refused"));
                assert!(!session.is_live());
                assert!(!matches!(session.take(), Some(Pending::Unlocked(_))));
            }
        }
    }

    #[test]
    fn a_lock_without_an_attempt_always_applies() {
        let mut session = Test::default();
        session.cover("locked");
        assert_eq!(shown(&mut session), Some("locked"));

        // During a new attempt, before and after the owner has answered it.
        let first = begin(&mut session);
        assert!(session.locked());
        let second = begin(&mut session);
        session.cover("locked");
        assert_eq!(shown(&mut session), Some("locked"));
        assert!(!session.unlocking(second, "touch"));
        assert!(!success(&mut session, first));
        assert!(!success(&mut session, second));

        open(&mut session);
        session.cover("locked");
        assert_eq!(shown(&mut session), Some("locked"));
        assert!(!session.is_live());
    }

    #[test]
    fn a_request_is_not_replaced_by_a_late_answer() {
        let mut session = Test::default();
        let attempt = begin(&mut session);
        session.cover("approval waiting");
        assert!(!session.ended(attempt, "refused"));
        assert!(!session.locked(), "the attempt had already ended");
        assert!(session.begin().is_none(), "the button is already covered");
        assert!(!session.is_live());
        assert_eq!(shown(&mut session), Some("approval waiting"));
    }
}
