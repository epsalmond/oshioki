//! The terminal Ledger: the same sections, labels and receipts as the Mac
//! window, drawn from the same [`crate::ledger_view`].
//!
//! Nothing starts this yet. The design prototype drives it with invented data
//! (`scripts/prototype ledger-terminal`), and the agent's `ui` command will
//! drive it with the real gate. Both implement [`Host`] and call [`run`], so
//! what is approved in the prototype is the code that ships.
//!
//! This side decides nothing about access. It asks the host, shows the view
//! it is given, and clears itself without waiting to be told.

mod render;
mod screen;
mod session;
mod text;

use std::time::{Duration, Instant};

use anyhow::Result;
use ratatui::{Frame, layout::Rect};
use serde::{Deserialize, Serialize};

pub use render::{SMALLEST, Theme, WIDE};
pub use screen::{
    Attempt, FOCUS_GRACE, IDLE_LIMIT, LedgerScreen, LockReason, Pressed, Request, Shown,
};
pub use session::{TerminalEvent, TerminalSession};

use crate::ledger_view::LedgerView;

/// How often the host is asked for news while nothing happens.
const TICK: Duration = Duration::from_millis(100);

/// What the terminal said about DEC focus reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FocusProbe {
    Enabled,
    Disabled,
    Unanswered,
}

/// Whoever owns the gate and the history. Every call must return promptly:
/// the screen cannot redraw or lock while one runs.
pub trait Host {
    /// Passes on something the user did. Answers arrive through [`Self::news`].
    /// Before the process stops or exits, this is called with a
    /// [`Request::Lock`], which must be on its way before it returns.
    fn ask(&mut self, request: Request) -> Result<()>;

    /// The newest view, if it changed since the last call, and the unlock it
    /// answers, if any. [`LedgerScreen::show`] says which ones apply. An error
    /// ends the Ledger, for example because the agent has gone.
    fn news(&mut self) -> Result<Option<(LedgerView, Option<Attempt>)>>;

    fn needs_focus_probe(&self) -> bool {
        false
    }

    fn focus_reporting(&mut self, _result: FocusProbe, _focused: bool) -> Result<()> {
        Ok(())
    }

    fn focus_changed(&mut self, _focused: bool) -> Result<()> {
        Ok(())
    }

    fn active(&mut self) -> Result<()> {
        Ok(())
    }

    /// For prototypes only: sees each key before the Ledger and keeps the ones
    /// it returns `true` for.
    fn intercept(&mut self, _event: &TerminalEvent) -> bool {
        false
    }

    /// For prototypes only: draws controls around the Ledger and returns the
    /// rectangle left for it.
    fn surround(&mut self, frame: &mut Frame) -> Rect {
        frame.area()
    }
}

/// Shows the Ledger until the user quits. Refuses to start without an
/// interactive terminal. The terminal is restored however this ends.
///
/// This does not yet refuse a terminal that never reports its focus. Whoever
/// connects the agent has to find that out before asking for an unlock.
///
/// SIGINT and the other signals it watches stay caught after it returns, so
/// the caller should exit soon. After an error the host must treat the viewer as gone: the terminal may have
/// failed before a [`Request::Lock`] could be sent.
pub fn run(host: &mut impl Host) -> Result<()> {
    let mut session = TerminalSession::open()?;
    let mut screen = LedgerScreen::new(Instant::now());
    probe_focus(host, &mut session, &mut screen)?;
    let theme = Theme::from_env();
    let mut stale = true;
    let mut opening = true;
    let mut sent_activity = Instant::now();
    let mut pending_events = std::collections::VecDeque::new();
    loop {
        let mut new_handoff = false;
        if let Some((view, attempt)) = host.news()? {
            new_handoff = matches!(view, LedgerView::Handoff(_));
            if new_handoff {
                // Key presses already queued for the previous screen cannot
                // count as consent for the handoff the user has yet to see.
                TerminalSession::discard_queued_keys(&mut pending_events)?;
            }
            if screen.show(view, attempt, Instant::now()) == Shown::Cleared {
                session.wipe()?;
            }
            stale = true;
        }
        if let Some(reason) = screen.overdue(Instant::now()) {
            lock(&mut session, &mut screen, host, reason)?;
            stale = true;
            continue;
        }
        if stale {
            if new_handoff {
                TerminalSession::discard_queued_keys(&mut pending_events)?;
            }
            session.draw(|frame| {
                let area = host.surround(frame);
                screen.draw(frame, area, theme);
            })?;
        }
        if std::mem::take(&mut opening)
            && let Some(unlock) = screen.opening_unlock()
        {
            host.ask(unlock)?;
        }
        let event = match pending_events.pop_front() {
            Some(event) => Some(event),
            None => session.next_event(TICK)?,
        };
        stale = event.is_some();
        let Some(event) = event else {
            continue;
        };
        if host.intercept(&event) {
            continue;
        }
        let now = Instant::now();
        if screen.is_unlocked()
            && matches!(event, TerminalEvent::Key(_) | TerminalEvent::Paste(_))
            && now.duration_since(sent_activity) >= Duration::from_secs(1)
        {
            host.active()?;
            sent_activity = now;
        }
        match event {
            TerminalEvent::Key(key) => match screen.press(key, now) {
                Pressed::Nothing => {}
                Pressed::Ask(Request::Lock(reason)) => {
                    lock(&mut session, &mut screen, host, reason)?;
                }
                Pressed::Ask(request) => host.ask(request)?,
                Pressed::Quit => {
                    return lock(&mut session, &mut screen, host, LockReason::Closed);
                }
            },
            TerminalEvent::Paste(text) => screen.paste(&text, now),
            TerminalEvent::FocusLost => lose_focus(&mut session, &mut screen, host, now)?,
            TerminalEvent::FocusGained => {
                screen.focus(true, now);
                host.focus_changed(true)?;
            }
            // Drawing again is all a new size needs.
            TerminalEvent::Resized => {}
            TerminalEvent::Suspend => {
                lock(&mut session, &mut screen, host, LockReason::Suspended)?;
                if let Some(signal) = session.suspend()? {
                    drop(screen);
                    return session.close_after(Some(signal));
                }
            }
            TerminalEvent::Continued => {
                lock(&mut session, &mut screen, host, LockReason::Suspended)?;
                session.reclaim()?;
            }
            TerminalEvent::Quit(signal) => {
                let told = lock(&mut session, &mut screen, host, LockReason::Closed);
                drop(screen);
                session.close_after(signal)?;
                return told;
            }
        }
    }
}

fn probe_focus(
    host: &mut impl Host,
    session: &mut TerminalSession,
    screen: &mut LedgerScreen,
) -> Result<()> {
    if host.needs_focus_probe() {
        let (result, focused) = session.verify_focus_reporting()?;
        screen.focus(focused, Instant::now());
        host.focus_reporting(result, focused)?;
    }
    Ok(())
}

fn lose_focus(
    session: &mut TerminalSession,
    screen: &mut LedgerScreen,
    host: &mut impl Host,
    now: Instant,
) -> Result<()> {
    if let Some(Request::Lock(reason)) = screen.focus(false, now) {
        lock(session, screen, host, reason)?;
    } else if matches!(screen.view, LedgerView::Handoff(_)) {
        host.ask(Request::Lock(LockReason::FocusLost))?;
    }
    host.focus_changed(false)
}

/// Hides the content first, then tells the host, which must hear about it even
/// if the terminal has gone and could not be cleared.
fn lock(
    session: &mut TerminalSession,
    screen: &mut LedgerScreen,
    host: &mut impl Host,
    reason: LockReason,
) -> Result<()> {
    let request = screen.lock(reason, Instant::now());
    let wiped = session.wipe();
    host.ask(request)?;
    wiped
}
