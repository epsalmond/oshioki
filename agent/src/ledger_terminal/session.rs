//! The terminal itself: entering it, leaving it, and never leaving it broken.
//!
//! A [`TerminalSession`] owns raw mode, the alternate screen, focus reports
//! and bracketed paste. All four are undone when the session is dropped, when
//! the process panics (release builds abort, so a drop alone is not enough),
//! when a signal asks it to exit, and before it is suspended. The alternate
//! screen is erased before it is left, because some terminals let a reader
//! switch back to it.

use super::FocusProbe;

use std::{
    io::{self, IsTerminal as _, Stdout, Write as _},
    os::fd::AsFd as _,
    sync::{
        Once,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use nix::{
    poll::{PollFd, PollFlags, PollTimeout, poll},
    unistd::{getpgrp, getsid},
};
use ratatui::{
    Frame, Terminal, TerminalOptions, Viewport,
    backend::CrosstermBackend,
    crossterm::{
        cursor::{MoveTo, Show},
        event::{
            self, DisableBracketedPaste, DisableFocusChange, EnableBracketedPaste,
            EnableFocusChange, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
        },
        execute,
        style::ResetColor,
        terminal::{
            Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
            enable_raw_mode, size,
        },
    },
    layout::Rect,
};
use signal_hook::{
    consts::signal::{SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP},
    iterator::Signals,
    low_level::emulate_default_handler,
};

/// Signals are noticed between polls, so this bounds how late one can be.
const SIGNAL_POLL: Duration = Duration::from_millis(50);

/// Whether the terminal is currently ours to restore.
static ACTIVE: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK: Once = Once::new();

/// One thing that happened at the terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    Key(KeyEvent),
    /// Pasted text. Never treated as key presses.
    Paste(String),
    FocusLost,
    FocusGained,
    Resized,
    /// Ctrl-Z or SIGTSTP. Lock, then call [`TerminalSession::suspend`].
    Suspend,
    /// The process was stopped without warning and is running again.
    Continued,
    /// Ctrl-C, or a signal that ends the process. Carries the signal, if any,
    /// for [`TerminalSession::close_after`].
    Quit(Option<i32>),
}

pub struct TerminalSession {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    signals: Signals,
}

impl TerminalSession {
    /// Takes over the terminal. Refuses a pipe, a file, or a terminal that
    /// cannot clear its own screen.
    pub fn open() -> Result<Self> {
        ensure!(
            io::stdin().is_terminal() && io::stdout().is_terminal(),
            "the Ledger needs an interactive terminal for both input and output"
        );
        ensure!(
            !matches!(std::env::var("TERM").as_deref(), Ok("dumb") | Err(_)),
            "this terminal cannot clear its screen, so the Ledger will not open in it (TERM is dumb or unset)"
        );
        // Handlers first: a signal between raw mode and here would otherwise
        // leave the terminal raw.
        let signals = Signals::new([SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGCONT])
            .context("watch for signals")?;
        install_panic_hook(thread::current().id());
        let terminal = fixed_terminal(terminal_area()?)?;
        let mut session = Self { terminal, signals };
        session.enter()?;
        Ok(session)
    }

    fn enter(&mut self) -> Result<()> {
        ACTIVE.store(true, Ordering::SeqCst);
        enable_raw_mode().context("switch the terminal to raw mode")?;
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableFocusChange,
            EnableBracketedPaste
        )?;
        self.wipe()
    }

    /// Erases the screen and both copies of it that the drawing code keeps.
    /// Call this on every relock.
    ///
    /// ratatui's own `clear` first asks the terminal where the cursor is and
    /// waits up to two seconds for the answer. Hiding content must not wait.
    pub fn wipe(&mut self) -> Result<()> {
        erase_rows(&mut io::stdout(), terminal_area()?.height)?;
        self.terminal.swap_buffers();
        self.terminal.swap_buffers();
        Ok(())
    }

    pub fn draw(&mut self, render: impl FnOnce(&mut Frame)) -> Result<()> {
        let area = terminal_area()?;
        if self.terminal.get_frame().area() != area {
            erase_rows(&mut io::stdout(), area.height)?;
            self.terminal = fixed_terminal(area)?;
        }
        self.terminal.draw(render)?;
        Ok(())
    }

    /// Verifies that the terminal enabled DEC focus reporting. The bounded
    /// raw read happens before crossterm starts reading events.
    pub(super) fn verify_focus_reporting(&mut self) -> Result<(FocusProbe, bool)> {
        use std::os::fd::AsRawFd as _;

        let mut out = io::stdout();
        // DA1 follows the mode query through the same terminal. Its reply
        // ends the probe even on terminals that do not implement DECRQM.
        out.write_all(b"\x1b[?1004$p\x1b[c")?;
        out.flush()?;
        let stdin = io::stdin();
        let deadline = Instant::now() + Duration::from_millis(450);
        let mut reply = FocusReply::new();
        for _ in 0..256 {
            if Instant::now() >= deadline {
                break;
            }
            let mut input = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
            let left = deadline.saturating_duration_since(Instant::now());
            if poll(
                &mut input,
                PollTimeout::try_from(left).unwrap_or(PollTimeout::ZERO),
            )? == 0
            {
                break;
            }
            let mut byte = [0];
            if nix::unistd::read(stdin.as_raw_fd(), &mut byte)? == 0 {
                break;
            }
            if reply.read(byte[0]) {
                break;
            }
        }
        if reply.mode == FocusProbe::Unanswered {
            // A terminal may print bytes from a query it does not recognize.
            self.wipe()?;
        }
        Ok((reply.mode, reply.focused))
    }

    /// Waits up to `timeout` for something to happen.
    pub(super) fn discard_queued_keys(
        keep: &mut std::collections::VecDeque<TerminalEvent>,
    ) -> Result<()> {
        for _ in 0..256 {
            // With a zero timeout Crossterm's TTY source can skip polling
            // stdin entirely, even when more bytes are waiting.
            if !event::poll(Duration::from_millis(2))? {
                return Ok(());
            }
            if let Some(event) = translate(event::read()?)
                && !matches!(event, TerminalEvent::Key(_) | TerminalEvent::Paste(_))
            {
                keep.push_back(event);
            }
        }
        anyhow::bail!("too much terminal input before showing an approval")
    }

    pub fn next_event(&mut self, timeout: Duration) -> Result<Option<TerminalEvent>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(event) = self.signals.pending().find_map(signal_event) {
                return Ok(Some(event));
            }
            if hung_up() {
                return Ok(Some(TerminalEvent::Quit(Some(SIGHUP))));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if event::poll(left.min(SIGNAL_POLL))? {
                if let Some(event) = translate(event::read()?) {
                    return Ok(Some(event));
                }
            } else if left.is_zero() {
                return Ok(None);
            }
        }
    }

    /// Hands the terminal back and stops the process, as Ctrl-Z would. Once it
    /// is continued, takes the terminal over again, or returns the signal that
    /// ended the program meanwhile: `kill %1` sends SIGTERM, then SIGCONT.
    ///
    /// Does not stop when no shell could continue it, as the kernel would not.
    pub fn suspend(&mut self) -> Result<Option<i32>> {
        // A shell gives each job a process group of its own. The session's
        // first group is the shell itself, or a program run in its place.
        if getsid(None).is_ok_and(|session| session == getpgrp()) {
            return Ok(None);
        }
        restore();
        emulate_default_handler(SIGTSTP).context("stop the process")?;
        // The SIGCONT that woke us is ours, not an unannounced stop.
        let ended = self
            .signals
            .pending()
            .filter(|signal| ![SIGCONT, SIGTSTP].contains(signal))
            .last();
        if ended.is_none() {
            self.enter()?;
        }
        Ok(ended)
    }

    /// Takes the terminal over again after an unannounced stop: the shell has
    /// had it since.
    pub fn reclaim(&mut self) -> Result<()> {
        restore();
        self.enter()
    }

    /// Restores the terminal, then lets `signal` end the process the way it
    /// would have without a handler, so the parent sees the true cause.
    pub fn close_after(self, signal: Option<i32>) -> Result<()> {
        drop(self);
        if let Some(signal) = signal {
            emulate_default_handler(signal)?;
        }
        Ok(())
    }
}

struct FocusReply {
    mode: FocusProbe,
    focused: bool,
    pasting: bool,
    csi: Vec<u8>,
}

impl FocusReply {
    fn new() -> Self {
        Self {
            mode: FocusProbe::Unanswered,
            focused: true,
            pasting: false,
            csi: Vec::new(),
        }
    }

    /// Consume complete CSI frames only. Ordinary keystrokes cannot supply
    /// the prefix of a response or end the probe.
    fn read(&mut self, byte: u8) -> bool {
        if byte == b'\x1b' {
            self.csi.clear();
            self.csi.push(byte);
            return false;
        }
        match self.csi.as_slice() {
            [] => return false,
            [b'\x1b'] if byte != b'[' => {
                self.csi.clear();
                return false;
            }
            _ => {}
        }
        self.csi.push(byte);
        if self.csi.len() == 2 {
            return false;
        }
        if !(0x40..=0x7e).contains(&byte) {
            if !(0x20..=0x3f).contains(&byte) || self.csi.len() >= 64 {
                self.csi.clear();
            }
            return false;
        }
        let frame = &self.csi[2..];
        if self.pasting || frame == b"200~" {
            self.pasting = frame != b"201~";
            self.csi.clear();
            return false;
        }
        let mut done = false;
        match frame {
            b"I" => self.focused = true,
            b"O" => self.focused = false,
            b"?1004;1$y" | b"?1004;3$y" => self.mode = FocusProbe::Enabled,
            _ => {
                if let Some(mode) = frame.strip_prefix(b"?1004;") {
                    if let Some(digits) = mode.strip_suffix(b"$y")
                        && !digits.is_empty()
                        && digits.iter().all(u8::is_ascii_digit)
                    {
                        self.mode = FocusProbe::Disabled;
                    }
                } else if let Some(attributes) = frame
                    .strip_prefix(b"?")
                    .and_then(|params| params.strip_suffix(b"c"))
                {
                    done = attributes
                        .split(|&value| value == b';')
                        .all(|part| !part.is_empty() && part.iter().all(u8::is_ascii_digit));
                }
            }
        }
        self.csi.clear();
        done
    }
}

#[test]
fn focus_probe_stops_at_da1_and_classifies_only_complete_replies() {
    for (bytes, mode, focused) in [
        (
            &b"?1004;1$y?1;2c\x1b[O\x1b[?1;2c"[..],
            FocusProbe::Unanswered,
            false,
        ),
        (&b"\x1b[?1004;1$y\x1b[?1;2c"[..], FocusProbe::Enabled, true),
        (&b"\x1b[?1004;0$y\x1b[?1;2c"[..], FocusProbe::Disabled, true),
        (&b"\x1b[?1004;2$y\x1b[?1;2c"[..], FocusProbe::Disabled, true),
        (
            &b"\x1b[200~\x1b[?1004;1$y\x1b[?1;2c\x1b[O\x1b[201~\x1b[?1;2c"[..],
            FocusProbe::Unanswered,
            true,
        ),
    ] {
        let mut reply = FocusReply::new();
        assert!(
            bytes[..bytes.len() - 1]
                .iter()
                .all(|&byte| !reply.read(byte))
        );
        assert!(reply.read(bytes[bytes.len() - 1]));
        assert_eq!((reply.mode, reply.focused), (mode, focused));
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        restore();
    }
}

/// Undoes [`TerminalSession::enter`]. Safe to call twice. Every step runs even
/// if an earlier one fails: the terminal may already be gone.
fn restore() {
    if !ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let mut out = io::stdout();
    let _ = execute!(out, DisableBracketedPaste, DisableFocusChange, ResetColor);
    if let Ok(area) = terminal_area() {
        let _ = erase_rows(&mut out, area.height);
    }
    let _ = execute!(out, LeaveAlternateScreen, Show);
    let _ = out.flush();
    let _ = disable_raw_mode();
}

fn terminal_area() -> io::Result<Rect> {
    let (cols, rows) = size()?;
    Ok(Rect::new(0, 0, cols, rows))
}

fn fixed_terminal(area: Rect) -> io::Result<Terminal<CrosstermBackend<Stdout>>> {
    // Fullscreen ratatui resizes by clearing the display. Some terminals
    // save that display to scrollback, including on the alternate screen.
    Terminal::with_options(
        CrosstermBackend::new(io::stdout()),
        TerminalOptions {
            viewport: Viewport::Fixed(area),
        },
    )
}

fn erase_rows(out: &mut impl io::Write, rows: u16) -> io::Result<()> {
    for row in 0..rows {
        ratatui::crossterm::queue!(out, MoveTo(0, row), Clear(ClearType::CurrentLine))?;
    }
    execute!(out, MoveTo(0, 0))
}

/// Restores the terminal before the panic message is printed. A panic on some
/// other thread leaves it alone, unless that panic is about to end the process.
fn install_panic_hook(owner: ThreadId) {
    PANIC_HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            if cfg!(panic = "abort") || thread::current().id() == owner {
                restore();
            }
            previous(panic);
        }));
    });
}

/// Whether the terminal has closed. Usually SIGHUP says so first, but only to
/// the terminal's own session.
fn hung_up() -> bool {
    let stdin = io::stdin();
    let mut terminal = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
    let gone = PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL;
    poll(&mut terminal, PollTimeout::ZERO).is_ok()
        && terminal[0]
            .revents()
            .is_some_and(|events| events.intersects(gone))
}

fn signal_event(signal: i32) -> Option<TerminalEvent> {
    match signal {
        SIGTSTP => Some(TerminalEvent::Suspend),
        SIGCONT => Some(TerminalEvent::Continued),
        SIGHUP | SIGINT | SIGQUIT | SIGTERM => Some(TerminalEvent::Quit(Some(signal))),
        _ => None,
    }
}

fn translate(event: Event) -> Option<TerminalEvent> {
    match event {
        Event::Key(key) if key.kind == KeyEventKind::Release => None,
        // Raw mode delivers these as keys instead of signals.
        Event::Key(key) if key.modifiers.contains(KeyModifiers::CONTROL) => match key.code {
            // Ctrl-\ arrives as Ctrl-4.
            KeyCode::Char('c' | '4') => Some(TerminalEvent::Quit(None)),
            KeyCode::Char('z') => Some(TerminalEvent::Suspend),
            _ => Some(TerminalEvent::Key(key)),
        },
        Event::Key(key) => Some(TerminalEvent::Key(key)),
        Event::Paste(text) => Some(TerminalEvent::Paste(text)),
        Event::FocusLost => Some(TerminalEvent::FocusLost),
        Event::FocusGained => Some(TerminalEvent::FocusGained),
        Event::Resize(..) => Some(TerminalEvent::Resized),
        Event::Mouse(_) => None,
    }
}
