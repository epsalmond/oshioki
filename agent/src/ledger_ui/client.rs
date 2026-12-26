use std::{
    io::{self, Write as _},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};

use crate::{
    ledger_terminal::{self, Attempt, Host, Request},
    ledger_view::LedgerView,
};

use super::wire::{self, Command, Screen};

pub fn run(path: &Path) -> Result<()> {
    let mut stream = UnixStream::connect(path)
        .context("Ledger agent is not running or its viewer socket is unavailable")?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_millis(100)))?;
    let initial = wire::receive(&mut stream, wire::VIEW_LIMIT)
        .context("the Ledger agent did not accept this terminal")?;
    if let Screen::Refused(reason, _) = initial {
        bail!(
            "{}",
            LedgerView::Refused(reason)
                .cover()
                .expect("refusal has a cover")
                .message
        );
    }
    ensure!(
        matches!(initial, Screen::Locked | Screen::Waiting),
        "unexpected initial Ledger screen"
    );
    stream.set_read_timeout(None)?;
    let mut input = stream.try_clone()?;
    let (send, news) = mpsc::sync_channel(2);
    std::thread::Builder::new()
        .name("ledger viewer".into())
        .spawn(move || {
            while let Ok(screen) = wire::receive(&mut input, wire::VIEW_LIMIT) {
                if send.send(screen).is_err() {
                    break;
                }
            }
        })?;
    ledger_terminal::run(&mut Client {
        stream,
        news,
        initial: Some(initial),
    })
}

struct Client {
    stream: UnixStream,
    news: Receiver<Screen>,
    initial: Option<Screen>,
}

impl Client {
    fn send(&mut self, command: Command) -> Result<()> {
        self.stream
            .write_all(&wire::encode(&command, wire::COMMAND_LIMIT)?)
            .context("the Ledger connection closed")
    }
}

impl Host for Client {
    fn ask(&mut self, request: Request) -> Result<()> {
        self.send(Command::Request(request))
    }

    fn active(&mut self) -> Result<()> {
        self.send(Command::Active)
    }

    fn needs_focus_probe(&self) -> bool {
        true
    }

    fn focus_reporting(&mut self) -> Result<()> {
        self.send(Command::FocusReporting(wire::VERSION))
    }

    fn news(&mut self) -> Result<Option<(LedgerView, Option<Attempt>)>> {
        let mut screen = self.initial.take();
        if screen.is_none() {
            loop {
                match self.news.try_recv() {
                    Ok(newest) => screen = Some(newest),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "the Ledger agent disconnected",
                        )
                        .into());
                    }
                }
            }
        }
        Ok(screen.map(|screen| match screen {
            Screen::Locked => (LedgerView::Locked, None),
            Screen::Unlocking(attempt) => (LedgerView::Unlocking, Some(Attempt(attempt))),
            Screen::Waiting => (LedgerView::ApprovalWaiting, None),
            Screen::Handoff => (LedgerView::Handoff, None),
            Screen::Refused(reason, attempt) => (LedgerView::Refused(reason), attempt.map(Attempt)),
            Screen::Unreadable(attempt) => (LedgerView::Unreadable, attempt.map(Attempt)),
            Screen::Unlocked(attempt, snapshot) => (snapshot.view(), Some(Attempt(attempt))),
        }))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}
