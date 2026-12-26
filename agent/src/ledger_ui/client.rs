use std::{
    io::{self, Write as _},
    net::Shutdown,
    os::unix::{fs::MetadataExt as _, net::UnixStream, process::CommandExt as _},
    path::Path,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};

use crate::{
    ledger_terminal::{self, Attempt, FocusProbe, Host, Request},
    ledger_view::{LedgerView, Refusal},
};

use super::wire::{self, Command, Screen};

pub fn run(identity: &Path) -> Result<()> {
    let mut stream = UnixStream::connect(identity.with_file_name(super::SOCKET))
        .context("the Oshioki agent is not running or cannot show its history")?;
    reexec(&stream, identity)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_millis(100)))?;
    let mut initial = wire::receive(&mut stream, wire::VIEW_LIMIT)
        .context("the Oshioki agent did not accept this terminal")?;
    if let Screen::Challenge(nonce) = initial {
        stream.write_all(&wire::encode(&Command::Answer(nonce), wire::COMMAND_LIMIT)?)?;
        initial = wire::receive(&mut stream, wire::VIEW_LIMIT)?;
    }
    if let Screen::Refused(reason, _) = initial
        && !matches!(
            reason,
            Refusal::TerminalCheckTimedOut | Refusal::NoFocusReports
        )
    {
        bail!(
            "{}",
            LedgerView::Refused(reason)
                .cover()
                .expect("refusal has a cover")
                .message
        );
    }
    ensure!(
        matches!(
            initial,
            Screen::Locked
                | Screen::Waiting
                | Screen::Refused(
                    Refusal::TerminalCheckTimedOut | Refusal::NoFocusReports,
                    None
                )
        ),
        "unexpected first screen from the Oshioki agent"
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
    let focus_refused = matches!(initial, Screen::Refused(Refusal::NoFocusReports, _));
    ledger_terminal::run(&mut Client {
        stream,
        news,
        initial: Some(initial),
        handoff: None,
        focus_refused,
    })
}

fn reexec(stream: &UnixStream, identity: &Path) -> Result<()> {
    let borrowed = stream.try_clone()?;
    borrowed.set_nonblocking(true)?;
    let socket = tokio::net::UnixStream::from_std(borrowed)?;
    let credentials = socket.peer_cred()?;
    stream.set_nonblocking(false)?;
    let uid = nix::unistd::geteuid().as_raw();
    ensure!(
        credentials.uid() == uid || credentials.uid() == 0,
        "the Oshioki agent has a different owner"
    );
    let pid = credentials
        .pid()
        .context("the Oshioki agent’s process ID is unavailable")?;
    let process = oshioki_enclave::ledger_terminal::process(pid)
        .context("the Oshioki agent’s executable is unavailable")?;
    let own = oshioki_enclave::ledger_terminal::process(i32::try_from(std::process::id())?)
        .context("this program’s own executable is unavailable")?;
    if process.executable == own.executable {
        return Ok(());
    }
    let metadata = std::fs::symlink_metadata(&process.executable)?;
    super::policy::use_agent_binary(
        &own.executable,
        &process.executable,
        metadata.uid(),
        uid,
        metadata.is_file(),
        std::env::var_os("OSHIOKI_LEDGER_REEXEC").is_some(),
    )
    .map_err(|_| {
        anyhow::anyhow!(
            "the Oshioki agent’s executable could not be verified or changed during startup"
        )
    })?;
    Err(std::process::Command::new(process.executable)
        .env("OSHIOKI_LEDGER_REEXEC", "1")
        .arg("--state")
        .arg(
            identity
                .parent()
                .context("the Oshioki state directory is unavailable")?,
        )
        .arg("ui")
        .exec()
        .into())
}

struct Client {
    stream: UnixStream,
    news: Receiver<Screen>,
    initial: Option<Screen>,
    handoff: Option<u64>,
    focus_refused: bool,
}

impl Client {
    fn send(&mut self, command: Command) -> Result<()> {
        if self.focus_refused {
            return Ok(());
        }
        self.stream
            .write_all(&wire::encode(&command, wire::COMMAND_LIMIT)?)
            .context("the connection to the Oshioki agent closed")
    }
}

impl Host for Client {
    fn ask(&mut self, request: Request) -> Result<()> {
        if matches!(request, Request::Review | Request::Skip) {
            if let Some(token) = self.handoff {
                self.send(Command::HandoffAction {
                    token,
                    skip: request == Request::Skip,
                })?;
            }
            return Ok(());
        }
        self.send(Command::Request(request))
    }

    fn active(&mut self) -> Result<()> {
        self.send(Command::Active)
    }

    fn needs_focus_probe(&self) -> bool {
        !self.focus_refused
    }

    fn focus_changed(&mut self, focused: bool) -> Result<()> {
        self.send(Command::Focus(focused))
    }

    fn focus_reporting(&mut self, result: FocusProbe, focused: bool) -> Result<()> {
        self.send(Command::FocusProbe {
            version: wire::VERSION,
            result,
            focused,
        })
    }

    fn news(&mut self) -> Result<Option<(LedgerView, Option<Attempt>)>> {
        let mut screen = self.initial.take();
        if screen.is_none() && !self.focus_refused {
            loop {
                match self.news.try_recv() {
                    Ok(newest) => screen = Some(newest),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected)
                        if matches!(screen, Some(Screen::Refused(Refusal::NoFocusReports, _))) =>
                    {
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "the Oshioki agent disconnected",
                        )
                        .into());
                    }
                }
            }
        }
        if !self.focus_refused
            && matches!(screen, Some(Screen::Refused(Refusal::NoFocusReports, _)))
        {
            self.focus_refused = true;
            let _ = self.stream.shutdown(Shutdown::Both);
        }
        if screen
            .as_ref()
            .is_some_and(|view| !matches!(view, Screen::Handoff(..)))
        {
            self.handoff = None;
        }
        Ok(screen.map(|screen| match screen {
            Screen::Locked => (LedgerView::Locked, None),
            Screen::Unlocking(attempt) => (LedgerView::Unlocking, Some(Attempt(attempt))),
            Screen::Waiting => (LedgerView::ApprovalWaiting, None),
            Screen::Handoff(token, count) => {
                self.handoff = Some(token);
                (LedgerView::Handoff(count), None)
            }
            Screen::Wake(attempt) => (LedgerView::ApprovalWaiting, Some(Attempt(attempt))),
            Screen::Challenge(_) => (
                LedgerView::Refused(crate::ledger_view::Refusal::Unavailable),
                None,
            ),
            Screen::Refused(reason, attempt) => (LedgerView::Refused(reason), attempt.map(Attempt)),
            Screen::Unreadable(attempt) => (LedgerView::Unreadable, attempt.map(Attempt)),
            Screen::Unlocked(attempt, snapshot) => (snapshot.view(), Some(Attempt(attempt))),
        }))
    }
}

#[test]
fn focus_refusal_stays_visible_after_the_agent_closes_the_socket() {
    let (stream, _) = UnixStream::pair().unwrap();
    let (send, news) = mpsc::sync_channel(1);
    send.send(Screen::Refused(Refusal::NoFocusReports, None))
        .unwrap();
    drop(send);
    let mut client = Client {
        stream,
        news,
        initial: None,
        handoff: None,
        focus_refused: false,
    };
    assert!(matches!(
        client.news().unwrap(),
        Some((LedgerView::Refused(Refusal::NoFocusReports), None))
    ));
    assert!(client.news().unwrap().is_none());
    assert!(!client.needs_focus_probe());
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}
