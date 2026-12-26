//! Local terminal admission uses the socket's kernel peer and Darwin process
//! evidence. Tmux metadata is queried only on the ancestor server's socket.

use std::{
    fs::{File, OpenOptions},
    io::{BufRead as _, BufReader},
    os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use crate::ledger_view::Refusal;
use nix::unistd::geteuid;
use oshioki_enclave::ledger_terminal as mac;
use tokio::{io::AsyncReadExt as _, net::UnixStream, process::Command};

const LOOKUP_LIMIT: Duration = Duration::from_millis(350);
const OUTPUT_LIMIT: u64 = 32 * 1024;
const TMUX_PATHS: [&str; 3] = [
    "/opt/homebrew/bin/tmux",
    "/usr/local/bin/tmux",
    "/opt/local/bin/tmux",
];

use super::policy::{self, Check, Client, Endpoint, UNVERIFIED, pane_session, single_client};

pub struct Peer {
    pid: i32,
    started: (u64, u64),
    executable: PathBuf,
    sleep: u64,
}

#[derive(Clone, Copy)]
pub struct Terminal {
    pub tmux: bool,
    pub focused: bool,
}

impl Peer {
    pub fn read(socket: &UnixStream) -> Check<Self> {
        let cred = socket.peer_cred().map_err(|_| UNVERIFIED)?;
        let pid = cred.pid().filter(|pid| *pid > 1).ok_or(UNVERIFIED)?;
        if cred.uid() != geteuid().as_raw() || !mac::console_peer(socket, pid) {
            return Err(UNVERIFIED);
        }
        let process = mac::process(pid).ok_or(UNVERIFIED)?;
        let own = mac::process(i32::try_from(std::process::id()).map_err(|_| UNVERIFIED)?)
            .ok_or(UNVERIFIED)?;
        // Only the running agent's binary can attest its terminal capability
        // probe. A raw socket client does not get to claim focus reporting.
        if !same_binary(&process.executable, &own.executable).unwrap_or(false) {
            return Err(UNVERIFIED);
        }
        Ok(Self {
            pid,
            started: process.started,
            executable: process.executable,
            sleep: mac::sleep_ticks(),
        })
    }

    pub fn awake(&self) -> bool {
        // Darwin's continuous clock ticks through sleep and uptime does not.
        // Allow measurement skew, which can include a scheduling interruption.
        mac::sleep_ticks().abs_diff(self.sleep) < 100_000_000
    }

    pub fn record_wake(&mut self) {
        self.sleep = mac::sleep_ticks();
    }

    pub fn session_available(&self, socket: &UnixStream) -> bool {
        mac::console_peer(socket, self.pid) && !oshioki_enclave::screen_is_locked()
    }

    pub async fn inspect(&self, socket: &UnixStream, tmux_allowed: bool) -> Check<Terminal> {
        if mac::process(self.pid).is_none_or(|process| {
            process.started != self.started || process.executable != self.executable
        }) || !self.session_available(socket)
        {
            return Err(UNVERIFIED);
        }
        let tty = mac::controlling_terminal(self.pid).ok_or(UNVERIFIED)?;
        match ancestry(self.pid)? {
            Endpoint::Gui(pid) => Ok(Terminal {
                tmux: false,
                focused: mac::frontmost() == pid,
            }),
            Endpoint::Tmux { .. } if !tmux_allowed => Err(Refusal::TmuxNotAllowed),
            Endpoint::Tmux { pid, executable } => {
                let query = tmux(pid, &executable, &tty);
                let client = tokio::time::timeout(LOOKUP_LIMIT, query)
                    .await
                    .map_err(|_| UNVERIFIED)??;
                if mac::controlling_terminal(client.pid).as_ref() != Some(&client.tty) {
                    return Err(UNVERIFIED);
                }
                let Endpoint::Gui(gui) = ancestry(client.pid)? else {
                    return Err(UNVERIFIED);
                };
                Ok(Terminal {
                    tmux: true,
                    focused: mac::frontmost() == gui,
                })
            }
        }
    }
}

fn same_binary(peer: &Path, agent: &Path) -> std::io::Result<bool> {
    if peer == agent {
        return Ok(true);
    }
    // Release bundles and CLI installs are byte-identical copies. Keep
    // reads bounded and reject synthetic files and symbolic links.
    let open = |path: &Path| {
        let flags = nix::fcntl::OFlag::O_NONBLOCK | nix::fcntl::OFlag::O_NOFOLLOW;
        OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits())
            .open(path)
    };
    let (peer, agent) = (open(peer)?, open(agent)?);
    let (peer_info, agent_info) = (peer.metadata()?, agent.metadata()?);
    let size = agent_info.len();
    if !peer_info.is_file()
        || !agent_info.is_file()
        || size != peer_info.len()
        || size > 64 * 1024 * 1024
    {
        return Ok(false);
    }
    compare(BufReader::new(peer), BufReader::new(agent), size)
}

fn compare(
    mut peer: BufReader<File>,
    mut agent: BufReader<File>,
    mut size: u64,
) -> std::io::Result<bool> {
    while size > 0 {
        let ours = agent.fill_buf()?;
        let theirs = peer.fill_buf()?;
        let count = ours
            .len()
            .min(theirs.len())
            .min(usize::try_from(size).unwrap_or(usize::MAX));
        if count == 0 || ours[..count] != theirs[..count] {
            return Ok(false);
        }
        peer.consume(count);
        agent.consume(count);
        size -= count as u64;
    }
    Ok(peer.fill_buf()?.is_empty() && agent.fill_buf()?.is_empty())
}

fn ancestry(pid: i32) -> Check<Endpoint> {
    policy::ancestry(pid, geteuid().as_raw(), |pid| {
        let process = mac::process(pid)?;
        let tmux_server = process
            .executable
            .file_name()
            .is_some_and(|name| name == "tmux")
            && mac::controlling_terminal(pid).is_none();
        Some(policy::Process {
            parent: process.parent,
            uid: process.uid,
            gui: process.gui,
            executable: process.executable,
            tmux_server,
        })
    })
}

async fn tmux(server_pid: i32, executable: &Path, tty: &Path) -> Check<Client> {
    let bin = TMUX_PATHS
        .iter()
        .find(|bin| std::fs::canonicalize(bin).as_deref().ok() == Some(executable))
        .ok_or(UNVERIFIED)?;
    let socket = mac::tmux_socket(server_pid).ok_or(UNVERIFIED)?;
    let metadata = std::fs::symlink_metadata(&socket).map_err(|_| UNVERIFIED)?;
    if !metadata.file_type().is_socket() || metadata.uid() != geteuid().as_raw() {
        return Err(UNVERIFIED);
    }
    let panes = query(bin, &socket, &[
        "list-panes", "-a", "-F", "#{pane_tty}|#{session_id}|#{pane_pipe}|#{pane_active}|#{window_active}|#{pane_in_mode}",
    ]).await?;
    let session = pane_session(&panes, tty)?;
    let focus = query(bin, &socket, &["show-options", "-sv", "focus-events"]).await?;
    if focus.trim() != "on" {
        return Err(Refusal::NoFocusReports);
    }
    let clients = query(
        bin,
        &socket,
        &[
            "list-clients",
            "-t",
            session,
            "-F",
            "#{client_pid}|#{client_tty}|#{client_control_mode}|#{client_termfeatures}",
        ],
    )
    .await?;
    single_client(&clients)
}

async fn query(bin: &str, socket: &Path, args: &[&str]) -> Check<String> {
    let mut child = Command::new(bin)
        .env_clear()
        .arg("-N")
        .arg("-S")
        .arg(socket)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| UNVERIFIED)?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or(UNVERIFIED)?
        .take(OUTPUT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| UNVERIFIED)?;
    if bytes.len() as u64 > OUTPUT_LIMIT || !child.wait().await.is_ok_and(|status| status.success())
    {
        return Err(UNVERIFIED);
    }
    String::from_utf8(bytes).map_err(|_| UNVERIFIED)
}
