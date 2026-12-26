//! Local terminal admission uses the socket's kernel peer and Darwin process
//! evidence. Tmux metadata is queried only on the ancestor server's socket.

use std::{
    os::unix::fs::{FileTypeExt as _, MetadataExt as _},
    path::{Path, PathBuf},
    process::Stdio,
};

use crate::ledger_view::Refusal;
use nix::unistd::geteuid;
use oshioki_enclave::ledger_terminal as mac;
use tokio::{io::AsyncReadExt as _, net::UnixStream, process::Command, sync::Semaphore};

static INSPECTION_WORKER: Semaphore = Semaphore::const_new(1);
const OUTPUT_LIMIT: u64 = 32 * 1024;
const TMUX_PATHS: [&str; 3] = [
    "/opt/homebrew/bin/tmux",
    "/usr/local/bin/tmux",
    "/opt/local/bin/tmux",
];

use super::policy::{
    self, Check, Client, Endpoint, REX_SERVER_NAME, UNVERIFIED, pane_session, single_client,
};

pub struct Peer {
    pid: i32,
    started: (u64, u64),
    version: u32,
    executable: PathBuf,
    sleep: u64,
}

use super::{
    server::PeerChecks,
    session::{Terminal, blocking_on},
};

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
        if process.executable != own.executable {
            return Err(UNVERIFIED);
        }
        Ok(Self {
            pid,
            started: process.started,
            version: mac::peer_version(socket, pid).ok_or(UNVERIFIED)?,
            executable: process.executable,
            sleep: mac::sleep_ticks(),
        })
    }
}

impl PeerChecks for Peer {
    fn awake(&self) -> bool {
        // Darwin's continuous clock ticks through sleep and uptime does not.
        // Allow measurement skew, which can include a scheduling interruption.
        mac::sleep_ticks().abs_diff(self.sleep) < 100_000_000
    }

    fn record_wake(&mut self) {
        self.sleep = mac::sleep_ticks();
    }

    fn session_available(&self, socket: &UnixStream) -> bool {
        mac::console_peer(socket, self.pid) && !oshioki_enclave::screen_is_locked()
    }

    fn same_peer(&self, socket: &UnixStream) -> bool {
        mac::peer_version(socket, self.pid) == Some(self.version)
            && mac::process(self.pid).is_some_and(|process| {
                process.started == self.started && process.executable == self.executable
            })
    }

    fn inspect(
        &self,
        socket: &UnixStream,
        tmux_allowed: bool,
    ) -> impl Future<Output = Check<Terminal>> + Send + 'static {
        let eligible = self.same_peer(socket) && self.session_available(socket);
        let pid = self.pid;
        async move {
            if !eligible {
                return Err(UNVERIFIED);
            }
            inspect_terminal(pid, tmux_allowed).await
        }
    }
}

enum Inspection {
    Direct(bool),
    Tmux {
        bin: &'static str,
        socket: PathBuf,
        tty: PathBuf,
    },
}

async fn inspect_terminal(pid: i32, tmux_allowed: bool) -> Check<Terminal> {
    let endpoint = blocking_on(&INSPECTION_WORKER, move || {
        let tty = mac::controlling_terminal(pid).ok_or(UNVERIFIED)?;
        match ancestry(pid)?.admit(tmux_allowed)? {
            Endpoint::Tmux { pid, executable } => {
                let (bin, socket) = tmux_connection(pid, &executable)?;
                Ok(Inspection::Tmux { bin, socket, tty })
            }
            app => Ok(Inspection::Direct(focused(app)?)),
        }
    })
    .await
    .map_err(|_| UNVERIFIED)??;
    match endpoint {
        Inspection::Direct(focused) => Ok(Terminal {
            tmux: false,
            focused,
        }),
        Inspection::Tmux { bin, socket, tty } => {
            let client = tmux(bin, &socket, &tty).await?;
            let focused = blocking_on(&INSPECTION_WORKER, move || {
                focused(client.endpoint(mac::controlling_terminal, ancestry)?)
            })
            .await
            .map_err(|_| UNVERIFIED)??;
            Ok(Terminal {
                tmux: true,
                focused,
            })
        }
    }
}

fn focused(endpoint: Endpoint) -> Check<bool> {
    endpoint.focused(|pid| mac::frontmost() == pid, mac::rex_frontmost)
}

fn ancestry(pid: i32) -> Check<Endpoint> {
    let tty = mac::process(pid).ok_or(UNVERIFIED)?.tty;
    let uid = geteuid().as_raw();
    policy::ancestry(pid, uid, tty, |pid| {
        let process = mac::process(pid)?;
        let name = process.executable.file_name();
        let rex_server = process.parent == 1
            && process.uid == uid
            && (!process.gui || name.is_some_and(|name| name == REX_SERVER_NAME))
            && mac::rex_server(pid, &process);
        let tmux_server = name.is_some_and(|name| name == "tmux") && process.tty.is_none();
        Some(policy::Process {
            parent: process.parent,
            uid: process.uid,
            gui: process.gui,
            rex_server,
            executable: process.executable,
            tty: process.tty,
            tmux_server,
        })
    })
}

fn tmux_connection(server_pid: i32, executable: &Path) -> Check<(&'static str, PathBuf)> {
    let bin = TMUX_PATHS
        .iter()
        .find(|bin| std::fs::canonicalize(bin).as_deref().ok() == Some(executable))
        .ok_or(UNVERIFIED)?;
    let socket = mac::tmux_socket(server_pid).ok_or(UNVERIFIED)?;
    let metadata = std::fs::symlink_metadata(&socket).map_err(|_| UNVERIFIED)?;
    if !metadata.file_type().is_socket() || metadata.uid() != geteuid().as_raw() {
        return Err(UNVERIFIED);
    }
    Ok((bin, socket))
}

async fn tmux(bin: &str, socket: &Path, tty: &Path) -> Check<Client> {
    let panes = query(bin, socket, &[
        "list-panes", "-a", "-F", "#{pane_tty}|#{session_id}|#{pane_pipe}|#{pane_active}|#{window_active}|#{pane_in_mode}",
    ]).await?;
    let session = pane_session(&panes, tty)?;
    let focus = query(bin, socket, &["show-options", "-sv", "focus-events"]).await?;
    if focus.trim() != "on" {
        return Err(Refusal::NoFocusReports);
    }
    let clients = query(
        bin,
        socket,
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
