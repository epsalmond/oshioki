//! Checks that are independent of Darwin and can be scripted on Linux.
use std::path::{Path, PathBuf};

use crate::ledger_view::Refusal;

pub(super) type Check<T> = Result<T, Refusal>;
pub(super) const UNVERIFIED: Refusal = Refusal::NotLocalTerminal;

fn remote_or_shared(name: &str) -> bool {
    matches!(
        name,
        "sshd"
            | "sshd-session"
            | "sshd-auth"
            | "mosh"
            | "mosh-server"
            | "screen"
            | "SCREEN"
            | "tmate"
    )
}

pub(super) struct Process {
    pub parent: i32,
    pub uid: u32,
    pub gui: bool,
    pub executable: PathBuf,
    pub tmux_server: bool,
}

pub(super) enum Endpoint {
    Gui(i32),
    Tmux { pid: i32, executable: PathBuf },
}

pub(super) fn ancestry(
    mut pid: i32,
    uid: u32,
    mut read_process: impl FnMut(i32) -> Option<Process>,
) -> Check<Endpoint> {
    for _ in 0..64 {
        let process = read_process(pid).ok_or(UNVERIFIED)?;
        let name = process
            .executable
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(UNVERIFIED)?;
        if remote_or_shared(name) {
            return Err(UNVERIFIED);
        }
        if process.tmux_server && name == "tmux" {
            if process.uid != uid {
                return Err(UNVERIFIED);
            }
            return Ok(Endpoint::Tmux {
                pid,
                executable: process.executable,
            });
        }
        if process.gui {
            if process.uid != uid {
                return Err(UNVERIFIED);
            }
            return Ok(Endpoint::Gui(pid));
        }
        if process.parent < 2 || process.parent == pid {
            return Err(UNVERIFIED);
        }
        pid = process.parent;
    }
    Err(UNVERIFIED)
}

pub(super) struct Client {
    pub pid: i32,
    pub tty: PathBuf,
}

pub(super) fn pane_session<'a>(panes: &'a str, tty: &Path) -> Check<&'a str> {
    let mut matching = panes
        .lines()
        .map(|line| line.split('|').collect::<Vec<_>>())
        .filter(|fields| fields.first().is_some_and(|path| Path::new(path) == tty));
    let pane = matching.next().ok_or(UNVERIFIED)?;
    let [_, session, "0", "1", "1", "0"] = pane.as_slice() else {
        return Err(UNVERIFIED);
    };
    if matching.next().is_some()
        || session
            .strip_prefix('$')
            .and_then(|id| id.parse::<u32>().ok())
            .is_none()
    {
        return Err(UNVERIFIED);
    }
    Ok(session)
}

pub(super) fn single_client(clients: &str) -> Check<Client> {
    let mut lines = clients.lines();
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err(UNVERIFIED);
    };
    let fields: Vec<_> = line.split('|').collect();
    let [pid, tty, "0", features] = fields.as_slice() else {
        return Err(UNVERIFIED);
    };
    if !features.split(',').any(|feature| feature == "focus") {
        return Err(Refusal::NoFocusReports);
    }
    Ok(Client {
        pid: pid.parse().map_err(|_| UNVERIFIED)?,
        tty: PathBuf::from(tty),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_and_shared_ancestors_are_refused_even_with_a_pty() {
        for (parent, gui, allowed) in [
            ("Terminal", true, true),
            ("sshd", false, false),
            ("sshd-session", false, false),
            ("mosh-server", false, false),
            ("screen", false, false),
            ("tmate", false, false),
            ("orphaned-shell", false, false),
        ] {
            // A PTY user starts inside a shell. Its parent, if inspectable,
            // must lead to the local terminal app. This also models a tmux
            // client's own process chain independently of the pane.
            let result = ancestry(42, 501, |pid| match pid {
                42 => Some(Process {
                    parent: 41,
                    uid: 501,
                    gui: false,
                    executable: "zsh".into(),
                    tmux_server: false,
                }),
                41 => Some(Process {
                    parent: 1,
                    uid: 501,
                    gui,
                    executable: parent.into(),
                    tmux_server: false,
                }),
                _ => None,
            });
            assert_eq!(matches!(result, Ok(Endpoint::Gui(41))), allowed, "{parent}");
        }
    }

    #[test]
    fn the_tmux_endpoint_names_the_kernel_ancestor_server() {
        let endpoint = ancestry(42, 501, |_| {
            Some(Process {
                parent: 1,
                uid: 501,
                gui: false,
                executable: "/opt/homebrew/bin/tmux".into(),
                tmux_server: true,
            })
        });
        assert!(
            matches!(endpoint, Ok(Endpoint::Tmux { pid: 42, executable })
            if executable == Path::new("/opt/homebrew/bin/tmux"))
        );
    }

    #[test]
    fn only_an_active_unlogged_pane_in_one_session_is_admitted() {
        let tty = Path::new("/dev/ttys001");
        assert_eq!(
            pane_session("/dev/ttys001|$0|0|1|1|0", tty).ok(),
            Some("$0")
        );
        for panes in [
            "",
            "/dev/ttys001|$0|1|1|1|0",
            "/dev/ttys001|$0|0|0|1|0",
            "/dev/ttys001|$0|0|1|1|1",
            "/dev/ttys001|$0|0|1|1|0\n/dev/ttys001|$1|0|1|1|0",
        ] {
            assert!(pane_session(panes, tty).is_err());
        }
    }

    #[test]
    fn detach_and_any_second_or_control_client_are_refused() {
        let client = single_client("42|/dev/ttys001|0|256,focus").unwrap();
        assert_eq!(client.pid, 42);
        assert_eq!(client.tty, Path::new("/dev/ttys001"));
        for clients in [
            "",
            "42|/dev/ttys001|1",
            "42|/dev/ttys001|0|256,focus\n43|/dev/ttys002|0|focus",
        ] {
            assert!(single_client(clients).is_err());
        }
    }
}
