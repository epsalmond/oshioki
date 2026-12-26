//! Checks that are independent of Darwin and can be scripted on Linux.
use std::path::{Path, PathBuf};

use crate::ledger_terminal::FocusProbe;
use crate::ledger_view::Refusal;

pub(super) type Check<T> = Result<T, Refusal>;
pub(super) const UNVERIFIED: Refusal = Refusal::NotLocalTerminal;
pub(super) const REX_SERVER_NAME: &str = "Rex Server";

pub(super) fn require_focus_reports(
    probe: Option<FocusProbe>,
    verified_fallback: bool,
) -> Check<()> {
    if probe == Some(FocusProbe::Enabled)
        || (probe == Some(FocusProbe::Unanswered) && verified_fallback)
    {
        Ok(())
    } else {
        Err(Refusal::NoFocusReports)
    }
}

#[test]
fn only_verified_endpoints_can_use_an_unanswered_focus_probe() {
    use FocusProbe::{Disabled, Enabled, Unanswered};
    assert_eq!(require_focus_reports(Some(Enabled), false), Ok(()));
    assert_eq!(require_focus_reports(Some(Unanswered), true), Ok(()));
    assert_eq!(
        require_focus_reports(Some(Unanswered), false),
        Err(Refusal::NoFocusReports)
    );
    assert_eq!(
        require_focus_reports(Some(Disabled), true),
        Err(Refusal::NoFocusReports)
    );
    assert_eq!(
        require_focus_reports(None, true),
        Err(Refusal::NoFocusReports)
    );
}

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
    pub rex_server: bool,
    pub tty: Option<i32>,
    pub executable: PathBuf,
    pub tmux_server: bool,
}

pub(super) enum Endpoint {
    Gui(i32),
    Rex,
    Tmux { pid: i32, executable: PathBuf },
}

impl Endpoint {
    pub fn admit(self, allow_tmux: bool) -> Check<Self> {
        if matches!(self, Self::Tmux { .. }) && !allow_tmux {
            Err(Refusal::TmuxNotAllowed)
        } else {
            Ok(self)
        }
    }

    pub fn focused(
        self,
        gui_focused: impl FnOnce(i32) -> bool,
        rex_focused: impl FnOnce() -> bool,
    ) -> Check<bool> {
        match self {
            Self::Gui(pid) => Ok(gui_focused(pid)),
            Self::Rex => Ok(rex_focused()),
            Self::Tmux { .. } => Err(UNVERIFIED),
        }
    }
}

pub(super) fn ancestry(
    mut pid: i32,
    uid: u32,
    tty: Option<i32>,
    mut read_process: impl FnMut(i32) -> Option<Process>,
) -> Check<Endpoint> {
    for _ in 0..64 {
        let process = read_process(pid).ok_or(UNVERIFIED)?;
        let name = process
            .executable
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(UNVERIFIED)?;
        if (process.uid != uid
            && !(process.uid == 0 && process.executable == Path::new("/usr/bin/login")))
            || process.tty.is_some_and(|device| Some(device) != tty)
            || remote_or_shared(name)
        {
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
        if process.rex_server {
            if process.uid != uid {
                return Err(UNVERIFIED);
            }
            return Ok(Endpoint::Rex);
        }
        // A lookalike cannot fall back to admission as a regular GUI app.
        if name == REX_SERVER_NAME {
            return Err(UNVERIFIED);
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

impl Client {
    pub fn endpoint(
        &self,
        controlling_terminal: impl FnOnce(i32) -> Option<PathBuf>,
        ancestry: impl FnOnce(i32) -> Check<Endpoint>,
        apple_terminal: impl FnOnce(i32) -> bool,
    ) -> Check<Endpoint> {
        if controlling_terminal(self.pid).as_ref() != Some(&self.tty) {
            return Err(UNVERIFIED);
        }
        let endpoint = ancestry(self.pid).map_err(|_| Refusal::TmuxUnverifiedTerminal)?;
        match endpoint {
            Endpoint::Rex => Ok(endpoint),
            Endpoint::Gui(pid) if apple_terminal(pid) => Ok(endpoint),
            _ => Err(Refusal::TmuxUnverifiedTerminal),
        }
    }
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

pub(super) fn use_agent_binary(
    viewer: &Path,
    agent: &Path,
    file_uid: u32,
    uid: u32,
    regular: bool,
    already_reexeced: bool,
) -> Check<bool> {
    if viewer == agent {
        return Ok(false);
    }
    if !already_reexeced
        && regular
        && agent.is_absolute()
        && agent
            .file_name()
            .is_some_and(|name| name == "oshioki-agent")
        && (file_uid == uid || file_uid == 0)
    {
        return Ok(true);
    }
    Err(UNVERIFIED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_cli_switches_once_to_the_kernel_peers_owned_bundle() {
        let flat = Path::new("/opt/homebrew/bin/oshioki-agent");
        let bundled = Path::new("/Applications/Oshioki.app/Contents/MacOS/oshioki-agent");
        assert_eq!(
            use_agent_binary(flat, bundled, 0, 501, true, false),
            Ok(true)
        );
        assert_eq!(
            use_agent_binary(bundled, bundled, 0, 501, true, true),
            Ok(false)
        );
        assert!(use_agent_binary(flat, bundled, 0, 501, true, true).is_err());
        assert!(use_agent_binary(flat, bundled, 502, 501, true, false).is_err());
        assert!(use_agent_binary(flat, Path::new("/unrelated"), 501, 501, true, false).is_err());
    }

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
            let result = ancestry(42, 501, Some(4), |pid| match pid {
                42 => Some(Process {
                    parent: 41,
                    uid: 501,
                    gui: false,
                    rex_server: false,
                    tty: Some(4),
                    executable: "zsh".into(),
                    tmux_server: false,
                }),
                41 => Some(Process {
                    parent: 1,
                    uid: 501,
                    gui,
                    rex_server: false,
                    tty: None,
                    executable: parent.into(),
                    tmux_server: false,
                }),
                _ => None,
            });
            assert_eq!(matches!(result, Ok(Endpoint::Gui(41))), allowed, "{parent}");
        }
    }

    #[test]
    fn root_login_and_a_matching_tty_are_required() {
        for (login, tty, allowed) in [
            ("/usr/bin/login", Some(4), true),
            ("/usr/bin/login", None, true),
            ("/usr/bin/login", Some(5), false),
            ("/usr/bin/script", Some(4), false),
        ] {
            let result = ancestry(42, 501, Some(4), |pid| match pid {
                42 => Some(Process {
                    uid: 0,
                    parent: 41,
                    executable: login.into(),
                    gui: false,
                    rex_server: false,
                    tty,
                    tmux_server: false,
                }),
                41 => Some(Process {
                    uid: 501,
                    parent: 1,
                    executable: "/app/Terminal".into(),
                    gui: true,
                    rex_server: false,
                    tty: None,
                    tmux_server: false,
                }),
                _ => None,
            });
            assert_eq!(result.is_ok(), allowed);
        }
    }

    #[test]
    fn rex_ancestry_requires_the_server_signature_and_same_user() {
        for (signed, owner, gui, allowed) in [
            (true, 501, false, true),
            (false, 501, false, false),
            (false, 501, true, false),
            (true, 502, false, false),
        ] {
            let result = ancestry(42, 501, Some(4), |pid| {
                let (parent, uid, executable, tty, rex_server) = match pid {
                    42 => (41, 501, "/bin/zsh", Some(4), false),
                    41 => (40, 0, "/usr/bin/login", None, false),
                    40 => (
                        1,
                        owner,
                        "/Users/test/Library/Application Support/com.superlogical.rex/RexServer/Versions/1/Rex Server.app/Contents/MacOS/Rex Server",
                        None,
                        signed,
                    ),
                    _ => return None,
                };
                Some(Process {
                    parent,
                    uid,
                    gui: pid == 40 && gui,
                    tty,
                    executable: executable.into(),
                    tmux_server: false,
                    rex_server,
                })
            });
            if allowed {
                assert!(matches!(
                    result.and_then(|endpoint| endpoint.admit(false)),
                    Ok(Endpoint::Rex)
                ));
            } else {
                assert!(matches!(result, Err(Refusal::NotLocalTerminal)));
            }
        }
    }

    #[test]
    fn rex_endpoint_requires_the_signed_rex_app_in_front() {
        for (frontmost_is_rex, focused) in [(false, Ok(false)), (true, Ok(true))] {
            assert_eq!(
                Endpoint::Rex.focused(
                    |_| panic!("Rex Server cannot get app focus"),
                    || frontmost_is_rex
                ),
                focused
            );
        }
    }

    #[test]
    fn an_opted_in_tmux_pane_checks_its_client_ancestry_through_rex() {
        let pane = Path::new("/dev/ttys004");
        let process = |pid| {
            let (parent, uid, executable, tty, tmux_server, rex_server) = match pid {
                45 => (44, 501, "/bin/zsh", Some(4), false, false),
                44 => (1, 501, "/opt/homebrew/bin/tmux", None, true, false),
                42 => (41, 501, "/opt/homebrew/bin/tmux", Some(9), false, false),
                41 => (40, 0, "/usr/bin/login", None, false, false),
                40 => (
                    1,
                    501,
                    "/Applications/Rex Server.app/Contents/MacOS/Rex Server",
                    None,
                    false,
                    true,
                ),
                _ => return None,
            };
            Some(Process {
                parent,
                uid,
                gui: false,
                tty,
                executable: executable.into(),
                tmux_server,
                rex_server,
            })
        };
        assert!(matches!(
            ancestry(45, 501, Some(4), process).and_then(|endpoint| endpoint.admit(false)),
            Err(Refusal::TmuxNotAllowed)
        ));
        assert!(matches!(
            ancestry(45, 501, Some(4), process).and_then(|endpoint| endpoint.admit(true)),
            Ok(Endpoint::Tmux { pid: 44, .. })
        ));
        assert_eq!(pane_session("/dev/ttys004|$0|0|1|1|0", pane).unwrap(), "$0");
        let client = single_client("42|/dev/ttys009|0|256,focus").unwrap();
        let chain = |client_pid| ancestry(client_pid, 501, Some(9), process);
        assert!(matches!(
            client.endpoint(|_| Some(pane.into()), chain, |_| false),
            Err(Refusal::NotLocalTerminal)
        ));
        for focused in [false, true] {
            let endpoint = client
                .endpoint(|_| Some("/dev/ttys009".into()), chain, |_| false)
                .unwrap();
            assert!(matches!(endpoint, Endpoint::Rex));
            assert_eq!(
                endpoint.focused(|_| panic!("Rex Server is a daemon"), || focused),
                Ok(focused)
            );
        }
    }

    #[test]
    fn tmux_focus_feature_does_not_vouch_for_the_gui_terminal() {
        let client = single_client("42|/dev/ttys009|0|256,focus").unwrap();
        let tty = |_| Some("/dev/ttys009".into());
        assert!(matches!(
            client.endpoint(tty, |_| Ok(Endpoint::Gui(21)), |_| false),
            Err(Refusal::TmuxUnverifiedTerminal)
        ));
        assert!(matches!(
            client.endpoint(tty, |_| Ok(Endpoint::Gui(21)), |pid| pid == 21),
            Ok(Endpoint::Gui(21))
        ));
        assert!(matches!(
            client.endpoint(tty, |_| Ok(Endpoint::Rex), |_| false),
            Ok(Endpoint::Rex)
        ));
    }

    #[test]
    fn the_tmux_endpoint_names_the_kernel_ancestor_server() {
        let endpoint = || {
            ancestry(42, 501, Some(4), |_| {
                Some(Process {
                    parent: 1,
                    uid: 501,
                    gui: false,
                    rex_server: false,
                    tty: None,
                    executable: "/opt/homebrew/bin/tmux".into(),
                    tmux_server: true,
                })
            })
        };
        assert!(matches!(
            endpoint().and_then(|endpoint| endpoint.admit(false)),
            Err(Refusal::TmuxNotAllowed)
        ));
        assert!(
            matches!(endpoint().and_then(|endpoint| endpoint.admit(true)), Ok(Endpoint::Tmux { pid: 42, executable })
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
            "42|/dev/ttys001|1|focus",
            "42|/dev/ttys001|0|256,focus\n43|/dev/ttys002|0|focus",
        ] {
            assert!(single_client(clients).is_err());
        }
    }
}
