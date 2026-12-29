//! Agent skill management (`oshioki skill setup|remove|status` and
//! `oshioki __internal skill`).
//!
//! Installs a lightweight stub at `~/.agents/skills/oshioki/SKILL.md` that
//! instructs agents to run `oshioki __internal skill` (falling back to
//! `/usr/local/sbin/oshioki` on Debian/Ubuntu where the binary sits outside
//! non-root `PATH`), keeping the guide in sync with the installed Oshioki
//! version.

use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal as _, Write as _};
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::Subcommand;
use nix::errno::Errno;
use nix::fcntl::{OFlag, openat, renameat};
use nix::sys::stat::{Mode, fchmod, fstat, mkdirat};
use nix::unistd::{
    UnlinkatFlags, close, fchown, getegid, geteuid, read, setegid, seteuid, unlinkat,
};

const SKILL_DIR_REL: &str = ".agents/skills/oshioki";
const SKILL_FILE_NAME: &str = "SKILL.md";
const STUB_MARKER: &str = "<!-- Installed by \"oshioki skill setup\".";

const SKILL_STUB: &str = r#"---
name: oshioki
description: Add concise context to sudo requests approved through Oshioki and respond cleanly to safety-filter feedback.
metadata:
  oshioki-stub: "1"
---
<!-- Installed by "oshioki skill setup". Remove it with "oshioki skill remove". -->

Run `oshioki __internal skill` (or `/usr/local/sbin/oshioki __internal skill` if `oshioki` is not on your `PATH`) and follow the guide it prints. The guide comes from the installed Oshioki CLI, so it matches the version on this machine.
"#;

const SKILL_GUIDE: &str = r#"# Oshioki

Oshioki routes privileged `sudo` commands to a human approver (Touch ID on macOS or a passkey in a browser) and may run a user-configured safety filter before prompting the human.

## Explain why you need `sudo`

Whenever you run `sudo`, set `OSHIOKI_REASON` to a concise, accurate, single-line explanation of **why** the elevated command is needed (at most 512 characters):

```sh
OSHIOKI_REASON="Reload caddy after fixing the TLS redirect block in Caddyfile" \
  sudo systemctl reload caddy
```

Rules for `OSHIOKI_REASON`:
- Be truthful and specific. Oshioki displays your explanation separately from the signed command as an unverified claim, and a safety filter checks whether your reason matches the actual command and arguments.
- Never include secrets, tokens, or passwords in `OSHIOKI_REASON`.
- Keep it to one short sentence (newlines are folded to spaces; values over 512 characters are dropped).
- Optionally set `OSHIOKI_SESSION` (at most 64 characters) to label your current task or session.

## Session jump links

If you are running inside a supported terminal or multiplexer (such as Rex via `REX_BLOCK`, WezTerm via `WEZTERM_PANE`, Kitty via `KITTY_WINDOW_ID`, tmux via `TMUX_PANE`, or iTerm2 via `ITERM_SESSION_ID`), Oshioki captures your pane locator automatically so the human approver can jump straight to your session while reviewing the request.

Custom harnesses can also advertise an explicit locator with `OSHIOKI_SESSION_ORIGIN="<kind>:<target>"` (lowercase `kind`, non-control `target`, never starting with `-`; for `kind=rex`, `target` must be a strict `block:<hex-or-hyphen>` ID). Session openers are opt-in on the approver, and remote hosts must be explicitly allow-listed in the approver's configuration.

## Handling safety-filter auto-denial

If the approver configured an auto-deny safety filter for this host and your request is blocked, `sudo` exits immediately with an error like:

```text
error: sudo request denied by safety filter (jev): ...
```

When you see this:
- Read the feedback carefully—it explains why the command was rejected or what needs to be fixed.
- Do not retry the exact same command unchanged.
- Fix the command (narrow its scope, validate inputs first, or use a safer command), explain the fix honestly in `OSHIOKI_REASON`, and try again only if the operation is safe and necessary.
"#;

#[derive(Debug, Subcommand)]
pub(super) enum SkillCommand {
    /// Install the Oshioki agent skill stub into ~/.agents/skills/oshioki/SKILL.md.
    Setup {
        /// Override the home directory where `.agents/skills/oshioki` is installed.
        #[arg(long, hide = true)]
        home: Option<PathBuf>,
    },
    /// Remove the Oshioki-managed agent skill stub from ~/.agents/skills/oshioki/SKILL.md.
    Remove {
        /// Override the home directory where `.agents/skills/oshioki` is installed.
        #[arg(long, hide = true)]
        home: Option<PathBuf>,
    },
    /// Show whether the Oshioki agent skill stub is installed.
    Status {
        /// Override the home directory to inspect.
        #[arg(long, hide = true)]
        home: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, Subcommand)]
pub(super) enum InternalCommand {
    /// Print the version-matched agent skill guide.
    Skill,
}

pub(super) fn run_skill(command: SkillCommand) -> Result<()> {
    match command {
        SkillCommand::Setup { home } => {
            let target = resolve_target_home(home.as_deref())?;
            let path = install_stub_at(&target)?;
            println!("Installed Oshioki agent skill stub at {}", path.display());
            Ok(())
        }
        SkillCommand::Remove { home } => {
            let target = resolve_target_home(home.as_deref())?;
            match remove_stub_at(&target)? {
                Some(path) => println!("Removed Oshioki agent skill stub at {}", path.display()),
                None => println!(
                    "No Oshioki-managed skill stub found at {}",
                    skill_file_path(&target.home).display()
                ),
            }
            Ok(())
        }
        SkillCommand::Status { home } => {
            let target = resolve_target_home(home.as_deref())?;
            let path = skill_file_path(&target.home);
            if is_managed_stub(&path)? {
                println!("installed: {}", path.display());
            } else if path.exists() {
                println!("present (not managed by Oshioki): {}", path.display());
            } else {
                println!("not installed ({})", path.display());
            }
            Ok(())
        }
    }
}

pub(super) fn run_internal(command: InternalCommand) {
    match command {
        InternalCommand::Skill => {
            print!("{SKILL_GUIDE}");
        }
    }
}

/// Offers interactively to install the agent skill stub when running on a TTY.
/// Never prompts in non-interactive shells or CI.
pub(super) fn maybe_offer_interactive_install(install_skill: bool, no_skill: bool) -> Result<()> {
    if no_skill {
        return Ok(());
    }
    let target = resolve_target_home(None)?;
    let path = skill_file_path(&target.home);
    if is_managed_stub(&path)? {
        return Ok(());
    }
    if install_skill {
        let installed = install_stub_at(&target)?;
        println!(
            "Installed Oshioki agent skill stub at {}",
            installed.display()
        );
        return Ok(());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Ok(());
    }
    print!(
        "Install the Oshioki agent skill stub into {}? [Y/n] ",
        path.display()
    );
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    if answer.is_empty() || matches!(answer.as_str(), "y" | "yes") {
        let installed = install_stub_at(&target)?;
        println!(
            "Installed Oshioki agent skill stub at {}",
            installed.display()
        );
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct TargetHome {
    home: PathBuf,
    owner: Option<(nix::unistd::Uid, nix::unistd::Gid)>,
}

fn resolve_target_home(explicit: Option<&Path>) -> Result<TargetHome> {
    if let Some(home) = explicit {
        return Ok(TargetHome {
            home: home.to_path_buf(),
            owner: None,
        });
    }
    // When invoked under `sudo`, write into the invoking user's `~/.agents`
    // with their ownership rather than into `/root/.agents`.
    if nix::unistd::geteuid().is_root()
        && let Ok(sudo_user) = std::env::var("SUDO_USER")
        && !sudo_user.is_empty()
        && sudo_user != "root"
        && let Ok(Some(user)) = nix::unistd::User::from_name(&sudo_user)
    {
        return Ok(TargetHome {
            home: user.dir,
            owner: Some((user.uid, user.gid)),
        });
    }
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .context("HOME is not set")?;
    Ok(TargetHome { home, owner: None })
}

fn skill_dir_path(home: &Path) -> PathBuf {
    home.join(SKILL_DIR_REL)
}

fn skill_file_path(home: &Path) -> PathBuf {
    skill_dir_path(home).join(SKILL_FILE_NAME)
}

/// Owns a POSIX file descriptor and closes it via safe `nix::unistd::close` on drop.
struct SafeFd(RawFd);

impl SafeFd {
    fn open_dir_root(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("open directory {}", path.display()))?;
        // Convert to a duplicated fd via `openat(".", ...)` so `SafeFd` owns it
        // cleanly without unsafe `from_raw_fd`.
        let fd = openat(
            Some(file.as_raw_fd()),
            ".",
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("open directory fd {}", path.display()))?;
        Ok(Self(fd))
    }

    fn open_dir_at(&self, name: &str) -> std::result::Result<Self, Errno> {
        let fd = openat(
            Some(self.0),
            name,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self(fd))
    }

    fn raw(&self) -> RawFd {
        self.0
    }
}

impl Drop for SafeFd {
    fn drop(&mut self) {
        let _ = close(self.0);
    }
}

fn ensure_dir_fd_no_symlink(target: &TargetHome) -> Result<SafeFd> {
    let mut dir = SafeFd::open_dir_root(&target.home)?;
    for segment in [".agents", "skills", "oshioki"] {
        match dir.open_dir_at(segment) {
            Ok(next) => {
                dir = next;
            }
            Err(Errno::ENOENT) => {
                match mkdirat(Some(dir.raw()), segment, Mode::from_bits_truncate(0o755)) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(error) => {
                        return Err(anyhow::Error::new(error))
                            .with_context(|| format!("create directory {segment}"));
                    }
                }
                let next = dir.open_dir_at(segment).map_err(|error| {
                    if error == Errno::ELOOP || error == Errno::ENOTDIR {
                        anyhow::anyhow!("refusing symlink or non-directory at {segment}")
                    } else {
                        anyhow::anyhow!("open created directory {segment}: {error}")
                    }
                })?;
                fchmod(next.raw(), Mode::from_bits_truncate(0o755))
                    .with_context(|| format!("set permissions on {segment}"))?;
                if let Some((uid, gid)) = target.owner {
                    fchown(next.raw(), Some(uid), Some(gid))
                        .with_context(|| format!("set ownership on {segment}"))?;
                }
                dir = next;
            }
            Err(Errno::ELOOP | Errno::ENOTDIR) => {
                bail!("refusing to follow symlink or non-directory at {segment}");
            }
            Err(error) => {
                return Err(anyhow::Error::new(error))
                    .with_context(|| format!("open directory {segment}"));
            }
        }
    }
    Ok(dir)
}

fn open_existing_dir_fd_no_symlink(home: &Path) -> Result<Option<SafeFd>> {
    let mut dir = match SafeFd::open_dir_root(home) {
        Ok(fd) => fd,
        Err(error) => {
            if home.exists() {
                return Err(error);
            }
            return Ok(None);
        }
    };
    for segment in [".agents", "skills", "oshioki"] {
        match dir.open_dir_at(segment) {
            Ok(next) => dir = next,
            Err(Errno::ENOENT) => return Ok(None),
            Err(Errno::ELOOP | Errno::ENOTDIR) => {
                bail!("refusing to follow symlink or non-directory at {segment}");
            }
            Err(error) => {
                return Err(anyhow::Error::new(error))
                    .with_context(|| format!("inspect directory {segment}"));
            }
        }
    }
    Ok(Some(dir))
}

fn is_managed_stub_at(dir: &SafeFd) -> Result<Option<bool>> {
    let fd = match openat(
        Some(dir.raw()),
        SKILL_FILE_NAME,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => SafeFd(fd),
        Err(Errno::ENOENT) => return Ok(None),
        Err(Errno::ELOOP) => bail!("refusing to inspect symlink at {SKILL_FILE_NAME}"),
        Err(error) => {
            return Err(anyhow::Error::new(error))
                .with_context(|| format!("inspect {SKILL_FILE_NAME}"));
        }
    };
    let stat = fstat(fd.raw()).context("stat skill stub")?;
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Ok(Some(false));
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = read(fd.raw(), &mut chunk).context("read skill stub")?;
        if n == 0 {
            break;
        }
        if buf.len() + n > 64 * 1024 {
            return Ok(Some(false));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&buf);
    Ok(Some(text.contains(STUB_MARKER)))
}

fn is_managed_stub(path: &Path) -> Result<bool> {
    let Some(home) = path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
    else {
        return Ok(false);
    };
    let Some(dir) = open_existing_dir_fd_no_symlink(home)? else {
        return Ok(false);
    };
    Ok(is_managed_stub_at(&dir)?.unwrap_or(false))
}

/// Temporarily drops effective UID/GID (and clears supplementary groups on
/// Linux; `nix 0.29` gates `setgroups`/`initgroups` out on Apple targets and
/// this crate forbids `unsafe_code`) to `target.owner` while root operates
/// inside an unprivileged user's home directory, preventing any privilege
/// escalation through directory or symlink races.
struct DroppedPrivilege {
    user: nix::unistd::Uid,
    group: nix::unistd::Gid,
    #[cfg(target_os = "linux")]
    supplementary_groups: Vec<nix::unistd::Gid>,
}

impl DroppedPrivilege {
    fn enter(owner: Option<(nix::unistd::Uid, nix::unistd::Gid)>) -> Result<Option<Self>> {
        let Some((uid, gid)) = owner else {
            return Ok(None);
        };
        let user = geteuid();
        let group = getegid();
        if !user.is_root() || (user == uid && group == gid) {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        let supplementary_groups = {
            let saved = nix::unistd::getgroups()
                .context("read supplementary groups before dropping privilege")?;
            nix::unistd::setgroups(&[])
                .context("clear supplementary groups for user skill install")?;
            saved
        };
        if let Err(error) = setegid(gid) {
            #[cfg(target_os = "linux")]
            let _ = nix::unistd::setgroups(&supplementary_groups);
            return Err(anyhow::Error::new(error))
                .context("drop effective gid for user skill install");
        }
        if let Err(error) = seteuid(uid) {
            let _ = setegid(group);
            #[cfg(target_os = "linux")]
            let _ = nix::unistd::setgroups(&supplementary_groups);
            return Err(anyhow::Error::new(error))
                .context("drop effective uid for user skill install");
        }
        Ok(Some(Self {
            user,
            group,
            #[cfg(target_os = "linux")]
            supplementary_groups,
        }))
    }
}

impl Drop for DroppedPrivilege {
    fn drop(&mut self) {
        let _ = seteuid(self.user);
        let _ = setegid(self.group);
        #[cfg(target_os = "linux")]
        let _ = nix::unistd::setgroups(&self.supplementary_groups);
    }
}

fn install_stub_at(target: &TargetHome) -> Result<PathBuf> {
    let _priv_guard = DroppedPrivilege::enter(target.owner)?;
    let dir = ensure_dir_fd_no_symlink(target)?;
    let dir_path = skill_dir_path(&target.home);
    let path = skill_file_path(&target.home);
    if matches!(is_managed_stub_at(&dir)?, Some(false)) {
        bail!(
            "{} already exists and was not installed by Oshioki; remove or move it first",
            path.display()
        );
    }
    let tmp_name = format!(
        ".SKILL.md.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    );
    // Create the temp file strictly relative to the already-validated directory
    // descriptor so an intermediate symlink swap can never redirect creation.
    let tmp_fd = SafeFd(
        openat(
            Some(dir.raw()),
            tmp_name.as_str(),
            OFlag::O_RDWR
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC
                | OFlag::O_NONBLOCK,
            Mode::from_bits_truncate(0o644),
        )
        .map_err(anyhow::Error::new)
        .with_context(|| format!("create temporary skill stub {tmp_name}"))?,
    );
    let write_res = (|| -> Result<()> {
        let tmp_stat = fstat(tmp_fd.raw()).context("stat temporary skill stub")?;
        if (tmp_stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!("temporary skill stub is not a regular file");
        }
        // Re-open the already-created descriptor via `/dev/fd/<n>` (avoiding
        // any path traversal of the user's home directory), verifying that the
        // opened File points to the exact same (dev, ino).
        let dev_fd_path = format!("/dev/fd/{}", tmp_fd.raw());
        let mut file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(&dev_fd_path)
            .or_else(|_| {
                OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(dir_path.join(&tmp_name))
            })
            .with_context(|| format!("open temporary skill stub {tmp_name} for writing"))?;
        let meta = file
            .metadata()
            .context("stat opened temporary skill stub")?;
        #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
        if (tmp_stat.st_dev as u64, tmp_stat.st_ino as u64) != (meta.dev(), meta.ino()) {
            bail!("temporary skill stub changed while opening");
        }
        file.write_all(SKILL_STUB.as_bytes())?;
        fchmod(file.as_raw_fd(), Mode::from_bits_truncate(0o644))?;
        if let Some((uid, gid)) = target.owner
            && (meta.uid() != uid.as_raw() || meta.gid() != gid.as_raw())
        {
            fchown(file.as_raw_fd(), Some(uid), Some(gid))
                .context("set ownership on temporary skill stub")?;
        }
        file.sync_all().context("fsync temporary skill stub")?;
        Ok(())
    })();
    drop(tmp_fd);
    if let Err(error) = write_res {
        let _ = unlinkat(
            Some(dir.raw()),
            tmp_name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        );
        return Err(error);
    }
    if let Err(error) = renameat(
        Some(dir.raw()),
        tmp_name.as_str(),
        Some(dir.raw()),
        SKILL_FILE_NAME,
    ) {
        let _ = unlinkat(
            Some(dir.raw()),
            tmp_name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        );
        return Err(anyhow::Error::new(error))
            .with_context(|| format!("install skill stub at {}", path.display()));
    }
    Ok(path)
}

fn remove_stub_at(target: &TargetHome) -> Result<Option<PathBuf>> {
    let _priv_guard = DroppedPrivilege::enter(target.owner)?;
    let path = skill_file_path(&target.home);
    let Some(dir) = open_existing_dir_fd_no_symlink(&target.home)? else {
        return Ok(None);
    };
    match is_managed_stub_at(&dir)? {
        None => return Ok(None),
        Some(false) => bail!(
            "{} was not installed by Oshioki; refusing to delete it",
            path.display()
        ),
        Some(true) => {}
    }
    unlinkat(Some(dir.raw()), SKILL_FILE_NAME, UnlinkatFlags::NoRemoveDir)
        .with_context(|| format!("remove {}", path.display()))?;
    drop(dir);
    // Remove the empty `oshioki` skill folder if nothing else lives there.
    let _ = fs::remove_dir(skill_dir_path(&target.home));
    Ok(Some(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-skill-test-{name}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn setup_and_remove_stub_round_trip() {
        let home = temp_home("roundtrip");
        let target = TargetHome {
            home: home.clone(),
            owner: None,
        };
        let path = install_stub_at(&target).unwrap();
        assert!(path.is_file());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("oshioki __internal skill"));
        assert!(text.contains("/usr/local/sbin/oshioki __internal skill"));
        assert!(is_managed_stub(&path).unwrap());

        // Idempotent reinstall succeeds.
        install_stub_at(&target).unwrap();

        // Remove deletes managed stub.
        assert_eq!(remove_stub_at(&target).unwrap(), Some(path.clone()));
        assert!(!path.exists());
        assert_eq!(remove_stub_at(&target).unwrap(), None);

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn refuses_to_overwrite_or_delete_unmanaged_skill() {
        let home = temp_home("unmanaged");
        let target = TargetHome {
            home: home.clone(),
            owner: None,
        };
        let dir = skill_dir_path(&home);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(SKILL_FILE_NAME);
        fs::write(&path, "# user custom skill\n").unwrap();

        assert!(install_stub_at(&target).is_err());
        assert!(remove_stub_at(&target).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "# user custom skill\n");

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn refuses_symlinked_agents_dir() {
        let home = temp_home("symlink");
        let target = TargetHome {
            home: home.clone(),
            owner: None,
        };
        let outside = temp_home("outside");
        std::os::unix::fs::symlink(&outside, home.join(".agents")).unwrap();

        assert!(install_stub_at(&target).is_err());

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn does_not_hang_on_fifo_at_skill_path() {
        let home = temp_home("fifo");
        let target = TargetHome {
            home: home.clone(),
            owner: None,
        };
        let dir = skill_dir_path(&home);
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join(SKILL_FILE_NAME);
        nix::unistd::mkfifo(&fifo, Mode::from_bits_truncate(0o600)).unwrap();

        // Must immediately detect non-regular file and refuse to overwrite
        // instead of blocking on FIFO open.
        assert!(install_stub_at(&target).is_err());
        assert!(remove_stub_at(&target).is_err());

        let _ = fs::remove_dir_all(&home);
    }
}
