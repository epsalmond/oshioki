//! Interoperable session openers for jumping from an approval request or
//! Ledger receipt back to the originating terminal, multiplexer, or harness.
//!
//! Configuration lives in `<state_dir>/openers.json` (mode 0600). Session
//! openers are opt-in (`enabled: false` by default). Rex ships as the first
//! built-in preset once enabled; any other terminal or harness works by
//! registering a `kind` and executable command. Remote hosts must be
//! explicitly allow-listed via `opener_host` in the signed configuration.
//! Oshioki never invokes a shell and never opens an unvalidated URL scheme
//! supplied by a remote request.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use oshioki_protocol::{OriginRefV1, valid_origin_kind};
use serde::{Deserialize, Serialize};

pub const OPENERS_FILE_NAME: &str = "openers.json";
const OPENERS_CONFIG_VERSION: u8 = 1;
const OPENER_TIMEOUT: Duration = Duration::from_secs(5);
const REX_CLI_TIMEOUT: &str = "3s";

/// On-disk configuration at `<state_dir>/openers.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenersConfig {
    #[serde(default = "default_version")]
    pub version: u8,
    /// Global switch allowing session opener buttons in approval windows and
    /// Ledger Activity. Opt-in (`false` by default).
    #[serde(default)]
    pub enabled: bool,
    /// Configured openers keyed by `OriginRefV1::kind` (e.g. `"rex"`, `"wezterm"`).
    #[serde(default)]
    pub openers: BTreeMap<String, OpenerEntry>,
}

const fn default_version() -> u8 {
    OPENERS_CONFIG_VERSION
}

const fn default_true() -> bool {
    true
}

impl Default for OpenersConfig {
    fn default() -> Self {
        Self {
            version: OPENERS_CONFIG_VERSION,
            enabled: false,
            openers: BTreeMap::new(),
        }
    }
}

/// One configured session opener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenerEntry {
    /// Human-readable label rendered on the button (`"Open in <label>"`).
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Direct `execve` argv (`command[0]` is the executable; no shell).
    /// When empty for `kind == "rex"`, the built-in Rex CLI integration runs.
    #[serde(default)]
    pub command: Vec<String>,
}

/// Resolved opener ready to display and invoke for one request's origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOpener {
    pub kind: String,
    pub label: String,
    pub command: Option<Vec<String>>,
}

/// Context passed on stdin as JSON to custom opener commands, and used by the
/// built-in Rex opener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenerPayload {
    pub version: u8,
    pub kind: String,
    pub target: String,
    pub host: String,
    pub mapped_host: String,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// True only when the request arrived over this approver's local Unix
    /// socket (not spoofable by a remote NATS requester's `request.host`).
    #[serde(default)]
    pub is_local: bool,
}

impl OpenersConfig {
    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join(OPENERS_FILE_NAME)
    }

    /// Loads `<state_dir>/openers.json`, returning defaults when absent.
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = Self::path(state_dir);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing symlinked openers config at {}", path.display());
            }
            Ok(_) => {}
        }
        let raw = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        Self::from_verified_bytes(&raw)
    }

    /// Parses and validates `OpenersConfig` directly from bytes already
    /// verified against `agent-settings.sig`.
    pub fn from_verified_bytes(raw: &[u8]) -> Result<Self> {
        let config: Self = serde_json::from_slice(raw).context("parse openers config JSON")?;
        config.validate()?;
        Ok(config)
    }

    /// Validates and serializes this config to its exact on-disk JSON bytes
    /// (with trailing newline) so callers can sign before writing.
    pub fn to_pretty_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Saves `<state_dir>/openers.json` atomically with mode `0600`.
    pub fn save(&self, state_dir: &Path) -> Result<()> {
        self.validate()?;
        fs::create_dir_all(state_dir).with_context(|| format!("create {}", state_dir.display()))?;
        let path = Self::path(state_dir);
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            bail!("refusing to overwrite symlinked {}", path.display());
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        let tmp = state_dir.join(format!(
            ".openers.json.tmp.{}.{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("create {}", tmp.display()))?;
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != OPENERS_CONFIG_VERSION {
            bail!("unsupported openers config version {}", self.version);
        }
        for (kind, entry) in &self.openers {
            if !valid_origin_kind(kind) {
                bail!("invalid opener kind {kind:?}");
            }
            if entry.label.trim().is_empty()
                || entry.label.chars().count() > 32
                || entry.label.chars().any(char::is_control)
            {
                bail!("invalid opener label for {kind}");
            }
            if kind != "rex" && entry.command.is_empty() {
                bail!("custom opener {kind} must specify a command");
            }
            if let Some(bin) = entry.command.first()
                && (bin.trim().is_empty() || bin.chars().any(char::is_control))
            {
                bail!("invalid executable path for opener {kind}");
            }
        }
        Ok(())
    }

    /// Resolves an enabled opener for `origin`, falling back to the built-in
    /// Rex opener when `origin.kind == "rex"` and `rex` is installed locally.
    pub fn resolve(&self, origin: &OriginRefV1) -> Option<ResolvedOpener> {
        self.resolve_with(origin, find_rex_binary)
    }

    fn resolve_with(
        &self,
        origin: &OriginRefV1,
        rex_locator: impl FnOnce() -> Option<PathBuf>,
    ) -> Option<ResolvedOpener> {
        if !self.enabled || origin.validate().is_err() {
            return None;
        }
        if let Some(entry) = self.openers.get(&origin.kind) {
            if !entry.enabled {
                return None;
            }
            if entry.command.is_empty() {
                if origin.kind == "rex" {
                    rex_locator()?;
                    return Some(ResolvedOpener {
                        kind: origin.kind.clone(),
                        label: entry.label.clone(),
                        command: None,
                    });
                }
                return None;
            }
            return Some(ResolvedOpener {
                kind: origin.kind.clone(),
                label: entry.label.clone(),
                command: Some(entry.command.clone()),
            });
        }
        if origin.kind == "rex" && rex_locator().is_some() {
            return Some(ResolvedOpener {
                kind: "rex".to_owned(),
                label: "Rex".to_owned(),
                command: None,
            });
        }
        None
    }
}

/// Validates a per-host opener alias (`mapped_host`) so it can never inject
/// CLI flags, control characters, or raw `host:port` addresses.
pub fn valid_mapped_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Locates the `rex` binary on PATH or standard user/Homebrew locations.
pub fn find_rex_binary() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("rex");
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    let mut extras = vec![
        PathBuf::from("/opt/homebrew/bin/rex"),
        PathBuf::from("/usr/local/bin/rex"),
        PathBuf::from("/Applications/Rex.app/Contents/MacOS/rex"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        extras.push(PathBuf::from(home).join(".local/bin/rex"));
    }
    extras.into_iter().find(|path| is_executable(path))
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Executes the resolved opener for `payload`. Runs synchronously with a short
/// bounded timeout; callers invoke this on a background thread so UI event
/// loops never stall.
pub fn invoke_opener(opener: &ResolvedOpener, payload: &OpenerPayload) -> Result<()> {
    if !valid_origin_kind(&payload.kind)
        || !oshioki_protocol::valid_origin_target_for_kind(&payload.kind, &payload.target)
        || !valid_mapped_host(&payload.mapped_host)
    {
        bail!("refusing to invoke opener with invalid origin or host target");
    }
    if let Some(command) = &opener.command {
        run_custom_opener(command, payload)
    } else if opener.kind == "rex" {
        run_builtin_rex_opener(payload)
    } else {
        bail!("no command configured for opener {}", opener.kind)
    }
}

fn run_custom_opener(command: &[String], payload: &OpenerPayload) -> Result<()> {
    let Some((program, args)) = command.split_first() else {
        bail!("opener command is empty");
    };
    let stdin_json = serde_json::to_vec(payload)?;
    let mut cmd = scrubbed_command(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn opener {program}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&stdin_json);
        });
    }
    wait_bounded(&mut child, OPENER_TIMEOUT, program)
}

fn run_builtin_rex_opener(payload: &OpenerPayload) -> Result<()> {
    let rex = find_rex_binary().context("rex binary not found")?;
    let remote_host = if payload.is_local {
        None
    } else {
        Some(payload.mapped_host.as_str())
    };

    // 1. Focus the block on its server (rejecting leading '-' via `--`).
    let mut focus_args = rex_base_args(remote_host);
    focus_args.extend(["focus".to_owned(), "--".to_owned(), payload.target.clone()]);
    let _ = run_rex_capture(&rex, &focus_args);

    // 2. Inspect the block to retrieve session_id and window_id for session.select.
    let mut inspect_args = rex_base_args(remote_host);
    inspect_args.extend([
        "block".to_owned(),
        "inspect".to_owned(),
        "--json".to_owned(),
        "--".to_owned(),
        payload.target.clone(),
    ]);
    if let Ok(output) = run_rex_capture(&rex, &inspect_args)
        && let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&output)
    {
        let block = parsed.get("block").unwrap_or(&parsed);
        if let Some(session_id) = block.get("session_id").and_then(serde_json::Value::as_str) {
            let mut action_args = serde_json::json!({ "session_id": session_id });
            if let Some(window_id) = block.get("window_id").and_then(serde_json::Value::as_str) {
                action_args["window_id"] = serde_json::Value::String(window_id.to_owned());
            }
            let mut select_args = rex_base_args(remote_host);
            select_args.extend([
                "do".to_owned(),
                "session.select".to_owned(),
                "--args".to_owned(),
                action_args.to_string(),
            ]);
            let _ = run_rex_capture(&rex, &select_args);
        }
    }

    // 3. Bring Rex.app forward behind the floating Oshioki approval window.
    #[cfg(target_os = "macos")]
    {
        let mut open = scrubbed_command("/usr/bin/open");
        open.args(["-b", "com.superlogical.rex"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(mut child) = open.spawn() {
            let _ = wait_bounded(&mut child, Duration::from_secs(2), "open");
        }
    }
    Ok(())
}

fn rex_base_args(remote_host: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--autostart=false".to_owned(),
        "--timeout".to_owned(),
        REX_CLI_TIMEOUT.to_owned(),
    ];
    if let Some(host) = remote_host {
        args.push("-S".to_owned());
        args.push(host.to_owned());
    }
    args
}

fn run_rex_capture(rex: &Path, args: &[String]) -> Result<Vec<u8>> {
    let mut cmd = scrubbed_command(rex);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().context("spawn rex")?;
    let stdout = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(reader) = stdout {
            use std::io::Read as _;
            let _ = reader.take(256 * 1024).read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    let deadline = Instant::now() + OPENER_TIMEOUT;
    wait_bounded(&mut child, OPENER_TIMEOUT, "rex")?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let Ok(buf) = rx.recv_timeout(remaining) else {
        kill_process_group(&mut child);
        bail!("rex stdout did not close within timeout");
    };
    Ok(buf)
}

fn scrubbed_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USER",
        "TMPDIR",
        "LANG",
        "XDG_RUNTIME_DIR",
        "REX_CLIENT",
    ] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    // Own process group so timeout kills the entire subtree cleanly.
    cmd.process_group(0);
    cmd
}

fn wait_bounded(child: &mut std::process::Child, timeout: Duration, name: &str) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            bail!("{name} exited with {status}");
        }
        if Instant::now() >= deadline {
            kill_process_group(child);
            let _ = child.wait();
            bail!("{name} timed out after {}ms", timeout.as_millis());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn kill_process_group(child: &mut std::process::Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(-pid),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-openers-{name}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_builtin_rex_only_when_installed_and_enabled() {
        let origin = OriginRefV1 {
            kind: "rex".into(),
            target: "block:01a2ba93-8f93-77e0-8247-54575521644e".into(),
        };
        // Default config is opt-in (disabled).
        let default_cfg = OpenersConfig::default();
        assert!(!default_cfg.enabled);
        assert!(
            default_cfg
                .resolve_with(&origin, || Some(PathBuf::from("/usr/local/bin/rex")))
                .is_none()
        );

        let config = OpenersConfig {
            enabled: true,
            ..OpenersConfig::default()
        };
        assert!(config.resolve_with(&origin, || None).is_none());
        let resolved = config
            .resolve_with(&origin, || Some(PathBuf::from("/usr/local/bin/rex")))
            .unwrap();
        assert_eq!(resolved.label, "Rex");
        assert!(resolved.command.is_none());

        // Non-block Rex targets (e.g. arbitrary session labels) are rejected.
        let spoofed = OriginRefV1 {
            kind: "rex".into(),
            target: "my-benign-session".into(),
        };
        assert!(
            config
                .resolve_with(&spoofed, || Some(PathBuf::from("/usr/local/bin/rex")))
                .is_none()
        );

        // Explicit disable turns off built-in Rex even when installed.
        let mut disabled = OpenersConfig {
            enabled: true,
            ..OpenersConfig::default()
        };
        disabled.openers.insert(
            "rex".into(),
            OpenerEntry {
                label: "Rex".into(),
                enabled: false,
                command: Vec::new(),
            },
        );
        assert!(
            disabled
                .resolve_with(&origin, || Some(PathBuf::from("/usr/local/bin/rex")))
                .is_none()
        );
    }

    #[test]
    fn custom_opener_config_round_trips_and_validates() {
        let dir = temp_state_dir("roundtrip");
        let mut config = OpenersConfig {
            enabled: true,
            ..OpenersConfig::default()
        };
        config.openers.insert(
            "wezterm".into(),
            OpenerEntry {
                label: "WezTerm".into(),
                enabled: true,
                command: vec!["/usr/local/bin/open-wezterm".into()],
            },
        );
        config.save(&dir).unwrap();
        let loaded = OpenersConfig::load(&dir).unwrap();
        assert_eq!(loaded, config);
        let resolved = loaded
            .resolve(&OriginRefV1 {
                kind: "wezterm".into(),
                target: "42".into(),
            })
            .unwrap();
        assert_eq!(resolved.label, "WezTerm");
        assert_eq!(
            resolved.command.as_deref(),
            Some(&["/usr/local/bin/open-wezterm".to_owned()][..])
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_flag_injection_and_port_in_mapped_host_and_target() {
        assert!(!valid_mapped_host("-S=evil"));
        assert!(!valid_mapped_host("host with spaces"));
        assert!(!valid_mapped_host("devbox-01.ts.net:443"));
        assert!(valid_mapped_host("devbox-01.ts.net"));
        let opener = ResolvedOpener {
            kind: "rex".into(),
            label: "Rex".into(),
            command: Some(vec!["/bin/true".into()]),
        };
        let bad = OpenerPayload {
            version: 1,
            kind: "rex".into(),
            target: "-S=evil".into(),
            host: "devbox".into(),
            mapped_host: "devbox".into(),
            user: "alice".into(),
            session: None,
            is_local: false,
        };
        assert!(invoke_opener(&opener, &bad).is_err());

        let bad_rex_label = OpenerPayload {
            target: "session-name".into(),
            ..bad
        };
        assert!(invoke_opener(&opener, &bad_rex_label).is_err());
    }
}
