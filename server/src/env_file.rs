//! Optional private `KEY=VALUE` configuration file loader for `oshioki-server`.
//!
//! Secrets read from `--env-file` or `OSHIOKI_ENV_FILE` are held in memory in
//! [`ServerEnv`] rather than mutated into the process environment, keeping
//! credentials out of `/proc/<pid>/environ` and avoiding `unsafe`
//! `std::env::set_var` in Rust 2024.

use anyhow::{Context as _, Result, bail};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File},
    io::Read as _,
    path::{Path, PathBuf},
};

const ENV_FILE_VAR: &str = "OSHIOKI_ENV_FILE";
const MAX_ENV_FILE_BYTES: u64 = 64 * 1024;

/// Exhaustive allowlist of configuration keys read by `oshioki-server` and its
/// NATS transport. Unknown keys fail closed so typos or unintended variables
/// are never silently accepted.
const ALLOWED_ENV_KEYS: [&str; 15] = [
    "NATS_PASS",
    "NATS_URL",
    "NATS_USER",
    "OSHIOKI_ALLOW_PLAINTEXT_NATS",
    "OSHIOKI_DARWIN_DIST",
    "OSHIOKI_LAUNCHD_SOCKET",
    "OSHIOKI_LISTEN",
    "OSHIOKI_NTFY_URL",
    "OSHIOKI_ORIGIN",
    "OSHIOKI_RP_ID",
    "OSHIOKI_STATE_PATH",
    "OSHIOKI_TRANSPORT",
    "OSHIOKI_VAPID_KEY_PATH",
    "OSHIOKI_VAPID_SUBJECT",
    "RUST_LOG",
];

/// Resolved configuration lookup combining the process environment (highest
/// precedence) with an optional private env file.
#[derive(Default, Clone)]
pub(crate) struct ServerEnv {
    file: BTreeMap<String, String>,
    #[cfg(test)]
    process_override: Option<BTreeMap<String, String>>,
}

impl fmt::Debug for ServerEnv {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.file.keys().map(String::as_str).collect();
        formatter
            .debug_struct("ServerEnv")
            .field("file_keys", &keys)
            .finish_non_exhaustive()
    }
}

impl ServerEnv {
    fn from_file(file: BTreeMap<String, String>) -> Self {
        Self {
            file,
            #[cfg(test)]
            process_override: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_maps(
        process: BTreeMap<String, String>,
        file: BTreeMap<String, String>,
    ) -> Self {
        Self {
            file,
            process_override: Some(process),
        }
    }

    /// Look up a UTF-8 setting. Explicit process environment variables take
    /// precedence over entries loaded from `--env-file` / `OSHIOKI_ENV_FILE`.
    pub(crate) fn get(&self, name: &str) -> Option<String> {
        #[cfg(test)]
        if let Some(process) = &self.process_override {
            return process.get(name).or_else(|| self.file.get(name)).cloned();
        }
        match std::env::var(name) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => self.file.get(name).cloned(),
            Err(std::env::VarError::NotUnicode(_)) => None,
        }
    }

    /// Look up a path-like setting preserving non-UTF-8 process env values.
    pub(crate) fn get_os(&self, name: &str) -> Option<OsString> {
        #[cfg(test)]
        if let Some(process) = &self.process_override {
            return process
                .get(name)
                .or_else(|| self.file.get(name))
                .map(OsString::from);
        }
        std::env::var_os(name).or_else(|| self.file.get(name).map(OsString::from))
    }

    pub(crate) fn required(&self, name: &str) -> Result<String> {
        self.get(name).with_context(|| format!("{name} not set"))
    }
}

/// Load optional configuration from `--env-file` (preferred) or
/// `OSHIOKI_ENV_FILE`. When neither is supplied, only the process environment
/// is consulted.
pub(crate) fn load_server_env(cli_env_file: Option<&Path>) -> Result<ServerEnv> {
    let env_var = std::env::var_os(ENV_FILE_VAR);
    load_server_env_with(cli_env_file, env_var.as_deref())
}

fn load_server_env_with(
    cli_env_file: Option<&Path>,
    env_var_path: Option<&OsStr>,
) -> Result<ServerEnv> {
    let selected = cli_env_file
        .map(Path::to_path_buf)
        .or_else(|| env_var_path.map(PathBuf::from));
    let file = match selected {
        Some(path) => read_and_parse_env_file(&path)?,
        None => BTreeMap::new(),
    };
    Ok(ServerEnv::from_file(file))
}

/// Build the tracing `EnvFilter` from the resolved `RUST_LOG` value, always
/// preserving the `oshioki_server=info` baseline directive.
pub(crate) fn build_env_filter(rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    let base = rust_log
        .map(|spec| tracing_subscriber::EnvFilter::builder().parse_lossy(spec))
        .unwrap_or_default();
    base.add_directive("oshioki_server=info".parse().expect("valid directive"))
}

fn read_and_parse_env_file(path: &Path) -> Result<BTreeMap<String, String>> {
    if path.as_os_str().is_empty() {
        bail!("env file path must not be empty");
    }
    if !path.is_absolute() {
        bail!("env file path must be absolute: {}", path.display());
    }

    let file = open_and_validate_env_file(path)?;
    let mut raw = Vec::new();
    file.take(MAX_ENV_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("read env file {}", path.display()))?;
    if raw.len() as u64 > MAX_ENV_FILE_BYTES {
        bail!(
            "env file {} exceeds maximum size of {MAX_ENV_FILE_BYTES} bytes",
            path.display()
        );
    }
    let content = String::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("env file {} is not valid UTF-8", path.display()))?;
    parse_env_str(&content)
}

#[cfg(unix)]
fn open_and_validate_env_file(path: &Path) -> Result<File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            bail!("env file must not be a symlink: {}", path.display());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open env file {}", path.display()));
        }
    };

    let metadata = file
        .metadata()
        .with_context(|| format!("inspect env file {}", path.display()))?;
    validate_unix_metadata(
        path,
        metadata.is_file(),
        metadata.len(),
        metadata.uid(),
        metadata.mode(),
        nix::unistd::geteuid().as_raw(),
    )?;

    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("env file path must name a file: {}", path.display()))?;
    let parent_meta = fs::metadata(parent)
        .with_context(|| format!("inspect env file parent directory {}", parent.display()))?;
    if !parent_meta.is_dir() {
        bail!("env file parent is not a directory: {}", parent.display());
    }
    let parent_mode = parent_meta.mode() & 0o7777;
    if parent_mode & 0o002 != 0 {
        bail!(
            "env file parent directory {} must not be world-writable (mode {:04o})",
            parent.display(),
            parent_mode
        );
    }

    Ok(file)
}

#[cfg(unix)]
fn validate_unix_metadata(
    path: &Path,
    is_file: bool,
    len: u64,
    uid: u32,
    mode: u32,
    euid: u32,
) -> Result<()> {
    if !is_file {
        bail!("env file must be a regular file: {}", path.display());
    }
    if uid != 0 && uid != euid {
        bail!(
            "env file {} must be owned by root or effective uid {euid}, found uid {uid}",
            path.display()
        );
    }
    let perms = mode & 0o7777;
    if perms & 0o027 != 0 {
        bail!(
            "env file {} has unsafe permissions {:04o}; must not be group-writable or world-accessible",
            path.display(),
            perms
        );
    }
    if len > MAX_ENV_FILE_BYTES {
        bail!(
            "env file {} exceeds maximum size of {MAX_ENV_FILE_BYTES} bytes",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn open_and_validate_env_file(path: &Path) -> Result<File> {
    let symlink_meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspect env file {}", path.display()))?;
    if symlink_meta.file_type().is_symlink() {
        bail!("env file must not be a symlink: {}", path.display());
    }
    let file = File::open(path).with_context(|| format!("open env file {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect env file {}", path.display()))?;
    if !metadata.is_file() {
        bail!("env file must be a regular file: {}", path.display());
    }
    if metadata.len() > MAX_ENV_FILE_BYTES {
        bail!(
            "env file {} exceeds maximum size of {MAX_ENV_FILE_BYTES} bytes",
            path.display()
        );
    }
    Ok(file)
}

fn parse_env_str(content: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for (index, line) in content.split('\n').enumerate() {
        let line_no = index + 1;
        if line.contains('\0') {
            bail!("env file line {line_no}: contains NUL byte");
        }
        if line.contains('\r') {
            bail!("env file line {line_no}: contains carriage return");
        }
        let trimmed = line.trim_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            bail!("env file line {line_no}: expected KEY=VALUE");
        };
        if key.is_empty() {
            bail!("env file line {line_no}: empty key");
        }
        if !ALLOWED_ENV_KEYS.contains(&key) {
            if is_safe_key_for_error(key) {
                bail!("env file line {line_no}: unknown key '{key}'");
            }
            bail!("env file line {line_no}: invalid key");
        }
        if values.contains_key(key) {
            bail!("env file line {line_no}: duplicate key '{key}'");
        }
        if value.contains(['\0', '\r', '\n']) {
            bail!("env file line {line_no}: invalid control character in value for '{key}'");
        }
        values.insert(key.to_owned(), value.to_owned());
    }
    Ok(values)
}

fn is_safe_key_for_error(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    key.len() <= 64
        && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "oshioki-server-envfile-{label}-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&path).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }

        fn write_file(&self, name: &str, content: &[u8], mode: u32) -> PathBuf {
            let path = self.path.join(name);
            fs::write(&path, content).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let _ = mode;
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn loads_valid_0600_and_0640_files_with_all_known_keys() {
        let dir = TempDir::new("valid");
        let content = concat!(
            "# Server environment\n",
            "\n",
            "  # indented comment\n",
            "NATS_URL=tls://nats.example.com:4222\n",
            "NATS_USER=oshioki-server\n",
            "NATS_PASS=super-secret-pass=with=equals\n",
            "OSHIOKI_ALLOW_PLAINTEXT_NATS=0\n",
            "OSHIOKI_STATE_PATH=/var/lib/oshioki/state.sqlite3\n",
            "OSHIOKI_LAUNCHD_SOCKET=Listeners\n",
            "OSHIOKI_LISTEN=127.0.0.1:8443\n",
            "OSHIOKI_DARWIN_DIST=/opt/oshioki/dist/v1/darwin-arm64\n",
            "OSHIOKI_ORIGIN=https://sudo.example.com\n",
            "OSHIOKI_RP_ID=sudo.example.com\n",
            "OSHIOKI_TRANSPORT=nats\n",
            "OSHIOKI_NTFY_URL=https://ntfy.example.com/topic\n",
            "OSHIOKI_VAPID_KEY_PATH=/var/lib/oshioki/vapid.pem\n",
            "OSHIOKI_VAPID_SUBJECT=mailto:ops@example.com\n",
            "RUST_LOG=info,oshioki_transport=debug\n",
        );

        for mode in [0o600_u32, 0o640_u32] {
            let path = dir.write_file(&format!("server-{mode:o}.env"), content.as_bytes(), mode);
            let parsed = read_and_parse_env_file(&path).unwrap();
            assert_eq!(parsed.len(), ALLOWED_ENV_KEYS.len());
            assert_eq!(
                parsed.get("NATS_URL").map(String::as_str),
                Some("tls://nats.example.com:4222")
            );
            assert_eq!(
                parsed.get("NATS_USER").map(String::as_str),
                Some("oshioki-server")
            );
            assert_eq!(
                parsed.get("NATS_PASS").map(String::as_str),
                Some("super-secret-pass=with=equals")
            );
            assert_eq!(
                parsed.get("OSHIOKI_STATE_PATH").map(String::as_str),
                Some("/var/lib/oshioki/state.sqlite3")
            );
            assert_eq!(
                parsed.get("OSHIOKI_LAUNCHD_SOCKET").map(String::as_str),
                Some("Listeners")
            );
            assert_eq!(
                parsed.get("OSHIOKI_LISTEN").map(String::as_str),
                Some("127.0.0.1:8443")
            );
            assert_eq!(
                parsed.get("OSHIOKI_DARWIN_DIST").map(String::as_str),
                Some("/opt/oshioki/dist/v1/darwin-arm64")
            );
            assert_eq!(
                parsed.get("OSHIOKI_ORIGIN").map(String::as_str),
                Some("https://sudo.example.com")
            );
            assert_eq!(
                parsed.get("OSHIOKI_RP_ID").map(String::as_str),
                Some("sudo.example.com")
            );
            assert_eq!(
                parsed.get("OSHIOKI_TRANSPORT").map(String::as_str),
                Some("nats")
            );
            assert_eq!(
                parsed.get("OSHIOKI_NTFY_URL").map(String::as_str),
                Some("https://ntfy.example.com/topic")
            );
            assert_eq!(
                parsed.get("OSHIOKI_VAPID_KEY_PATH").map(String::as_str),
                Some("/var/lib/oshioki/vapid.pem")
            );
            assert_eq!(
                parsed.get("OSHIOKI_VAPID_SUBJECT").map(String::as_str),
                Some("mailto:ops@example.com")
            );
            assert_eq!(
                parsed.get("RUST_LOG").map(String::as_str),
                Some("info,oshioki_transport=debug")
            );
        }
    }

    #[test]
    fn cli_env_file_precedence_and_process_env_override() {
        let dir = TempDir::new("precedence");
        let cli_path = dir.write_file(
            "cli.env",
            b"OSHIOKI_LISTEN=127.0.0.1:9443\nNATS_PASS=cli-secret\nRUST_LOG=warn\n",
            0o600,
        );
        let env_path = dir.write_file(
            "env.env",
            b"OSHIOKI_LISTEN=127.0.0.1:7443\nNATS_PASS=env-secret\n",
            0o600,
        );

        let from_cli = load_server_env_with(Some(&cli_path), Some(env_path.as_os_str())).unwrap();
        assert_eq!(
            from_cli.file.get("OSHIOKI_LISTEN").map(String::as_str),
            Some("127.0.0.1:9443")
        );
        assert_eq!(
            from_cli.file.get("NATS_PASS").map(String::as_str),
            Some("cli-secret")
        );

        let from_env_var = load_server_env_with(None, Some(env_path.as_os_str())).unwrap();
        assert_eq!(
            from_env_var.file.get("OSHIOKI_LISTEN").map(String::as_str),
            Some("127.0.0.1:7443")
        );

        let none = load_server_env_with(None, None).unwrap();
        assert!(none.file.is_empty());

        let mut process = BTreeMap::new();
        process.insert("OSHIOKI_LISTEN".to_owned(), "127.0.0.1:18443".to_owned());
        let merged = ServerEnv::from_maps(process, from_cli.file);
        assert_eq!(
            merged.get("OSHIOKI_LISTEN").as_deref(),
            Some("127.0.0.1:18443")
        );
        assert_eq!(merged.get("NATS_PASS").as_deref(), Some("cli-secret"));
        assert_eq!(merged.get("RUST_LOG").as_deref(), Some("warn"));

        let filter = build_env_filter(merged.get("RUST_LOG").as_deref());
        let rendered = filter.to_string();
        assert!(rendered.contains("warn"), "got {rendered}");
        assert!(rendered.contains("oshioki_server=info"), "got {rendered}");

        let debug = format!("{merged:?}");
        assert!(
            !debug.contains("cli-secret"),
            "Debug leaked secret: {debug}"
        );
    }

    #[test]
    fn rejects_empty_and_relative_paths() {
        assert!(read_and_parse_env_file(Path::new("")).is_err());
        assert!(load_server_env_with(None, Some(OsStr::new(""))).is_err());
        assert!(read_and_parse_env_file(Path::new("server.env")).is_err());
        assert!(read_and_parse_env_file(Path::new("./server.env")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_directory_fifo_and_unsafe_modes() {
        let dir = TempDir::new("unix-checks");
        let target = dir.write_file("real.env", b"OSHIOKI_LISTEN=127.0.0.1:8443\n", 0o600);
        let link = dir.path.join("link.env");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = read_and_parse_env_file(&link).unwrap_err().to_string();
        assert!(err.contains("symlink"), "unexpected error: {err}");

        let subdir = dir.path.join("subdir");
        fs::create_dir(&subdir).unwrap();
        fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();
        let err = read_and_parse_env_file(&subdir).unwrap_err().to_string();
        assert!(err.contains("regular file"), "unexpected error: {err}");

        let fifo = dir.path.join("pipe.env");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let err = read_and_parse_env_file(&fifo).unwrap_err().to_string();
        assert!(err.contains("regular file"), "unexpected error: {err}");

        for bad_mode in [0o644_u32, 0o660, 0o666, 0o777, 0o604, 0o620] {
            let path = dir.write_file(
                &format!("bad-{bad_mode:o}.env"),
                b"OSHIOKI_LISTEN=127.0.0.1:8443\n",
                bad_mode,
            );
            let err = read_and_parse_env_file(&path).unwrap_err().to_string();
            assert!(
                err.contains("unsafe permissions"),
                "mode {bad_mode:o} gave unexpected error: {err}"
            );
        }

        let world_writable_dir = dir.path.join("world-writable");
        fs::create_dir(&world_writable_dir).unwrap();
        fs::set_permissions(&world_writable_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let inside = world_writable_dir.join("server.env");
        fs::write(&inside, b"OSHIOKI_LISTEN=127.0.0.1:8443\n").unwrap();
        fs::set_permissions(&inside, fs::Permissions::from_mode(0o600)).unwrap();
        let err = read_and_parse_env_file(&inside).unwrap_err().to_string();
        assert!(
            err.contains("world-writable"),
            "world-writable parent gave unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn validates_owner_uid_rule() {
        let path = Path::new("/etc/oshioki/server.env");
        assert!(validate_unix_metadata(path, true, 128, 0, 0o100_640, 1000).is_ok());
        assert!(validate_unix_metadata(path, true, 128, 1000, 0o100_600, 1000).is_ok());
        let err = validate_unix_metadata(path, true, 128, 1001, 0o100_600, 1000)
            .unwrap_err()
            .to_string();
        assert!(err.contains("owned by root or effective uid"), "got {err}");
    }

    #[test]
    fn rejects_oversized_file_and_accepts_exact_cap() {
        let dir = TempDir::new("size");
        let prefix = "OSHIOKI_ORIGIN=https://sudo.example.com\n# ";
        let exact_pad = usize::try_from(MAX_ENV_FILE_BYTES).unwrap() - prefix.len();
        let mut exact = String::from(prefix);
        exact.extend(std::iter::repeat_n('a', exact_pad));
        assert_eq!(exact.len() as u64, MAX_ENV_FILE_BYTES);
        let exact_path = dir.write_file("exact.env", exact.as_bytes(), 0o600);
        assert!(read_and_parse_env_file(&exact_path).is_ok());

        let mut too_big = exact;
        too_big.push('a');
        assert_eq!(too_big.len() as u64, MAX_ENV_FILE_BYTES + 1);
        let big_path = dir.write_file("big.env", too_big.as_bytes(), 0o600);
        let err = read_and_parse_env_file(&big_path).unwrap_err().to_string();
        assert!(err.contains("exceeds maximum size"), "got {err}");
    }

    #[test]
    fn rejects_malformed_duplicate_unknown_and_control_char_lines_without_leaking_secrets() {
        let secret = "TOP_SECRET_VALUE_9f3c7e";
        let cases = [
            (format!("NOT_A_PAIR_{secret}\n"), "expected KEY=VALUE"),
            (format!("={secret}\n"), "empty key"),
            (
                format!("UNKNOWN_KEY={secret}\n"),
                "unknown key 'UNKNOWN_KEY'",
            ),
            (
                format!("OSHIOKI_ENV_FILE={secret}\n"),
                "unknown key 'OSHIOKI_ENV_FILE'",
            ),
            (format!("BAD KEY={secret}\n"), "invalid key"),
            (
                format!("NATS_PASS=first-{secret}\nNATS_PASS=second-{secret}\n"),
                "duplicate key 'NATS_PASS'",
            ),
            (format!("NATS_PASS={secret}\0tail\n"), "NUL byte"),
            (format!("NATS_PASS={secret}\r\n"), "carriage return"),
            (format!("NATS_PASS=before\r{secret}\n"), "carriage return"),
        ];

        for (input, expected_fragment) in cases {
            let err = parse_env_str(&input).unwrap_err().to_string();
            assert!(
                err.contains(expected_fragment),
                "expected '{expected_fragment}' in error '{err}'"
            );
            assert!(
                !err.contains(secret),
                "error message leaked secret value: {err}"
            );
        }
    }
}
