//! Root-owned sudo approval hook and operator CLI.

use anyhow::{Context as _, Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{CommandFactory as _, Parser, Subcommand};
use futures::StreamExt as _;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashMap,
    error::Error as StdError,
    fmt, fs,
    io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _},
    os::fd::RawFd,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tracing::{debug, info, warn};
use url::{Host, Url};
use uuid::Uuid;

mod approvals;
mod registry;
mod skill;
mod sudo_lane;
#[path = "../../cli/terminal_logo.rs"]
mod terminal_logo;

#[cfg(test)]
use oshioki_protocol::DenyV1;
use oshioki_protocol::auth_v1::{
    AUTH_ENVELOPE_TYPE, AUTH_REQUEST_TYPE, AUTH_WIRE_VERSION, AuthDecisionV1, AuthEnvelopeV1,
    AuthInvocationV1, AuthRequestV1, SubmittedAuthContextV1, TrustedAuthContextV1,
    hardware_auth_recipients, verify_native_authentication_v1, verify_webauthn_authentication_v1,
};
use oshioki_protocol::v1::{
    EDIT_VERSION, EXECUTION_VERSION, EditContext, ExecutionContext, request_digest,
};
use oshioki_protocol::{
    ActivationV1, DecisionV1, DeviceKindV1, DevicePublicRecordV1, DeviceRegistryV1,
    EnrollmentIntentV1, EnrollmentSubmissionV1, EnvEntryV1, FilterDenyKey, HookConfigV1,
    OriginRefV1, PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION, RequestEnvelopeV1, RequestV1, VERSION_V1,
    escape_for_terminal, normalize_reason, seal_v1_with_filter_key, verify_approval_v1,
    verify_deny_v1, verify_enrollment_v1, verify_filter_deny_v1, verify_native_approval_v1,
    verify_native_enrollment_v1, verify_software_native_enrollment_v1,
};
use oshioki_transport::https::device_lookup_status;
use oshioki_transport::tailscale::{Scope, TailscaleTransport};
use oshioki_transport::{HookProgress, HookTransport, HookTransportFailure, NatsTransport};

const DEFAULT_CONFIG_DIR: &str = "/etc/oshioki";
/// How long the hook waits to connect to the local agent socket. A missing
/// socket fails fast into the NATS fallback; the approval deadline still
/// governs the wait for a verdict.
const AGENT_SOCKET_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const DAEMON_ACK_TIMEOUT: Duration = Duration::from_secs(3);
/// How long enroll waits on the approval transport before it says so. Longer
/// than `DAEMON_ACK_TIMEOUT` because enrollment is an interactive, one-shot
/// operation against a server that may be waking up, and shorter than the
/// 60s URL poll in `oshioki-laptop-setup` so the script reports the hook's
/// own explanation rather than its own "produced no URL".
const ENROLLMENT_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(20);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(90);
const ENROLLMENT_TIMEOUT: Duration = Duration::from_secs(300);
const CHECK_RC_DENIED: i32 = 1;
const CHECK_RC_UNAVAILABLE: i32 = 2;

#[derive(Debug)]
struct ApprovalUnavailable(String);

impl fmt::Display for ApprovalUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl StdError for ApprovalUnavailable {}

fn approval_unavailable(detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ApprovalUnavailable(detail.into()))
}

/// A decision that arrived and could not be authenticated for this request:
/// the wrong request ID, an unpinned or mismatched device, a bad signature,
/// or an unsigned denial for a native device or over the local socket. Anyone
/// who can publish on a request's reply subject can produce one, so it is
/// never a denial. The NATS wait discards it and reads the next decision; on
/// the socket lane it ends the attempt as unavailable. An unsigned denial
/// naming a pinned browser device over a remote transport ends the wait as
/// unavailable (exit 2) so password fallback stays eligible. Contrast a
/// verified signed denial, which is an ordinary error (exit 1) and still
/// beats a password.
#[derive(Debug)]
struct InvalidDecision(String);

impl fmt::Display for InvalidDecision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl StdError for InvalidDecision {}

fn invalid_decision(detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(InvalidDecision(detail.into()))
}

/// Marks a failed authenticity check as [`InvalidDecision`], keeping its
/// cause in the message.
fn invalid_because(context: &str, error: impl Into<anyhow::Error>) -> anyhow::Error {
    invalid_decision(format!("{context}: {:#}", error.into()))
}

fn is_invalid_decision(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<InvalidDecision>().is_some())
}
/// How long enroll waits for the server to confirm it stored the device.
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Parser)]
#[command(
    name = "oshioki",
    about = "Manage Oshioki sudo approvals",
    version,
    after_help = "Examples:\n  sudo oshioki enroll\n  sudo oshioki status\n  sudo oshioki revoke <fingerprint>"
)]
struct Cli {
    #[command(subcommand)]
    verb: Verb,
}

#[derive(Subcommand)]
enum Verb {
    /// Check GitHub for a newer stable package. Does not download or install it.
    CheckUpdate,
    /// An older installer needs the installed version's lower bound on rollback.
    #[command(hide = true)]
    UpgradeFloor,
    /// Private handshake used by the sudo plugin.
    #[command(hide = true)]
    Check {
        /// Required private handshake from the matching root-owned plugin.
        /// Hidden from normal operator help; a missing or mismatched value
        /// fails closed before any request bytes are accepted.
        #[arg(long, hide = true)]
        plugin_protocol_version: Option<u8>,
    },
    /// Private PAM-to-helper verb. `pam/README.md` owns its argument list and
    /// its stdin schema; it is not an operator command and is hidden from
    /// help for the same reason `check` hides its handshake.
    #[command(hide = true)]
    Authenticate {
        #[arg(long, hide = true)]
        pam_protocol_version: u8,
        #[arg(long, hide = true)]
        pam_liveness_fd: Option<RawFd>,
    },
    /// Create an enrollment URL and confirm the device before pinning it.
    Enroll {
        /// Resume an enrollment by ID.
        #[arg(long, value_name = "ENROLLMENT_ID", allow_hyphen_values = true)]
        resume: Option<String>,
        /// Full fingerprint from the trusted device, optionally prefixed with its kind and
        /// a colon. Use - to read the full fingerprint from stdin.
        #[arg(long, value_name = "FINGERPRINT", allow_hyphen_values = true)]
        expect_fingerprint: Option<String>,
        /// Permit a loopback enrollment origin for local development only.
        #[arg(long)]
        allow_localhost: bool,
    },
    /// Pin a device fetched from the configured server.
    Pin {
        /// Device fingerprint to fetch and confirm.
        #[arg(value_name = "FINGERPRINT", allow_hyphen_values = true)]
        fingerprint: String,
    },
    /// Pin a device from a JSON record file.
    PinRecord {
        /// Path to a record from `oshioki-agent device-record`.
        #[arg(value_name = "PATH", allow_hyphen_values = true)]
        path: PathBuf,
    },
    /// Revoke an enrolled device by fingerprint.
    Revoke {
        /// Device fingerprint to revoke.
        #[arg(value_name = "FINGERPRINT", allow_hyphen_values = true)]
        fingerprint: String,
    },
    /// Show sudo authentication and enrolled devices.
    Status,
    /// Open browser approval pages for incoming requests.
    Watch,
    /// Configure browser approvals for native coding-agent permission prompts.
    Approvals {
        #[command(subcommand)]
        command: approvals::ApprovalCommand,
    },
    /// Install, remove, or inspect the ~/.agents skill stub for coding agents.
    Skill {
        #[command(subcommand)]
        command: skill::SkillCommand,
    },
    /// Internal commands invoked by installed stubs.
    #[command(name = "__internal", hide = true)]
    Internal {
        #[command(subcommand)]
        command: skill::InternalCommand,
    },
    /// Send a synthetic request through the approval flow.
    Test,
    /// Private installer verb. `scripts/install-oshioki-hook --contextual-pam`
    /// runs it after staging the PAM module and before any /etc/pam.d file
    /// references it: dlopen the file, dlsym the two auth entry points,
    /// dlclose, exit 0 or non-zero. Hidden for the same reason `check` and
    /// `authenticate` are — it is not an operator command.
    #[command(hide = true)]
    PamSelftest {
        #[arg(long)]
        module: PathBuf,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnrollmentStateV1 {
    version: u8,
    enrollment_id: String,
    secret: String,
    expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation_secret: Option<oshioki_protocol::OwnerSecret>,
}

#[derive(Debug, Deserialize)]
struct ServerHealthV1 {
    status: String,
    transport: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    rp_id: Option<String>,
}

fn main() -> Result<()> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if terminal_logo::is_top_level_help(&arguments) {
        terminal_logo::maybe_print_for_arguments(&arguments);
        Cli::command().print_help()?;
        return Ok(());
    }
    let cli = Cli::parse();
    // Both privileged sudo verbs share the terminal/audit split and the
    // exit-status contract; only their payloads differ.
    let checking = matches!(cli.verb, Verb::Check { .. } | Verb::Authenticate { .. });
    // The sudo verbs drop the caller's environment and working directory
    // before any thread exists; this may replace the process.
    let lane = if checking { sudo_lane::enter() } else { Ok(()) };
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(cli, checking, lane))
}

async fn run(cli: Cli, checking: bool, lane: Result<()>) -> Result<()> {
    logging::init(checking);
    let result = match lane.map(|()| cli.verb) {
        Err(error) => Err(error),
        Ok(Verb::Check {
            plugin_protocol_version,
        }) => cmd_check(plugin_protocol_version).await,
        Ok(Verb::Authenticate {
            pam_protocol_version,
            pam_liveness_fd,
        }) => Box::pin(cmd_authenticate(pam_protocol_version, pam_liveness_fd)).await,
        Ok(Verb::Enroll {
            resume,
            allow_localhost,
            expect_fingerprint,
        }) => {
            cmd_enroll(
                &config_dir(),
                resume.as_deref(),
                allow_localhost,
                false,
                expect_fingerprint.as_deref(),
            )
            .await
        }
        Ok(Verb::Revoke { fingerprint }) => cmd_revoke(&fingerprint).await,
        Ok(Verb::Pin { fingerprint }) => cmd_pin(&fingerprint).await,
        Ok(Verb::PinRecord { path }) => cmd_pin_record(&path),
        Ok(Verb::UpgradeFloor) => {
            print!("{}", include_str!("../../packaging/oldest-direct-upgrade"));
            Ok(())
        }
        Ok(Verb::Status) => cmd_status(),
        Ok(Verb::CheckUpdate) => oshioki_transport::releases::check().await,
        Ok(Verb::Watch) => cmd_watch().await,
        Ok(Verb::Approvals { command }) => approvals::run(command).await,
        Ok(Verb::Skill { command }) => skill::run_skill(command),
        Ok(Verb::Internal { command }) => {
            skill::run_internal(command);
            Ok(())
        }
        Ok(Verb::Test) => cmd_test().await,
        Ok(Verb::PamSelftest { module }) => pam_selftest::run(&module),
    };
    if let Err(error) = result {
        let exit_code = checking.then(|| check_error_exit_code(&error));
        let detail = display_error(&error);
        // The terminal gets sudo's one line; the system log gets the audit
        // record.
        if checking {
            if exit_code == Some(CHECK_RC_UNAVAILABLE) {
                warn!(target: "audit", error = %detail, "sudo approval unavailable; password fallback remains eligible");
            } else {
                warn!(target: "audit", error = %detail, "sudo request denied");
            }
        }
        eprintln!("error: {detail}");
        std::process::exit(exit_code.unwrap_or(CHECK_RC_DENIED));
    }
    Ok(())
}

const MAX_TERMINAL_ERROR_BYTES: usize = 4096;

fn display_error(error: &anyhow::Error) -> String {
    sanitize_terminal_text(&format!("{error:#}"))
}

/// Redacts NATS/TLS userinfo, escapes terminal controls, and caps diagnostics
/// by UTF-8 byte length before they reach stderr or the audit logger. Error
/// details are useful for transport repair, but they are still untrusted
/// library text.
fn sanitize_terminal_text(text: &str) -> String {
    const ELLIPSIS: &str = "...";
    let redacted = text
        .split_whitespace()
        .map(redact_url_token)
        .collect::<Vec<_>>()
        .join(" ");
    let escaped = escape_for_terminal(&redacted);
    if escaped.len() <= MAX_TERMINAL_ERROR_BYTES {
        return escaped;
    }
    let mut end = MAX_TERMINAL_ERROR_BYTES - ELLIPSIS.len();
    while end > 0 && !escaped.is_char_boundary(end) {
        end -= 1;
    }
    let mut output = String::with_capacity(end + ELLIPSIS.len());
    output.push_str(&escaped[..end]);
    output.push_str(ELLIPSIS);
    output
}

fn redact_url_token(token: &str) -> String {
    let Some((scheme, rest)) = token.split_once("://") else {
        if let Some((_, host)) = token.rsplit_once('@') {
            return format!("<redacted>@{host}");
        }
        return token.to_owned();
    };
    if !matches!(scheme.to_ascii_lowercase().as_str(), "nats" | "tls") {
        return token.to_owned();
    }
    let Some((_, host)) = rest.rsplit_once('@') else {
        return token.to_owned();
    };
    format!("{scheme}://<redacted>@{host}")
}

/// Maps a failed check to the plugin's password-race contract. A verified
/// denial, a late verdict, and a revocation found at final authorization
/// fail closed. A transport that never became usable, a host-local fault, a
/// request that expired without a valid decision, or a decision that could
/// not be authenticated leaves password fallback available to the plugin.
fn check_error_exit_code(error: &anyhow::Error) -> i32 {
    if error.chain().any(|cause| {
        cause.downcast_ref::<ApprovalUnavailable>().is_some()
            || cause.downcast_ref::<HookTransportFailure>().is_some()
            || cause.downcast_ref::<InvalidDecision>().is_some()
    }) {
        CHECK_RC_UNAVAILABLE
    } else {
        CHECK_RC_DENIED
    }
}

/// Two sinks, like sudo: the terminal sees warnings and errors only, the
/// system log keeps the audit trail. Approval progress is intentionally shown
/// on the terminal so an operator knows which transport state is active.
///
/// Audit records carry the `audit` target: approvals, denials, and a local
/// agent leaving a request to NATS. The terminal layer drops that target and
/// the syslog layer is the only place it lands.
mod pam_selftest;

mod logging {
    use std::fmt::Write as _;
    use std::os::unix::net::UnixDatagram;

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::subscriber::Interest;
    use tracing::{Event, Level, Metadata, Subscriber};
    use tracing_subscriber::EnvFilter;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::layer::{Context, Filter, Layer, SubscriberExt as _};
    use tracing_subscriber::registry::LookupSpan;
    use tracing_subscriber::util::SubscriberInitExt as _;

    /// syslog(3) facility for security and authorization messages, the one
    /// sudo itself logs under.
    const LOG_AUTHPRIV: u8 = 10;
    /// Terminal default: warnings and errors, and never the audit trail.
    const TERMINAL_DEFAULT: &str = "warn,audit=off";
    /// System log: the audit trail at info, everything else only when it is
    /// a warning, so a library's connection chatter stays out of authpriv.
    const SYSLOG_DIRECTIVES: &str = "warn,audit=info";
    /// Longest datagram sent. syslogd implementations cap datagrams somewhere
    /// between 1 KiB and 8 KiB and drop anything over it whole; a bounded
    /// line keeps the record.
    const MAX_DATAGRAM_LINE: usize = 2048;

    /// `checking` is the sudo path: its terminal level comes from
    /// `OSHIOKI_LOG` in `config.env`, which root writes, never from the
    /// caller's environment. Other verbs run for a person and honour
    /// `RUST_LOG`.
    pub fn init(checking: bool) {
        let directives = if checking {
            super::read_env_file(&super::check_config_dir().join("config.env"))
                .ok()
                .and_then(|env| env.get("OSHIOKI_LOG").cloned())
        } else {
            std::env::var("RUST_LOG").ok()
        };
        let syslog = Syslog::connect();
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_filter(terminal_filter(directives.as_deref(), checking)),
            )
            .with(
                SyslogLayer::new(move |severity, line| syslog.send(severity, line))
                    .with_filter(syslog_filter()),
            )
            .init();
    }

    /// Targets owned by Oshioki (and its audit trail). On the sudo lanes
    /// (`check` and `authenticate`), third-party crates such as `async_nats`
    /// must not write raw protocol diagnostics (for example unescaped or
    /// uncapped broker `-ERR` payloads) directly to stderr.
    fn is_oshioki_or_audit_target(target: &str) -> bool {
        matches!(
            target.split("::").next(),
            Some("oshioki" | "oshioki_hook" | "oshioki_transport" | "oshioki_protocol" | "audit")
        )
    }

    pub struct TerminalFilter {
        inner: EnvFilter,
        oshioki_only: bool,
    }

    impl<S> Filter<S> for TerminalFilter
    where
        S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    {
        fn enabled(&self, meta: &Metadata<'_>, cx: &Context<'_, S>) -> bool {
            if self.oshioki_only && !is_oshioki_or_audit_target(meta.target()) {
                return false;
            }
            Filter::<S>::enabled(&self.inner, meta, cx)
        }

        fn callsite_enabled(&self, meta: &'static Metadata<'static>) -> Interest {
            if self.oshioki_only && !is_oshioki_or_audit_target(meta.target()) {
                return Interest::never();
            }
            Filter::<S>::callsite_enabled(&self.inner, meta)
        }

        fn max_level_hint(&self) -> Option<LevelFilter> {
            Filter::<S>::max_level_hint(&self.inner)
        }

        fn event_enabled(&self, event: &Event<'_>, cx: &Context<'_, S>) -> bool {
            if self.oshioki_only && !is_oshioki_or_audit_target(event.metadata().target()) {
                return false;
            }
            Filter::<S>::event_enabled(&self.inner, event, cx)
        }

        fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
            Filter::<S>::on_new_span(&self.inner, attrs, id, ctx);
        }

        fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
            Filter::<S>::on_record(&self.inner, id, values, ctx);
        }

        fn on_enter(&self, id: &Id, ctx: Context<'_, S>) {
            Filter::<S>::on_enter(&self.inner, id, ctx);
        }

        fn on_exit(&self, id: &Id, ctx: Context<'_, S>) {
            Filter::<S>::on_exit(&self.inner, id, ctx);
        }

        fn on_close(&self, id: Id, ctx: Context<'_, S>) {
            Filter::<S>::on_close(&self.inner, id, ctx);
        }
    }

    /// An override is added on top of the default rather than replacing
    /// it, and never below a warn floor. An empty string would otherwise
    /// mean "nothing", a typo such as `garbage` is a valid directive for a
    /// target that never logs, and a bare `off` or `error` replaces the
    /// global level; each alone would take the warnings with it. `info`
    /// opens the hook's own chatter; the audit trail stays off the terminal
    /// unless asked for by name with `audit=info`, since a denial already
    /// has sudo's own error line there. When `checking` is true (sudo
    /// `check` and `authenticate`), third-party library targets stay
    /// suppressed on the terminal layer regardless of directives.
    pub fn terminal_filter(directives: Option<&str>, checking: bool) -> TerminalFilter {
        let inner = directives
            .map(str::trim)
            .filter(|directives| !directives.is_empty() && keeps_the_warn_floor(directives))
            .and_then(|directives| {
                EnvFilter::try_new(format!("{TERMINAL_DEFAULT},{directives}")).ok()
            })
            .unwrap_or_else(|| EnvFilter::new(TERMINAL_DEFAULT));
        TerminalFilter {
            inner,
            oshioki_only: checking,
        }
    }

    /// A bare level in an override becomes the global level, so `off` and
    /// `error` are refused: the terminal never drops below warnings.
    fn keeps_the_warn_floor(directives: &str) -> bool {
        directives
            .split(',')
            .map(str::trim)
            .filter(|directive| !directive.contains('='))
            .filter_map(|level| level.parse::<LevelFilter>().ok())
            .all(|level| level >= LevelFilter::WARN)
    }

    pub fn syslog_filter() -> EnvFilter {
        EnvFilter::new(SYSLOG_DIRECTIVES)
    }

    /// The system log. On Linux the local syslog datagram socket, spoken
    /// to in the BSD format syslogd and journald accept. On macOS the
    /// unified log via logger(1): datagrams to the legacy socket are
    /// accepted there and then dropped, verified on Sequoia. Best effort
    /// either way and never waited on: a missing sink, a full buffer, or a
    /// slow log daemon drops the line, because an audit sink must never
    /// stall or fail a sudo.
    struct Syslog {
        sink: Option<Sink>,
        pid: u32,
    }

    enum Sink {
        Socket(UnixDatagram),
        Logger,
    }

    const LOGGER: &str = "/usr/bin/logger";

    impl Syslog {
        fn connect() -> Self {
            let pid = std::process::id();
            if cfg!(target_os = "macos") && std::path::Path::new(LOGGER).is_file() {
                return Self {
                    sink: Some(Sink::Logger),
                    pid,
                };
            }
            let socket = ["/dev/log", "/var/run/syslog", "/var/run/log"]
                .iter()
                .find_map(|path| {
                    let socket = UnixDatagram::unbound().ok()?;
                    socket.connect(path).ok()?;
                    socket.set_nonblocking(true).ok()?;
                    Some(socket)
                });
            Self {
                sink: socket.map(Sink::Socket),
                pid,
            }
        }

        fn send(&self, severity: u8, line: &str) {
            match &self.sink {
                None => {}
                Some(Sink::Socket(socket)) => {
                    let _ = socket.send(datagram(self.pid, severity, line).as_bytes());
                }
                Some(Sink::Logger) => {
                    // Fire and forget: the hook exits right after the
                    // record and launchd reaps the child, and a wedged
                    // log daemon must not hold a sudo. The message keeps
                    // the same `oshioki[pid]:` prefix as the datagram so
                    // the unified log can be filtered on it; `--` keeps a
                    // line starting with `-` from being read as an option.
                    let _ = std::process::Command::new(LOGGER)
                        .env_clear()
                        .args(["-t", "oshioki", "-p"])
                        .arg(format!("authpriv.{}", severity_name(severity)))
                        .arg("--")
                        .arg(format!("oshioki[{}]: {}", self.pid, sanitize(line)))
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn();
                }
            }
        }
    }

    /// The line cut to a datagram-safe length with every control character
    /// (newlines above all) replaced, so a value that came from outside
    /// cannot forge a second record.
    pub fn sanitize(line: &str) -> String {
        let mut clean = String::with_capacity(line.len().min(MAX_DATAGRAM_LINE));
        for c in line.chars() {
            let c = if c.is_control() { ' ' } else { c };
            if clean.len() + c.len_utf8() > MAX_DATAGRAM_LINE {
                break;
            }
            clean.push(c);
        }
        clean
    }

    /// `<PRI>oshioki[pid]: line`, the BSD syslog datagram.
    pub fn datagram(pid: u32, severity: u8, line: &str) -> String {
        format!(
            "<{}>oshioki[{pid}]: {}",
            LOG_AUTHPRIV * 8 + severity,
            sanitize(line)
        )
    }

    /// syslog(3) severity names, as logger(1) -p takes them.
    pub fn severity_name(severity: u8) -> &'static str {
        match severity {
            3 => "err",
            4 => "warning",
            6 => "info",
            _ => "debug",
        }
    }

    /// One syslog line per event: the message, then `key=value` fields.
    pub struct SyslogLayer<F> {
        sink: F,
    }

    impl<F: Fn(u8, &str) + Send + Sync + 'static> SyslogLayer<F> {
        pub fn new(sink: F) -> Self {
            Self { sink }
        }
    }

    /// syslog(3) severities: err 3, warning 4, info 6, debug 7.
    pub fn severity(level: Level) -> u8 {
        match level {
            Level::ERROR => 3,
            Level::WARN => 4,
            Level::INFO => 6,
            _ => 7,
        }
    }

    #[derive(Default)]
    struct Line {
        message: String,
        fields: String,
    }

    impl Visit for Line {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                let _ = write!(self.message, "{value:?}");
            } else {
                let _ = write!(self.fields, " {}={value:?}", field.name());
            }
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "message" {
                self.message.push_str(value);
            } else {
                let _ = write!(self.fields, " {}={value}", field.name());
            }
        }
    }

    pub fn render(event: &Event<'_>) -> String {
        let mut line = Line::default();
        event.record(&mut line);
        format!("{}{}", line.message, line.fields)
    }

    impl<S, F> Layer<S> for SyslogLayer<F>
    where
        S: Subscriber,
        F: Fn(u8, &str) + Send + Sync + 'static,
    {
        fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
            (self.sink)(severity(*event.metadata().level()), &render(event));
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io;
        use std::sync::{Arc, Mutex};

        use tracing_subscriber::layer::{Layer as _, SubscriberExt as _};

        use super::{SyslogLayer, datagram, severity, syslog_filter, terminal_filter};

        /// A terminal captured in memory.
        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Captured {
            fn text(&self) -> String {
                String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
            }
        }

        /// Both production layers with their real filters, the terminal
        /// under the given override; returns what each sink received after
        /// one of every kind of event.
        fn run_both_in_lane(
            terminal_directives: Option<&str>,
            checking: bool,
        ) -> (String, Vec<(u8, String)>) {
            let terminal = Captured::default();
            let writer = terminal.clone();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&seen);
            let subscriber = tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(false)
                        .with_writer(move || writer.clone())
                        .with_filter(terminal_filter(terminal_directives, checking)),
                )
                .with(
                    SyslogLayer::new(move |severity, line| {
                        sink.lock().unwrap().push((severity, line.to_string()));
                    })
                    .with_filter(syslog_filter()),
                );
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(target: "audit", request_id = "r1", "sudo request approved");
                tracing::warn!(target: "audit", error = "deadline", "sudo request denied");
                tracing::warn!("counter regressed");
                tracing::info!("no agent on the socket; trying the remote transport");
                tracing::info!(target: "oshioki_transport::nats", "connected successfully");
                tracing::info!(target: "async_nats", "event: connected");
            });
            let seen = seen.lock().unwrap().clone();
            (terminal.text(), seen)
        }

        fn run_both(terminal_directives: Option<&str>) -> (String, Vec<(u8, String)>) {
            run_both_in_lane(terminal_directives, true)
        }

        #[test]
        fn terminal_shows_warnings_and_never_the_audit_trail() {
            let (terminal, _) = run_both(None);
            assert!(terminal.contains("counter regressed"), "{terminal}");
            assert!(!terminal.contains("sudo request"), "{terminal}");
            assert!(
                !terminal.contains("trying the remote transport"),
                "{terminal}"
            );
            assert!(!terminal.contains("connected"), "{terminal}");
        }

        #[test]
        fn syslog_carries_the_audit_trail_and_warnings_only() {
            let (_, seen) = run_both(None);
            assert_eq!(
                seen,
                vec![
                    (6, "sudo request approved request_id=r1".to_string()),
                    (4, "sudo request denied error=deadline".to_string()),
                    (4, "counter regressed".to_string()),
                ]
            );
        }

        #[test]
        fn empty_or_broken_override_keeps_the_default_instead_of_silence() {
            for broken in [
                Some(""),
                Some("   "),
                Some("garbage!!!"),
                Some("="),
                Some("off"),
                Some("error"),
                Some("audit=off,off"),
            ] {
                let (terminal, seen) = run_both(broken);
                assert!(
                    terminal.contains("counter regressed"),
                    "{broken:?}: {terminal}"
                );
                assert!(!terminal.contains("sudo request"), "{broken:?}: {terminal}");
                assert_eq!(seen.len(), 3, "{broken:?}");
            }
        }

        #[test]
        fn a_real_override_opens_the_terminal_for_development() {
            let (terminal, seen) = run_both(Some("info"));
            assert!(
                terminal.contains("trying the remote transport"),
                "{terminal}"
            );
            assert!(terminal.contains("counter regressed"), "{terminal}");
            let (terminal, _) = run_both(Some("debug"));
            assert!(
                terminal.contains("trying the remote transport"),
                "{terminal}"
            );
            assert!(terminal.contains("connected"), "{terminal}");
            assert!(!terminal.contains("sudo request"), "{terminal}");
            // The system log is not the terminal's to change.
            assert_eq!(seen.len(), 3);
            // The audit trail on a terminal is asked for by name.
            let (terminal, _) = run_both(Some("audit=info"));
            assert!(terminal.contains("sudo request approved"), "{terminal}");
            assert!(terminal.contains("sudo request denied"), "{terminal}");
            assert!(
                !terminal.contains("trying the remote transport"),
                "{terminal}"
            );
        }

        #[test]
        fn sudo_lane_suppresses_third_party_targets_on_terminal() {
            for directives in [None, Some("info"), Some("debug"), Some("async_nats=trace")] {
                let terminal = Captured::default();
                let writer = terminal.clone();
                let subscriber = tracing_subscriber::registry().with(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(false)
                        .with_writer(move || writer.clone())
                        .with_filter(terminal_filter(directives, true)),
                );
                tracing::subscriber::with_default(subscriber, || {
                    tracing::error!(
                        target: "async_nats",
                        "server error: \u{001b}[2Jraw broker payload"
                    );
                    tracing::warn!(
                        target: "async_nats::connection",
                        "reconnect failed"
                    );
                    tracing::warn!(
                        target: "oshioki_transport::nats",
                        "transport warning"
                    );
                    tracing::warn!("hook warning");
                });
                let output = terminal.text();
                assert!(
                    !output.contains("raw broker payload"),
                    "{directives:?}: {output}"
                );
                assert!(
                    !output.contains("reconnect failed"),
                    "{directives:?}: {output}"
                );
                assert!(
                    output.contains("transport warning"),
                    "{directives:?}: {output}"
                );
                assert!(output.contains("hook warning"), "{directives:?}: {output}");
            }

            // Non-sudo interactive verbs still allow explicit third-party debugging.
            let (terminal, _) = run_both_in_lane(Some("debug"), false);
            assert!(terminal.contains("event: connected"), "{terminal}");
        }

        #[test]
        fn datagram_is_bounded_and_cannot_forge_a_second_record() {
            let forged = "curl failed\n<86>oshioki[1]: sudo request approved\r\0tail";
            let line = datagram(42, 6, forged);
            assert_eq!(
                line,
                "<86>oshioki[42]: curl failed <86>oshioki[1]: sudo request approved  tail"
            );
            assert!(!line[1..].contains(['\n', '\r', '\0']));
            let long = "é".repeat(3000);
            let line = datagram(1, 4, &long);
            assert!(line.starts_with("<84>oshioki[1]: "));
            assert!(line.len() <= "<84>oshioki[1]: ".len() + super::MAX_DATAGRAM_LINE);
            assert!(line.ends_with('é'), "cut on a char boundary");
        }

        #[test]
        fn sanitize_replaces_every_control_character_and_bounds_the_line() {
            let dirty = "a\nb\rc\0d\te\u{85}f";
            let clean = super::sanitize(dirty);
            assert_eq!(clean, "a b c d e f");
            assert!(clean.chars().all(|c| !c.is_control()));
            let long = super::sanitize(&"ü".repeat(5000));
            assert!(long.len() <= super::MAX_DATAGRAM_LINE);
            assert!(long.len() > super::MAX_DATAGRAM_LINE - 2);
            assert!(long.chars().all(|c| c == 'ü'));
        }

        #[test]
        fn severities_map_like_syslog() {
            assert_eq!(
                super::severity_name(severity(tracing::Level::TRACE)),
                "debug"
            );
            for (level, name) in [
                (tracing::Level::ERROR, "err"),
                (tracing::Level::WARN, "warning"),
                (tracing::Level::INFO, "info"),
                (tracing::Level::DEBUG, "debug"),
            ] {
                assert_eq!(super::severity_name(severity(level)), name);
            }
            assert_eq!(severity(tracing::Level::ERROR), 3);
            assert_eq!(severity(tracing::Level::WARN), 4);
            assert_eq!(severity(tracing::Level::INFO), 6);
            assert_eq!(severity(tracing::Level::DEBUG), 7);
            assert_eq!(severity(tracing::Level::TRACE), 7);
        }
    }
}

async fn cmd_check(plugin_protocol_version: Option<u8>) -> Result<()> {
    if plugin_protocol_version != Some(PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION) {
        bail!("plugin/hook protocol handshake failed");
    }
    let request = parse_sudo_stdin()
        .and_then(|values| build_request(&values))
        .map_err(|error| host_fault("read the sudo command", &error))?;
    execute_request_at(request, APPROVAL_TIMEOUT, check_config_dir(), true).await
}

async fn execute_request(request: RequestV1, timeout: Duration) -> Result<()> {
    let directory = config_dir();
    execute_request_at(request, timeout, &directory, true).await
}

fn command_recipients(directory: &Path, registry: &DeviceRegistryV1) -> Vec<DevicePublicRecordV1> {
    if registry::requires_hardware(directory) {
        return auth_recipients(registry);
    }
    registry
        .devices
        .iter()
        .filter(|device| device.active)
        .cloned()
        .collect()
}

fn command_announcement(request: &RequestV1, raw: &[u8]) -> String {
    let command = escape_for_terminal(&request.command);
    let code = request_digest(raw);
    if let Some(context) = &request.execution
        && let Some(edit) = &context.edit
        && request.version == EDIT_VERSION
    {
        let target = match context.runas_euid {
            Some(euid) => format!("uid {euid}"),
            None if request.runas_uid == 0 => "root".into(),
            None => format!("uid {}", request.runas_uid),
        };
        let files = edit
            .files
            .iter()
            .map(|file| escape_for_terminal(file))
            .collect::<Vec<_>>()
            .join(", ");
        let summary = context.summary();
        let details = if summary.is_empty() {
            format!("editor: {command}")
        } else {
            format!("editor: {command}; {summary}")
        };
        return format!(
            "Oshioki is trying to edit as {target}: {files} ({details}) [#{code}]\n\
             This request needs an approver that supports sudoedit (Oshioki 0.8.1 or later)."
        );
    }
    if let Some(context) = &request.execution
        && request.version == EXECUTION_VERSION
    {
        return format!(
            "Oshioki is trying: {command} ({}) [#{code}]\n\
             This request needs an approver that shows execution details (Oshioki 0.6.1 or later).",
            context.summary()
        );
    }
    format!("Oshioki is trying: {command} [#{code}]")
}

// The transport state matrix is kept in one place so each outcome maps to a
// distinct user-visible status and exit classification.
#[allow(clippy::single_match_else, clippy::too_many_lines)]
async fn execute_request_at(
    request: RequestV1,
    timeout: Duration,
    directory: &Path,
    announce_url: bool,
) -> Result<()> {
    // Everything up to the transport wait is host-local, exactly as on the
    // authentication lane: root's own configuration and registry, and a
    // request this process just built. None of it is an answer about the
    // operator, so a fault here is unavailable (`host_fault`) and the plugin
    // keeps its password lane. Revoking the last device, a registry another
    // sudo holds for longer than the lock budget, or a broken config.env must
    // not leave sudo with no way in.
    let remote = transports_from(directory)
        .map_err(|error| host_fault("read the transport configuration", &error))?
        .remote;
    let raw_request = request
        .raw_json()
        .map_err(|error| host_fault("serialize the approval request", &error.into()))?;
    let snapshot = registry::decision_snapshot(directory)
        .await
        .map_err(|error| host_fault("read the device registry", &error))?;
    let active = command_recipients(directory, &snapshot.registry);
    if active.is_empty() {
        if snapshot.registry.devices.iter().any(|device| device.active) {
            return Err(approval_unavailable(format!(
                "no active approval devices are eligible. {}",
                registry::SOFTWARE_EXCLUDED
            )));
        }
        return Err(approval_unavailable(
            "no active approval devices are enrolled on this host",
        ));
    }
    // This is the hook's trusted capability decision. A server delivery
    // receipt may extend the short native liveness wait only when a pinned,
    // active WebAuthn device is actually among this request's recipients.
    let has_browser_recipient = active
        .iter()
        .any(|device| device.kind == DeviceKindV1::Webauthn);
    let (envelope, filter_keys) = seal_request_with_filter_keys(&request, &raw_request, &active)
        .map_err(|error| host_fault("seal the approval envelope", &error))?;
    let payload = serde_json::to_vec(&envelope)
        .map_err(|error| host_fault("seal the approval envelope", &error.into()))?;
    if payload.len() > oshioki_protocol::v1::MAX_ENVELOPE_BYTES {
        bail!("request envelope exceeds 3 MiB");
    }
    let _ = writeln!(
        io::stderr(),
        "{}",
        command_announcement(&request, &raw_request)
    );
    let _ = io::stderr().flush();
    let progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync> =
        std::sync::Arc::new(|event: HookProgress| match event {
            HookProgress::TransportFailed(error) => {
                eprintln!("Transport failed: {}", sanitize_terminal_text(&error));
            }
            HookProgress::DaemonNotResponding(error) => {
                eprintln!("Daemon not responding: {}", sanitize_terminal_text(&error));
            }
            HookProgress::RequestDelivered => {
                eprintln!("Request delivered; waiting for approver...");
                let _ = io::stderr().flush();
            }
            HookProgress::WaitingForApproval => {
                eprintln!("Waiting for approval...");
                let _ = io::stderr().flush();
            }
            HookProgress::ProtocolFailed(error) => {
                eprintln!(
                    "Transport protocol failed: {}",
                    sanitize_terminal_text(&error)
                );
            }
        });
    // One deadline covers both transports: whatever the socket attempt
    // consumes comes out of the NATS fallback's budget, so a dead agent can
    // never stretch one sudo invocation past the approval timeout. With no
    // NATS fallback configured the socket answer is final: silence denies at
    // once instead of waiting out a deadline nobody else can meet.
    let deadline = tokio::time::Instant::now() + timeout;
    let decisions = match try_agent_socket(
        directory,
        &request.request_id,
        &payload,
        deadline,
        &progress,
    )
    .await?
    {
        // The socket carries one decision. An agent that acknowledged and
        // then sent something this host cannot authenticate is treated like
        // one that dropped the connection: unavailable, no NATS retry.
        SocketOutcome::Verdict(bytes) => {
            let decision = decode_socket_command_decision(&bytes)?;
            return socket_decision_outcome(
                apply_decision(
                    decision,
                    DecisionLane::Socket,
                    &request,
                    &raw_request,
                    &active,
                    &filter_keys,
                    snapshot.revocation_epoch,
                    directory,
                )
                .await,
            );
        }
        SocketOutcome::Unconfigured => match &remote {
            Some(url) => {
                debug!("no agent socket configured; trying the remote transport");
                remote_fallback(
                    directory,
                    &request,
                    payload,
                    deadline,
                    url,
                    RemoteFallbackOptions {
                        announce_url,
                        has_browser_recipient,
                    },
                    progress.clone(),
                )
                .await?
            }
            // The transport check above guarantees a fallback here.
            None => {
                return Err(approval_unavailable(format!(
                    "no approval transports configured: OSHIOKI_AGENT_SOCKET is unset and NATS_URL is not set in {}",
                    directory.join("config.env").display()
                )));
            }
        },
        SocketOutcome::Silent(SocketSilence::NoAgent { path, error }) => match &remote {
            Some(url) => {
                eprintln!(
                    "Transport failed: socket {}: {}",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&error)
                );
                debug!(path = %path.display(), "no agent on the socket; trying the remote transport");
                remote_fallback(
                    directory,
                    &request,
                    payload,
                    deadline,
                    url,
                    RemoteFallbackOptions {
                        announce_url,
                        has_browser_recipient,
                    },
                    progress.clone(),
                )
                .await?
            }
            None => {
                eprintln!(
                    "Transport failed: socket {}: {}",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&error)
                );
                return Err(approval_unavailable(format!(
                    "no agent on {} ({error}) and no NATS fallback configured — denying request {}",
                    path.display(),
                    request.request_id
                )));
            }
        },
        SocketOutcome::Silent(SocketSilence::NoAck { path, error }) => match &remote {
            Some(url) => {
                eprintln!(
                    "Daemon not responding: socket {}: {}",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&error)
                );
                remote_fallback(
                    directory,
                    &request,
                    payload,
                    deadline,
                    url,
                    RemoteFallbackOptions {
                        announce_url,
                        has_browser_recipient,
                    },
                    progress.clone(),
                )
                .await?
            }
            None => {
                eprintln!(
                    "Daemon not responding: socket {}: {}",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&error)
                );
                return Err(approval_unavailable(format!(
                    "daemon not responding on {} ({error}) and no NATS fallback configured — denying request {}",
                    path.display(),
                    request.request_id
                )));
            }
        },
        // Same exit class as the authentication lane now (`await_auth_decision`):
        // an agent that acknowledged and then produced no confirmed verdict --
        // a hangup, a truncated frame, a claimed length this build refuses --
        // is a host-local fault, not evidence the command was denied. Denying
        // it here used to be cheap (the command simply does not run, costing
        // only a retry), but that made an honest hangup strictly worse for the
        // agent than sending garbage, which this PR's decode-fault handling
        // left mapped to unavailable: a socket squatter could always get the
        // more favorable outcome by never hanging up cleanly. The two must
        // agree, so `Dropped` is unavailable on both lanes; only a decoded,
        // validated decision approves or denies. Issues #66 and #68.
        SocketOutcome::Dropped { error, .. } => {
            return Err(approval_unavailable(error));
        }
    };
    first_valid_decision(decisions, deadline, |decision| {
        apply_decision(
            decision,
            DecisionLane::Remote,
            &request,
            &raw_request,
            &active,
            &filter_keys,
            snapshot.revocation_epoch,
            directory,
        )
    })
    .await
}

/// Where a decision came from. Native agents always sign and the server never
/// writes to the local socket, so an unsigned denial is only recognized as a
/// browser denial (ending as unavailable) when it arrives over a remote
/// transport (NATS or direct HTTPS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecisionLane {
    Socket,
    Remote,
}

/// The socket lane's answer for a decision it carried. An authenticated
/// decision stands; one that fails authentication is unavailable, like a
/// connection that dropped after acknowledging. Only a signed, verified
/// decision may end a request as denied.
fn socket_decision_outcome(result: Result<()>) -> Result<()> {
    result.map_err(|error| {
        if is_invalid_decision(&error) {
            approval_unavailable(format!(
                "the local agent sent a decision this host cannot authenticate: {}",
                display_error(&error)
            ))
        } else {
            error
        }
    })
}

/// Applies remote decision candidates in arrival order until one ends the wait.
///
/// "The first valid decision wins" is literal here: a candidate that fails
/// authentication ([`InvalidDecision`]) is logged and discarded, and the wait
/// continues for the next one. Anyone with publish rights on the verdict
/// subject can send such a candidate, so it must not be able to end the
/// request. Every other result -- an approval, a verified signed denial, an
/// unsigned browser denial (unavailable, keeping password fallback), a
/// revocation found at final authorization, a host fault -- ends the wait.
/// The transport ends the stream at the deadline, which is unavailable;
/// checking one candidate is bounded by the same deadline.
async fn first_valid_decision<T, F, Fut>(
    mut decisions: oshioki_transport::DecisionStream<T>,
    deadline: tokio::time::Instant,
    mut apply: F,
) -> Result<()>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut ignored = 0_usize;
    loop {
        let decision = match decisions.next().await {
            Some(Ok(decision)) => decision,
            Some(Err(error)) if ignored > 0 => {
                return Err(error.context(format!(
                    "{ignored} decision(s) failed verification and were ignored"
                )));
            }
            Some(Err(error)) => return Err(error),
            None => {
                return Err(approval_unavailable(
                    "the decision wait ended without a valid decision",
                ));
            }
        };
        match tokio::time::timeout_at(deadline, apply(decision)).await {
            Ok(Err(error)) if is_invalid_decision(&error) => {
                ignored += 1;
                warn!(target: "audit", error = %display_error(&error), "ignored a decision that failed verification; still waiting");
            }
            Ok(result) => return result,
            Err(_) => {
                return Err(approval_unavailable(
                    "the decision deadline passed while a decision was being checked",
                ));
            }
        }
    }
}

/// The approval transports a config directory offers. At least one is always
/// present: [`transports_from`] refuses an empty set before any request is
/// built, so a config that names no working transport fails at startup
/// instead of at the first sudo afterwards.
#[derive(Debug)]
struct Transports {
    socket: Option<PathBuf>,
    remote: Option<RemoteTarget>,
}

#[derive(Debug, PartialEq, Eq)]
enum RemoteTarget {
    Nats(String),
    Tailscale(String),
}

impl RemoteTarget {
    fn name(&self) -> &'static str {
        match self {
            Self::Nats(_) => "NATS",
            Self::Tailscale(_) => "Tailscale",
        }
    }
    fn display(&self) -> String {
        match self {
            Self::Nats(url) => nats_display_url(url),
            Self::Tailscale(origin) => origin.clone(),
        }
    }
}

#[derive(Clone, Copy)]
struct RemoteFallbackOptions {
    announce_url: bool,
    has_browser_recipient: bool,
}

/// Reads the socket and remote transport from the protected configuration.
/// A missing or empty
/// `OSHIOKI_AGENT_SOCKET` means no socket transport; a missing or empty
/// `NATS_URL` means no NATS transport (socket-only). Both absent is a
/// configuration error, not a fallback: there is nothing to fall back to.
fn transports_from(directory: &Path) -> Result<Transports> {
    let env = read_env_file(&directory.join("config.env"))?;
    let transports = Transports {
        socket: env
            .get("OSHIOKI_AGENT_SOCKET")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from),
        remote: match selected_transport(&env)? {
            "tailscale" => Some(RemoteTarget::Tailscale(
                load_hook_config_from(directory)?.origin,
            )),
            _ => env
                .get("NATS_URL")
                .filter(|value| !value.is_empty())
                .cloned()
                .map(RemoteTarget::Nats),
        },
    };
    if transports.socket.is_none() && transports.remote.is_none() {
        bail!(
            "no approval transports configured: OSHIOKI_AGENT_SOCKET is unset and NATS_URL is not set in {}",
            directory.join("config.env").display()
        );
    }
    Ok(transports)
}

/// Runs the remote fallback for a request the socket did not answer. Only
/// called when a remote transport is configured. Failures name the server and
/// the failed step with the credentials redacted, so a dead or
/// misconfigured NATS reads as what it is instead of a library error.
async fn remote_fallback(
    directory: &Path,
    request: &RequestV1,
    payload: Vec<u8>,
    deadline: tokio::time::Instant,
    remote: &RemoteTarget,
    options: RemoteFallbackOptions,
    progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
) -> Result<oshioki_transport::DecisionStream<DecisionV1>> {
    let remaining = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .unwrap_or(Duration::ZERO);
    if remaining.is_zero() {
        return Err(approval_unavailable(
            "sudo decision deadline exceeded before the remote fallback ran",
        ));
    }
    let name = remote.name();
    let display = remote.display();
    let connect_timeout = remaining.min(DAEMON_ACK_TIMEOUT);
    let transport = match tokio::time::timeout(connect_timeout, transport_from(directory)).await {
        Err(_) => {
            let error = format!(
                "{name} connection timed out after {}ms",
                connect_timeout.as_millis()
            );
            eprintln!(
                "Transport failed: {name} fallback to {}: {}",
                sanitize_terminal_text(&display),
                sanitize_terminal_text(&error)
            );
            return Err(approval_unavailable(format!(
                "{name} fallback to {display} failed: connect: {error}"
            )));
        }
        Ok(transport) => match transport {
            Ok(transport) => transport,
            Err(error) => {
                eprintln!(
                    "Transport failed: {name} fallback to {} failed: connect: {}",
                    sanitize_terminal_text(&display),
                    display_error(&error)
                );
                return Err(approval_unavailable(format!(
                    "{name} fallback to {display} failed: connect: {error:#}"
                )));
            }
        },
    };
    let remaining = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .unwrap_or(Duration::ZERO);
    if remaining.is_zero() {
        return Err(approval_unavailable(
            "sudo decision deadline exceeded before the remote verdict wait",
        ));
    }
    // The link is a convenience for a browser recipient; a missing or invalid
    // `hook.json` must not fail a request the transport could still answer
    // (the authentication lane follows the same rule).
    if options.announce_url
        && options.has_browser_recipient
        && let Ok(config) = load_hook_config_from(directory)
    {
        let _ = writeln!(
            io::stderr(),
            "Approval URL (expires in {} seconds):\n  {}",
            remaining.as_secs(),
            terminal_approval_url(&config.server_base_url, &request.request_id)
        );
        let _ = io::stderr().flush();
    }
    let decisions = transport
        .request_decision(
            &request.host,
            &request.request_id,
            payload,
            remaining,
            options.has_browser_recipient,
            progress,
        )
        .await
        .with_context(|| format!("{name} fallback to {display} failed: wait for a verdict"))?;
    Ok(Box::pin(decisions.map(move |item| {
        item.with_context(|| format!("{name} fallback to {display} failed: wait for a verdict"))
    })))
}

/// Renders a NATS URL for error messages: scheme and host without
/// credentials, so a fallback failure can name the server it could not
/// reach without leaking the password next to it.
fn nats_display_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<invalid NATS URL>".into();
    };
    let after_credentials = rest.rsplit('@').next().unwrap_or(rest);
    let host = after_credentials
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_credentials);
    format!("{scheme}://{host}")
}

/// What one attempt at the local agent socket concluded.
#[derive(Debug)]
enum SocketOutcome {
    /// An agent took the request; the verdict is final. The raw payload is
    /// kept undecoded so both hook lanes share this path and each decodes
    /// its own verdict type.
    Verdict(Vec<u8>),
    /// No socket is configured; only NATS can answer.
    Unconfigured,
    /// A socket is configured but no verdict came back; the caller falls
    /// back to NATS while the deadline allows, or denies at once when no
    /// NATS fallback is configured.
    Silent(SocketSilence),
    /// An agent acknowledged the request and then no confirmed verdict ever
    /// arrived: a clean hangup (EOF), a reset, a truncated frame, or a
    /// claimed frame length this build refuses. None of these carries
    /// evidence about the request -- unlike `Frame::Eof`, `Frame::Truncated`
    /// and a malformed length prefix are bytes that arrived and did not form
    /// a frame, but that is framing corruption, not a decoded and validated
    /// decision, so it is exactly as inconclusive as silence. The one rule:
    /// a host-local fault falls back; only a decoded, validated decision
    /// terminates a request as approved or denied. Both hook lanes now
    /// agree on `Dropped`'s exit class; see the `SocketOutcome::Dropped`
    /// arms in `execute_request_at` and `await_auth_decision`.
    Dropped { path: PathBuf, error: String },
}

/// How a configured socket produced no verdict. The distinction decides the
/// message, not the outcome: both fall back to NATS when one is configured
/// and deny at once when none is.
#[derive(Debug)]
enum SocketSilence {
    /// Nothing answered at the path: missing or stale file, refused or
    /// timed-out connect, or a write that never landed.
    NoAgent { path: PathBuf, error: String },
    /// The socket accepted the request but never sent the required alive
    /// acknowledgement.
    NoAck { path: PathBuf, error: String },
}

/// Ask the local agent over its Unix socket, if one is configured.
///
/// The one coherent rule this function and its callers apply: **a host-local
/// fault falls back; a decoded, validated decision either approves or
/// denies.** A missing or unreachable socket, an agent that hangs up before
/// acknowledging, a post-ack hangup or framing corruption (`Dropped`), an
/// unrecognized message kind, and a message that fails to decode at all are
/// every one of them host-local faults (issues #66 and #68): none is
/// evidence that the request was answered, so none may deny sudo outright.
/// A kind this build does not recognize -- at either the acknowledgement or
/// the verdict position -- is treated as not yet answered and this function
/// reads another frame instead, bounded by the same deadline; an
/// acknowledgement-position "keepalive" re-ack or a delivery receipt arriving
/// at the verdict position is skipped the same way. An acknowledgement for
/// another request, or another message kind where the acknowledgement
/// belongs, is `NoAck`; a message of the other lane's decision kind is
/// unavailable at decode. Whoever holds the socket path can send any of
/// these. Only a decision that then verifies -- a signed `Deny`, or an
/// approval -- ends the request; one that fails verification is
/// unavailable (`socket_decision_outcome`).
///
/// A post-ack hangup or framing fault is reported as `Dropped` rather than
/// decided here; the two lanes answer it identically (both fall back), but
/// each does so at its own call site: see the `SocketOutcome::Dropped` arms
/// in `execute_request_at` and
/// `await_auth_decision`.
#[allow(clippy::too_many_lines)]
async fn try_agent_socket(
    directory: &Path,
    request_id: &str,
    payload: &[u8],
    deadline: tokio::time::Instant,
    progress: &std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
) -> Result<SocketOutcome> {
    let Some(path) = agent_socket_from(directory)
        .map_err(|error| host_fault("read the transport configuration", &error))?
    else {
        return Ok(SocketOutcome::Unconfigured);
    };
    let connect_wait = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .unwrap_or(Duration::ZERO)
        .min(AGENT_SOCKET_CONNECT_TIMEOUT);
    if connect_wait.is_zero() {
        return Ok(SocketOutcome::Silent(SocketSilence::NoAgent {
            path,
            error: "request deadline expired before connect".into(),
        }));
    }
    let stream = match tokio::time::timeout(connect_wait, UnixStream::connect(&path)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            return Ok(SocketOutcome::Silent(SocketSilence::NoAgent {
                path,
                error: error.to_string(),
            }));
        }
        Err(_) => {
            return Ok(SocketOutcome::Silent(SocketSilence::NoAgent {
                path,
                error: format!("connect timed out after {}ms", connect_wait.as_millis()),
            }));
        }
    };
    let (mut reader, mut writer) = stream.into_split();
    let frame = oshioki_protocol::socket_v1::encode_frame(payload)?;
    let write_wait = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .unwrap_or(Duration::ZERO);
    let write_wait = write_wait.min(DAEMON_ACK_TIMEOUT);
    if write_wait.is_zero() {
        return Ok(SocketOutcome::Silent(SocketSilence::NoAgent {
            path,
            error: "request deadline expired before write".into(),
        }));
    }
    let write_result = tokio::time::timeout(write_wait, writer.write_all(&frame)).await;
    let write_result = match write_result {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("write timed out after {}ms", write_wait.as_millis()),
        )),
    };
    if let Err(error) = write_result {
        return Ok(SocketOutcome::Silent(SocketSilence::NoAgent {
            path,
            error: error.to_string(),
        }));
    }
    drop(writer);
    // A kind this build does not recognize before acknowledging is not
    // evidence of anything: read another frame instead of failing. The wait
    // for the *first* acknowledgement is still one DAEMON_ACK_TIMEOUT window
    // (or whatever is left of the outer deadline, if shorter) measured from
    // here, not reset on every frame -- otherwise a peer drip-feeding
    // unknown-kind frames faster than the timeout could hold the socket for
    // the whole approval deadline instead of the short ack budget. Running
    // out of that budget is `NoAck`, exactly like any other pre-ack silence:
    // no agent has taken responsibility yet, so the caller still tries NATS
    // when one is configured. Issue #66.
    let ack_deadline = deadline.min(tokio::time::Instant::now() + DAEMON_ACK_TIMEOUT);
    loop {
        let remaining = ack_deadline
            .checked_duration_since(tokio::time::Instant::now())
            .unwrap_or(Duration::ZERO);
        if remaining.is_zero() {
            return Ok(SocketOutcome::Silent(SocketSilence::NoAck {
                path,
                error: format!(
                    "daemon acknowledgement timed out after {}ms",
                    DAEMON_ACK_TIMEOUT.as_millis()
                ),
            }));
        }
        let bytes = match tokio::time::timeout(remaining, read_frame(&mut reader)).await {
            Ok(Ok(Frame::Payload(bytes))) => bytes,
            // Before an acknowledgement, a clean hangup and a half-sent frame mean
            // the same thing: nothing took responsibility for the request, so the
            // caller may still fall back. This is the pre-#68 boundary and is
            // deliberately unchanged.
            Ok(Ok(Frame::Eof | Frame::Truncated)) => {
                return Ok(SocketOutcome::Silent(SocketSilence::NoAck {
                    path,
                    error: "agent closed before acknowledging".into(),
                }));
            }
            Ok(Err(error)) => {
                return Ok(SocketOutcome::Silent(SocketSilence::NoAck {
                    path,
                    error: error.to_string(),
                }));
            }
            Err(_) => {
                return Ok(SocketOutcome::Silent(SocketSilence::NoAck {
                    path,
                    error: format!(
                        "daemon acknowledgement timed out after {}ms",
                        DAEMON_ACK_TIMEOUT.as_millis()
                    ),
                }));
            }
        };
        match oshioki_protocol::decode_control_message(&bytes) {
            // Only an acknowledgement for this request counts. One for another
            // request, or a different message kind where the acknowledgement
            // belongs, is something whoever holds the socket path can send;
            // it is not evidence about this request, so it is a peer that
            // never acknowledged (`NoAck`) and NATS may still answer.
            Ok(oshioki_protocol::ControlMessageOutcome::Message(
                oshioki_protocol::ControlMessageV1::Alive(alive),
            )) => match alive.validate(request_id) {
                Ok(()) => break,
                Err(error) => {
                    return Ok(SocketOutcome::Silent(SocketSilence::NoAck {
                        path,
                        error: format!(
                            "invalid socket daemon acknowledgement: {error}; \
                             upgrade oshioki-agent before using this hook"
                        ),
                    }));
                }
            },
            Ok(oshioki_protocol::ControlMessageOutcome::Message(_)) => {
                return Ok(SocketOutcome::Silent(SocketSilence::NoAck {
                    path,
                    error: "expected a socket daemon acknowledgement but got a different control message".into(),
                }));
            }
            // A kind this build does not recognize is not evidence of
            // anything: keep waiting for the real acknowledgement instead of
            // failing, subject to the deadline above. Issue #66.
            Ok(oshioki_protocol::ControlMessageOutcome::UnknownKind(_kind)) => {}
            // A decode fault against the host's own local agent is a local
            // software fault (version skew, a bug), not a denial. Before an
            // acknowledgement no agent has taken responsibility yet, so this
            // falls back to NATS exactly like any other pre-ack silence
            // instead of denying the request outright. Issue #68.
            Err(error) => {
                return Ok(SocketOutcome::Silent(SocketSilence::NoAck {
                    path,
                    error: format!(
                        "decode socket daemon acknowledgement: {error}; \
                         upgrade oshioki-agent before using this hook"
                    ),
                }));
            }
        }
    }
    progress(HookProgress::WaitingForApproval);
    // The one coherent rule for everything past this point: a host-local
    // fault (a hangup, framing corruption, an unrecognized or merely
    // informational message) leaves the request unanswered and falls back;
    // only a decoded, validated decision terminates it. Issues #66 and #68.
    let bytes = loop {
        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .unwrap_or(Duration::ZERO);
        if remaining.is_zero() {
            return Err(approval_unavailable(
                "sudo decision deadline exceeded waiting for the local agent",
            ));
        }
        let frame_bytes = match tokio::time::timeout(remaining, read_frame(&mut reader)).await {
            Ok(Ok(Frame::Payload(bytes))) => bytes,
            Ok(Ok(Frame::Eof)) => {
                // The agent acknowledged and then the connection ended without
                // sending any part of a verdict. Nothing claiming to be a decision
                // was ever received, so the caller decides what that means for its
                // lane.
                return Ok(SocketOutcome::Dropped {
                    path,
                    error: "agent closed after acknowledging without a verdict".to_owned(),
                });
            }
            Ok(Ok(Frame::Truncated)) => {
                // Bytes arrived and did not form a complete frame: framing
                // corruption or a truncated write, not evidence about the
                // request. This is exactly as inconclusive as the EOF case
                // above, so it gets the identical `Dropped` treatment: a
                // socket squatter must not be able to trade a clean hangup
                // (which one lane denies) for a more favorable outcome by
                // sending garbage instead.
                return Ok(SocketOutcome::Dropped {
                    path,
                    error: "agent sent a truncated decision frame after acknowledging".to_owned(),
                });
            }
            Ok(Err(error)) => {
                // A transport-level read failure (ECONNRESET, EPIPE, a socket
                // closed under us) is the same event as the EOF above: the
                // connection went away.
                if let Some(io_error) = error.downcast_ref::<io::Error>() {
                    let detail = io_error.to_string();
                    return Ok(SocketOutcome::Dropped {
                        path,
                        error: detail,
                    });
                }
                // Anything else here is `decode_frame_len` refusing a claimed
                // length (oversized or otherwise malformed): bytes arrived
                // and did not form a valid frame, exactly as inconclusive as
                // `Frame::Truncated` above, so it gets the same `Dropped`
                // treatment.
                return Ok(SocketOutcome::Dropped {
                    path,
                    error: format!(
                        "agent sent a malformed decision frame after acknowledging: {error:#}"
                    ),
                });
            }
            Err(_) => {
                return Err(approval_unavailable(
                    "sudo decision deadline exceeded waiting for the local agent",
                ));
            }
        };
        // Peek at the kind before deciding whether this frame is the
        // verdict, an informational message we can keep waiting past, or an
        // outright decode fault.
        match oshioki_protocol::decode_control_message(&frame_bytes) {
            Ok(oshioki_protocol::ControlMessageOutcome::Message(
                oshioki_protocol::ControlMessageV1::Decision(_)
                | oshioki_protocol::ControlMessageV1::AuthDecision(_)
                | oshioki_protocol::ControlMessageV1::UacDecision(_),
            )) => break frame_bytes,
            // An informational message (a keepalive re-ack, a delivery
            // receipt) or a kind this build does not recognize is not
            // evidence of anything at the verdict position either: keep
            // waiting, bounded by the same deadline. Issue #66.
            Ok(
                oshioki_protocol::ControlMessageOutcome::Message(
                    oshioki_protocol::ControlMessageV1::Alive(_)
                    | oshioki_protocol::ControlMessageV1::Delivery(_),
                )
                | oshioki_protocol::ControlMessageOutcome::UnknownKind(_),
            ) => {}
            Err(error) => {
                return Err(approval_unavailable(format!(
                    "agent sent an undecodable decision frame after acknowledging: {error}"
                )));
            }
        }
    };
    Ok(SocketOutcome::Verdict(bytes))
}

/// The socket path from `OSHIOKI_AGENT_SOCKET` in `config.env`, if set.
/// Sudo scrubs the hook's environment, so the socket must come from the
/// root-owned config file rather than a process variable.
fn agent_socket_from(directory: &Path) -> Result<Option<PathBuf>> {
    let env = read_env_file(&directory.join("config.env"))?;
    Ok(env
        .get("OSHIOKI_AGENT_SOCKET")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from))
}

/// How one framed read ended.
enum Frame {
    /// A complete frame.
    Payload(Vec<u8>),
    /// The peer hung up cleanly on a frame boundary, having sent nothing at
    /// all of the next frame. No bytes arrived, so this carries no evidence.
    Eof,
    /// The peer hung up part-way through a frame: a partial length prefix, or
    /// a payload shorter than the length it announced. Bytes *did* arrive and
    /// did not form a frame, which is a protocol fault rather than a silent
    /// disconnect.
    Truncated,
}

/// Read one length-delimited frame.
///
/// The three outcomes are kept apart because the callers need them apart: a
/// clean hangup before a verdict is a transport fault on the authentication
/// lane, while a half-delivered frame is malformed input and must keep failing
/// closed. The distinction is made by reading the length prefix a chunk at a
/// time, since `read_exact` cannot say how much of it arrived before the EOF.
async fn read_frame(reader: &mut tokio::net::unix::OwnedReadHalf) -> Result<Frame> {
    let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
    let mut filled = 0;
    while filled < prefix.len() {
        let read = reader.read(&mut prefix[filled..]).await?;
        if read == 0 {
            // Nothing at all of this frame is a clean hangup; anything less
            // than a whole prefix is a truncated one.
            return Ok(if filled == 0 {
                Frame::Eof
            } else {
                Frame::Truncated
            });
        }
        filled += read;
    }
    let len = oshioki_protocol::socket_v1::decode_frame_len(prefix)?;
    let mut payload = vec![0u8; len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        // The peer announced a length and then did not deliver it.
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(Frame::Truncated),
        Err(error) => return Err(error.into()),
    }
    Ok(Frame::Payload(payload))
}

/// Decode the socket's post-ack verdict as a command-approval `DecisionV1`.
///
/// Nothing but a decoded decision of this lane's kind is a decision. A
/// message of another kind (an authentication decision on the command lane),
/// a kind this build does not recognize, or bytes that fail to decode are
/// all unavailable (issues #66 and #68): whoever holds the socket path can
/// send any of them, so none may fail closed and take the password away.
fn decode_socket_command_decision(bytes: &[u8]) -> Result<DecisionV1> {
    match oshioki_protocol::decode_control_message(bytes) {
        Ok(oshioki_protocol::ControlMessageOutcome::Message(
            oshioki_protocol::ControlMessageV1::Decision(decision),
        )) => Ok(decision),
        Ok(oshioki_protocol::ControlMessageOutcome::Message(_)) => Err(approval_unavailable(
            "expected a socket decision but got a different control message",
        )),
        Ok(oshioki_protocol::ControlMessageOutcome::UnknownKind(kind)) => {
            Err(approval_unavailable(format!(
                "socket agent sent an unrecognized control message kind {kind:?} instead of a decision"
            )))
        }
        Err(error) => Err(approval_unavailable(format!(
            "decode socket decision: {error}"
        ))),
    }
}

/// Decode the socket's post-ack verdict as a contextual `AuthDecisionV1`.
/// See [`decode_socket_command_decision`] for the same reasoning applied to
/// the authentication lane.
fn decode_socket_auth_decision(bytes: &[u8]) -> Result<AuthDecisionV1> {
    match oshioki_protocol::decode_control_message(bytes) {
        Ok(oshioki_protocol::ControlMessageOutcome::Message(
            oshioki_protocol::ControlMessageV1::AuthDecision(decision),
        )) => Ok(decision),
        Ok(oshioki_protocol::ControlMessageOutcome::Message(_)) => Err(approval_unavailable(
            "expected a socket authentication decision but got a different control message",
        )),
        Ok(oshioki_protocol::ControlMessageOutcome::UnknownKind(kind)) => {
            Err(approval_unavailable(format!(
                "socket agent sent an unrecognized control message kind {kind:?} instead of an authentication decision"
            )))
        }
        Err(error) => Err(approval_unavailable(format!(
            "decode socket authentication decision: {error}"
        ))),
    }
}

async fn final_authorization(
    directory: &Path,
    device: &DevicePublicRecordV1,
    epoch: u64,
    expires_at: i64,
    observed: Option<u32>,
    authentication: bool,
) -> Result<()> {
    registry::authorize(
        directory,
        device,
        epoch,
        expires_at,
        observed,
        authentication,
    )
    .await
    // A revocation, a replaced credential, or expiry found under the lock is a
    // denial on both lanes (the 0.4.2 ordering fix). Lock contention past the
    // retry budget and registry I/O faults say nothing about the operator and
    // are unavailable on both lanes; nothing here ever approves.
    .map_err(|error| match error {
        registry::GateError::Denied(reason) => anyhow::anyhow!(reason),
        registry::GateError::Host(error) => host_fault("check the current device registry", &error),
    })
}

/// Applies one decision to a request.
///
/// A decision that cannot be authenticated for this request returns
/// [`InvalidDecision`]: the caller keeps waiting (NATS) or reports the
/// socket unavailable, and the request is never denied on its account. An
/// unsigned denial naming a pinned browser device over a remote transport
/// cannot be cryptographically verified by the device, so it ends the wait as
/// unavailable (exit 2, keeping password fallback eligible) without contacting
/// the server. A verified signed denial, an ECDH-authenticated safety-filter
/// denial, a late verified verdict, and a revocation found at final
/// authorization are ordinary errors and deny. Host faults are unavailable.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn apply_decision(
    decision: DecisionV1,
    lane: DecisionLane,
    request: &RequestV1,
    raw_request: &[u8],
    active: &[DevicePublicRecordV1],
    filter_keys: &HashMap<String, FilterDenyKey>,
    snapshot_epoch: u64,
    directory: &Path,
) -> Result<()> {
    match decision {
        DecisionV1::FilterDeny(denial) => {
            denial
                .validate_shape()
                .map_err(|error| invalid_because("validate filter deny decision", error))?;
            if denial.version != VERSION_V1 || denial.request_id != request.request_id {
                return Err(invalid_decision("malformed filter deny decision"));
            }
            let device = active
                .iter()
                .find(|device| device.fingerprint == denial.device_fingerprint)
                .ok_or_else(|| invalid_decision("filter deny from unpinned device"))?;
            let key = filter_keys
                .get(&device.fingerprint)
                .ok_or_else(|| invalid_decision("missing per-request filter deny key"))?;
            verify_filter_deny_v1(&denial, raw_request, &request.request_id, device, key)
                .map_err(|error| invalid_because("filter deny verification failed", error))?;
            if request.expires_at <= now() {
                bail!("request expired before its verdict was applied");
            }
            bail!(
                "sudo request denied by safety filter ({}): {}",
                sanitize_terminal_text(&denial.filter_name),
                sanitize_terminal_text(&denial.feedback)
            );
        }
        DecisionV1::Deny(denial) => {
            denial
                .validate_shape()
                .map_err(|error| invalid_because("validate deny decision", error))?;
            if denial.version != VERSION_V1 || denial.request_id != request.request_id {
                return Err(invalid_decision("malformed deny decision"));
            }
            let device = active
                .iter()
                .find(|device| device.fingerprint == denial.device_fingerprint)
                .ok_or_else(|| invalid_decision("deny from unpinned device"))?;
            if denial.signature.is_some() {
                // Native verdicts authenticate here: only the pinned device
                // key can produce this signature, so no NATS credential
                // suffices to deny for another device.
                verify_deny_v1(&denial, device)
                    .map_err(|error| invalid_because("deny verification failed", error))?;
            } else {
                // Browser denials carry no device signature (the WebAuthn key
                // is only exercised on approval), so only the server can vouch
                // for them. A denial that only the server vouches for must
                // never cancel password fallback: end the wait as unavailable
                // without calling the server to confirm it. Native devices
                // always sign, and nothing on the local socket is relayed by
                // the server, so unsigned denials there are invalid candidates.
                if lane != DecisionLane::Remote {
                    return Err(invalid_decision(
                        "unsigned denial on the local socket; only remote transports carry browser denials",
                    ));
                }
                if device.kind != DeviceKindV1::Webauthn {
                    return Err(invalid_decision(
                        "unsigned denial names a native device, which always signs",
                    ));
                }
                return Err(approval_unavailable(
                    "browser denial is unsigned; approval unavailable",
                ));
            }
            // A verdict is an answer about one request during its lifetime.
            // Checked after authenticity so that only a genuine late verdict
            // fails here; a forged one is ignored like any other forgery.
            if request.expires_at <= now() {
                bail!("request expired before its verdict was applied");
            }
            bail!("request explicitly denied");
        }
        DecisionV1::Approve(approval) => {
            approval
                .validate_shape()
                .map_err(|error| invalid_because("validate approval decision", error))?;
            if approval.request_id != request.request_id {
                return Err(invalid_decision("approval request id mismatch"));
            }
            let device = active
                .iter()
                .find(|device| {
                    device.kind == DeviceKindV1::Webauthn
                        && device.fingerprint == approval.device_fingerprint
                        && device.credential_id == approval.credential_id
                })
                .ok_or_else(|| {
                    invalid_decision("approval does not name one exact pinned credential")
                })?;
            let config = load_hook_config_from(directory)
                .map_err(|error| host_fault("read the hook configuration", &error))?;
            let outcome = verify_approval_v1(&approval, raw_request, device, &config)
                .map_err(|error| invalid_because("approval verification failed", error))?;
            if request.expires_at <= now() {
                bail!("request expired before its verdict was applied");
            }
            final_authorization(
                directory,
                device,
                snapshot_epoch,
                request.expires_at,
                Some(outcome.observed_sign_count),
                false,
            )
            .await?;
            info!(target: "audit", request_id=%request.request_id, fingerprint=%device.fingerprint, kind=%device.kind, "sudo request approved");
            Ok(())
        }
        DecisionV1::ApproveNative(approval) => {
            approval
                .validate_shape()
                .map_err(|error| invalid_because("validate native approval decision", error))?;
            if approval.request_id != request.request_id {
                return Err(invalid_decision("approval request id mismatch"));
            }
            let device = active
                .iter()
                .find(|device| {
                    matches!(
                        device.kind,
                        DeviceKindV1::Software | DeviceKindV1::SecureEnclave
                    ) && device.fingerprint == approval.device_fingerprint
                })
                .ok_or_else(|| {
                    invalid_decision("native approval does not name one pinned native device")
                })?;
            verify_native_approval_v1(&approval, raw_request, device)
                .map_err(|error| invalid_because("native approval verification failed", error))?;
            if request.expires_at <= now() {
                bail!("request expired before its verdict was applied");
            }
            final_authorization(
                directory,
                device,
                snapshot_epoch,
                request.expires_at,
                None,
                false,
            )
            .await?;
            info!(target: "audit", request_id=%request.request_id, fingerprint=%device.fingerprint, kind=%device.kind, "sudo request approved");
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Contextual sudo authentication: the private `authenticate` helper verb.
//
// `pam/README.md` owns this boundary. The module writes one JSON request on
// stdin and reads the answer from the exit status alone: `0` is a verified
// hardware authentication, `2` leaves the surrounding PAM stack free to run
// its password path, and anything else is an authentication failure. Nothing
// on this path may turn a security failure into a success.
// ---------------------------------------------------------------------------

/// The only PAM-to-helper protocol version this binary speaks.
const PAM_PROTOCOL_VERSION: u8 = 2;
/// Largest PAM request accepted on stdin, matching the module's own cap.
const MAX_PAM_REQUEST_BYTES: usize = 16 * 1024;
/// The device deadline. The module kills the helper tree at ninety seconds;
/// staying under it means an unanswered request expires as this hook's own
/// answer rather than as a signal the module has to classify.
const AUTH_TIMEOUT: Duration = Duration::from_secs(75);
/// Slack between the transport deadline and the request's own expiry. A
/// decision signed in the last millisecond of the wait still has to travel
/// back and be verified; without headroom `apply_auth_decision` would call it
/// expired and turn a real hardware assertion into a denial.
const AUTH_EXPIRY_HEADROOM: Duration = Duration::from_secs(5);
/// `TrustedAuthContextV1`'s own tty bound, mirrored here so an over-long tty
/// can be dropped as display context instead of failing a request.
const MAX_AUTH_TTY_BYTES: usize = 4096;
/// The PAM services the module is allowed to ask about. `pam/README.md` fixes
/// this list on the module side; re-checking it here keeps the helper from
/// trusting a caller that skipped that check.
const ACCEPTED_PAM_SERVICES: [&str; 2] = ["sudo", "sudo-i"];
/// Whole-budget bound on name-service resolution. `getpwnam_r` can block for
/// an unbounded time on a stalled directory service, so the lookup runs on a
/// detached thread and this budget, not the resolver, decides when to stop.
const NAME_LOOKUP_BUDGET: Duration = Duration::from_secs(5);

/// Reclassifies a host-local fault as unavailable.
///
/// Configuration, registry, and request-construction failures are facts about
/// this host, not evidence about the operator. Answering `PAM_AUTH_ERR` for
/// them would lock people out of sudo over a typo in `config.env`, so they
/// leave the password path eligible instead. Only decision verification and
/// an unresolvable identity may produce a hard failure on this lane.
fn host_fault(context: &str, error: &anyhow::Error) -> anyhow::Error {
    approval_unavailable(format!("{context}: {error:#}"))
}

/// One identity as the PAM module sends it: a name, never a resolved id.
#[derive(Debug, Clone, Deserialize)]
struct PamNameV1 {
    name: String,
}

/// The module's advisory view of its own process arguments. `available` means
/// the argument vector was readable; `truncated` means the module dropped
/// entries to fit the request bound. Neither makes this a verified sudo
/// command line.
#[derive(Debug, Clone, Default, Deserialize)]
struct PamArgvV1 {
    #[serde(default)]
    available: bool,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    values: Vec<String>,
}

/// The private PAM-to-helper request. Unknown fields are accepted so a later
/// module revision inside protocol version 2 stays readable; the version
/// field itself is checked explicitly.
#[derive(Debug, Clone, Deserialize)]
struct PamOriginV1 {
    kind: String,
    target: String,
}

#[derive(Debug, Clone, Deserialize)]
struct PamAuthRequestV1 {
    pam_protocol_version: u8,
    principal: PamNameV1,
    invoking: PamNameV1,
    service: String,
    #[serde(default)]
    tty: Option<String>,
    process_pid: i64,
    #[serde(default)]
    submitted_argv: PamArgvV1,
    #[serde(default)]
    submitted_reason: Option<String>,
    #[serde(default)]
    submitted_origin: Option<PamOriginV1>,
}

/// What one name resolved to. An unknown name is an answer about the
/// request, not a transport problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameLookupV1 {
    Uid(u32),
    Unknown,
}

/// Both PAM identities after name-service resolution. The protocol keeps
/// `invoking_user` optional because a host may know the id without the name;
/// this helper only proceeds when both names resolved, so it is always set.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedIdentitiesV1 {
    pam_uid: u32,
    invoking_uid: u32,
    invoking_user: Option<String>,
}

/// A watch on the PAM liveness descriptor. Readability or EOF on it means the
/// PAM call, or the whole sudo process, is gone.
#[derive(Debug)]
struct LivenessWatch {
    cancelled: tokio::sync::oneshot::Receiver<()>,
}

impl LivenessWatch {
    /// Resolves once the descriptor reports readability, EOF, or an error.
    async fn cancelled(&mut self) {
        // A dropped sender means the watcher is gone, which ends the
        // descriptor's usefulness just as surely; either way, stop waiting.
        let _ = (&mut self.cancelled).await;
    }
}

/// Starts watching the descriptor the PAM module handed this process.
///
/// The read runs on a detached thread rather than a runtime blocking task on
/// purpose: a descriptor that never becomes readable must not be able to hold
/// the process open after a decision has already landed.
fn watch_liveness(fd: RawFd) -> Result<LivenessWatch> {
    // `pam/README.md` makes this the only non-standard descriptor the helper
    // inherits, so it can never be one of the standard three. Reading stdin
    // here would race the request read; reading stdout or stderr is nonsense.
    // A descriptor that is not actually open is a module that did not set the
    // pipe up. None of these say anything about the operator.
    if fd <= 2 {
        return Err(approval_unavailable(format!(
            "the PAM liveness descriptor {fd} is a standard stream, not the module's pipe"
        )));
    }
    nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).map_err(|error| {
        approval_unavailable(format!(
            "the PAM liveness descriptor {fd} is not open: {error}"
        ))
    })?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut byte = [0_u8; 1];
        // Exactly one read, and every outcome ends the watch: readability,
        // EOF, and an error all mean the PAM call that owns the write end is
        // no longer waiting. Retrying past an error would mean re-reading a
        // bare descriptor number that another thread may since have reused,
        // and a spurious cancellation only costs a password prompt.
        let _ = nix::unistd::read(fd, &mut byte);
        let _ = sender.send(());
    });
    Ok(LivenessWatch {
        cancelled: receiver,
    })
}

/// Runs `work` until it finishes or the PAM caller disappears. A vanished
/// caller is unavailable, never a failure: there is nobody left to deny.
async fn with_liveness<T>(
    liveness: Option<LivenessWatch>,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let Some(mut watch) = liveness else {
        return work.await;
    };
    tokio::pin!(work);
    tokio::select! {
        result = &mut work => result,
        () = watch.cancelled() => Err(approval_unavailable(
            "the PAM caller released its liveness descriptor before a device answered",
        )),
    }
}

async fn cmd_authenticate(pam_protocol_version: u8, pam_liveness_fd: Option<RawFd>) -> Result<()> {
    // Refused before anything else is read, and refused as unavailable: a
    // version this helper cannot speak is not evidence about the operator.
    if pam_protocol_version != PAM_PROTOCOL_VERSION {
        return Err(approval_unavailable(format!(
            "unsupported PAM helper protocol version {pam_protocol_version}"
        )));
    }
    // The module already requires effective UID 0 of itself, and this helper
    // reads the root-owned registry and writes back signature counters.
    if nix::unistd::geteuid().as_raw() != 0 {
        return Err(approval_unavailable(
            "the PAM authenticate helper must run with effective UID 0",
        ));
    }
    // Armed before the request is read: a caller that vanishes mid-write must
    // not leave the helper blocked on a pipe nobody will finish.
    let liveness = pam_liveness_fd.map(watch_liveness).transpose()?;
    // Decision: the stdin read and the name lookups below block this runtime
    // thread rather than moving to `spawn_blocking`. Both are bounded — stdin
    // by `MAX_PAM_REQUEST_BYTES` against a pipe the module closes to frame the
    // request, resolution by `NAME_LOOKUP_BUDGET` — and nothing else is
    // scheduled yet, so the only thing they can delay is themselves. Revisit
    // if this verb ever starts work before the request is in hand.
    let raw = read_pam_request_bytes(&mut io::stdin().lock())?;
    let pam = parse_pam_request(&raw)?;
    debug!(
        service = %pam.service,
        pam_process_pid = pam.process_pid,
        argv_available = pam.submitted_argv.available,
        argv_truncated = pam.submitted_argv.truncated,
        "accepted a PAM authentication request"
    );
    let identities = resolve_identities(&pam, NAME_LOOKUP_BUDGET)?;
    let request = build_auth_request(&pam, &identities)?;
    Box::pin(execute_auth_request_at(
        request,
        AUTH_TIMEOUT,
        check_config_dir(),
        liveness,
    ))
    .await
}

/// Reads the single JSON request the module frames by closing the pipe.
/// Anything over the bound, or an empty stream, is unavailable: a request
/// this helper cannot read is not a denial.
fn read_pam_request_bytes(reader: &mut impl io::Read) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let read = reader
        .take(MAX_PAM_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|error| approval_unavailable(format!("read the PAM request: {error}")))?;
    if read > MAX_PAM_REQUEST_BYTES {
        return Err(approval_unavailable(format!(
            "the PAM request exceeds the {MAX_PAM_REQUEST_BYTES} byte bound"
        )));
    }
    if buffer.is_empty() {
        return Err(approval_unavailable("the PAM request is empty"));
    }
    Ok(buffer)
}

fn parse_pam_request(raw: &[u8]) -> Result<PamAuthRequestV1> {
    let request: PamAuthRequestV1 = serde_json::from_slice(raw)
        .map_err(|error| approval_unavailable(format!("decode the PAM request: {error}")))?;
    if request.pam_protocol_version != PAM_PROTOCOL_VERSION {
        return Err(approval_unavailable(format!(
            "the PAM request declares protocol version {}; this helper speaks {PAM_PROTOCOL_VERSION}",
            request.pam_protocol_version
        )));
    }
    if request.principal.name.is_empty() || request.invoking.name.is_empty() {
        return Err(approval_unavailable(
            "the PAM request omits its identity text",
        ));
    }
    if !ACCEPTED_PAM_SERVICES.contains(&request.service.as_str()) {
        return Err(approval_unavailable(format!(
            "the PAM request names service {:?}; this helper answers only for {}",
            escape_for_terminal(&request.service),
            ACCEPTED_PAM_SERVICES.join(" and ")
        )));
    }
    Ok(request)
}

/// Resolves both PAM names inside one bounded budget.
///
/// Name resolution belongs here rather than in the module: this process is
/// already root, and it can afford a deadline the module cannot. A stalled
/// or failing name service is unavailable; a name the service answers for
/// but does not know is a failure, because the request names an account this
/// host cannot authenticate.
fn resolve_identities(pam: &PamAuthRequestV1, budget: Duration) -> Result<ResolvedIdentitiesV1> {
    let names = vec![pam.principal.name.clone(), pam.invoking.name.clone()];
    let resolved = resolve_names(names, budget)?;
    let [principal, invoking] = resolved[..] else {
        return Err(approval_unavailable(
            "name resolution returned the wrong number of answers",
        ));
    };
    let (NameLookupV1::Uid(pam_uid), NameLookupV1::Uid(invoking_uid)) = (principal, invoking)
    else {
        bail!("the PAM request names an account this host cannot resolve");
    };
    Ok(ResolvedIdentitiesV1 {
        pam_uid,
        invoking_uid,
        invoking_user: Some(pam.invoking.name.clone()),
    })
}

fn resolve_names(names: Vec<String>, budget: Duration) -> Result<Vec<NameLookupV1>> {
    resolve_names_with(names, budget, |name| {
        match nix::unistd::User::from_name(name) {
            Ok(Some(user)) => Ok(NameLookupV1::Uid(user.uid.as_raw())),
            Ok(None) => Ok(NameLookupV1::Unknown),
            Err(error) => Err(error.to_string()),
        }
    })
}

/// The budget half of [`resolve_names`], with the resolver injected so a test
/// can supply one that is deliberately slower than its budget instead of
/// racing a real `getpwnam_r` against a zero deadline.
fn resolve_names_with<F>(
    names: Vec<String>,
    budget: Duration,
    resolve: F,
) -> Result<Vec<NameLookupV1>>
where
    F: Fn(&str) -> Result<NameLookupV1, String> + Send + 'static,
{
    let (sender, receiver) = std::sync::mpsc::channel();
    // Detached on purpose: `getpwnam_r` cannot be cancelled, so a hung
    // directory service must not be able to hold the helper past its budget.
    std::thread::spawn(move || {
        let resolved = names
            .iter()
            .map(|name| resolve(name))
            .collect::<Result<Vec<_>, String>>();
        let _ = sender.send(resolved);
    });
    match receiver.recv_timeout(budget) {
        Ok(Ok(resolved)) => Ok(resolved),
        Ok(Err(detail)) => Err(approval_unavailable(format!(
            "the name service failed to answer: {detail}"
        ))),
        Err(_) => Err(approval_unavailable(format!(
            "user name resolution exceeded its {}ms budget",
            budget.as_millis()
        ))),
    }
}

fn build_auth_request(
    pam: &PamAuthRequestV1,
    identities: &ResolvedIdentitiesV1,
) -> Result<AuthRequestV1> {
    let issued_at = now();
    let mut nonce = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let request = AuthRequestV1 {
        message_type: AUTH_REQUEST_TYPE.to_owned(),
        version: AUTH_WIRE_VERSION,
        request_id: Uuid::new_v4().to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        issued_at,
        expires_at: issued_at
            + i64::try_from((AUTH_TIMEOUT + AUTH_EXPIRY_HEADROOM).as_secs())
                .map_err(|error| host_fault("compute the request expiry", &error.into()))?,
        trusted: TrustedAuthContextV1 {
            host: hostname(),
            service: pam.service.clone(),
            pam_user: pam.principal.name.clone(),
            pam_uid: identities.pam_uid,
            invoking_uid: identities.invoking_uid,
            invoking_user: identities.invoking_user.clone(),
            tty: auth_tty(pam.tty.as_deref()),
        },
        submitted: SubmittedAuthContextV1 {
            // PAM has no equivalent of the sudo plugin's
            // `session.OSHIOKI_SESSION` binding, and this helper holds no
            // trusted agent label of its own, so neither is claimed.
            session: None,
            agent_label: None,
            reason: pam.submitted_reason.as_deref().and_then(normalize_reason),
            origin: pam.submitted_origin.as_ref().and_then(|origin| {
                let candidate = OriginRefV1 {
                    kind: origin.kind.clone(),
                    target: origin.target.clone(),
                };
                candidate.validate().ok().map(|()| candidate)
            }),
            invocation: auth_invocation(&pam.submitted_argv),
        },
    };
    // A request this helper cannot even construct is a host-local fault, not
    // a decision about the operator. The identity text came from a module
    // that may have been built against a different bound; refusing it as a
    // denial would be an answer nobody gave.
    request
        .validate()
        .map_err(|error| host_fault("build the authentication request", &error.into()))?;
    Ok(request)
}

/// Keeps a PAM tty only when it satisfies `TrustedAuthContextV1`'s rules.
///
/// A tty is display context. One that is empty, over-long, or carrying
/// control bytes is context this helper drops rather than a reason to refuse
/// an authentication: the terminal name says nothing about whether the
/// operator should be let through.
fn auth_tty(tty: Option<&str>) -> Option<String> {
    tty.filter(|value| {
        !value.is_empty()
            && value.len() <= MAX_AUTH_TTY_BYTES
            && !value.chars().any(char::is_control)
    })
    .map(str::to_owned)
}

/// Maps the module's advisory argument vector onto the protocol's invocation
/// context.
///
/// `Available` is deliberately unreachable here. It promises a command and a
/// working directory, and PAM supplies neither: the module sees its own
/// process arguments, not sudo's finalized `command_info`. Everything the
/// module did observe is therefore reported as `Truncated` context with the
/// missing fields left empty rather than invented, and an unreadable argument
/// vector is reported as `Unavailable`.
fn auth_invocation(argv: &PamArgvV1) -> AuthInvocationV1 {
    if !argv.available {
        return AuthInvocationV1::Unavailable;
    }
    AuthInvocationV1::Truncated {
        command: None,
        argv: argv.values.clone(),
        cwd: None,
        // The module drops advisory arguments from the end without reporting
        // how many; `None` is the protocol's answer for an unknown count.
        omitted_args: None,
    }
}

fn seal_auth_request(
    request: &AuthRequestV1,
    raw: &[u8],
    devices: &[DevicePublicRecordV1],
) -> Result<AuthEnvelopeV1> {
    if devices.len() > oshioki_protocol::v1::MAX_DEVICES {
        bail!("more than eight authentication recipients");
    }
    let envelope = AuthEnvelopeV1 {
        message_type: AUTH_ENVELOPE_TYPE.to_owned(),
        version: AUTH_WIRE_VERSION,
        request_id: request.request_id.clone(),
        host: request.trusted.host.clone(),
        issued_at: request.issued_at,
        expires_at: request.expires_at,
        sealed: devices
            .iter()
            .map(|device| oshioki_protocol::seal_v1(raw, device))
            .collect::<Result<Vec<_>, _>>()?,
    };
    envelope.validate()?;
    Ok(envelope)
}

/// Selects this request's recipients from the pinned registry.
///
/// Only active hardware devices qualify: a software native key can approve a
/// command, but it must never stand in for the possession factor a sudo
/// password is being replaced with.
fn auth_recipients(registry: &DeviceRegistryV1) -> Vec<DevicePublicRecordV1> {
    hardware_auth_recipients(registry)
        .into_iter()
        .cloned()
        .collect()
}

#[allow(clippy::too_many_lines)]
async fn execute_auth_request_at(
    request: AuthRequestV1,
    timeout: Duration,
    directory: &Path,
    liveness: Option<LivenessWatch>,
) -> Result<()> {
    // Everything between here and the transport wait is host-local: reading
    // root's own configuration, reading root's own registry, and serializing
    // a request this process just built. None of it is an answer about the
    // operator, so all of it stays password-eligible (`host_fault`).
    let remote = transports_from(directory)
        .map_err(|error| host_fault("read the transport configuration", &error))?
        .remote;
    let raw_request = request
        .raw_json()
        .map_err(|error| host_fault("serialize the authentication request", &error.into()))?;
    let snapshot = registry::decision_snapshot(directory)
        .await
        .map_err(|error| host_fault("read the device registry", &error))?;
    let recipients = auth_recipients(&snapshot.registry);
    if recipients.is_empty() {
        // Nothing is published in this case. With no hardware device to
        // answer, the honest result is unavailable and the PAM stack keeps
        // its password path.
        return Err(approval_unavailable(
            "no active hardware authentication device is enrolled on this host",
        ));
    }
    let has_browser_recipient = recipients
        .iter()
        .any(|device| device.kind == DeviceKindV1::Webauthn);
    let payload = seal_auth_request(&request, &raw_request, &recipients)
        .and_then(|envelope| Ok(serde_json::to_vec(&envelope)?))
        .map_err(|error| host_fault("seal the authentication envelope", &error))?;
    // The terminal gets context, never credentials: which account is being
    // authenticated for which service. A failed write to stderr is not a
    // reason to refuse an authentication either.
    let _ = writeln!(
        io::stderr(),
        "Oshioki is authenticating {} for {} [#{}]",
        escape_for_terminal(&request.trusted.pam_user),
        escape_for_terminal(&request.trusted.service),
        request_digest(&raw_request)
    );
    let _ = io::stderr().flush();
    let progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync> =
        std::sync::Arc::new(|event: HookProgress| match event {
            HookProgress::TransportFailed(error) => {
                eprintln!("Transport failed: {}", sanitize_terminal_text(&error));
            }
            HookProgress::DaemonNotResponding(error) => {
                eprintln!("Daemon not responding: {}", sanitize_terminal_text(&error));
            }
            HookProgress::RequestDelivered => {
                eprintln!("Request delivered; waiting for approver...");
                let _ = io::stderr().flush();
            }
            HookProgress::WaitingForApproval => {
                eprintln!("Waiting for approval...");
                let _ = io::stderr().flush();
            }
            HookProgress::ProtocolFailed(error) => {
                eprintln!(
                    "Transport protocol failed: {}",
                    sanitize_terminal_text(&error)
                );
            }
        });
    let deadline = tokio::time::Instant::now() + timeout;
    let apply = async |decision: AuthDecisionV1| {
        apply_auth_decision(
            &decision,
            &request,
            &raw_request,
            &recipients,
            snapshot.revocation_epoch,
            directory,
        )
        .await
    };
    // The whole wait, including reading past candidates that fail
    // verification, stays under the liveness watch: a PAM caller that goes
    // away ends it as unavailable.
    Box::pin(with_liveness(liveness, async {
        match await_auth_decision(
            directory,
            &request,
            payload,
            deadline,
            remote.as_ref(),
            has_browser_recipient,
            &progress,
        )
        .await?
        {
            // See `socket_decision_outcome`: a socket decision this host
            // cannot authenticate is unavailable, never `PAM_AUTH_ERR`.
            PendingDecision::Socket(decision) => socket_decision_outcome(apply(decision).await),
            PendingDecision::Remote(decisions) => {
                first_valid_decision(decisions, deadline, &apply).await
            }
        }
    }))
    .await
}

/// Where a lane's decision will come from once a transport has taken the
/// request: the one decision the local socket carried, or the remote
/// candidates to read until one is valid.
enum PendingDecision<T> {
    Socket(T),
    Remote(oshioki_transport::DecisionStream<T>),
}

/// The same two-transport matrix `execute_request_at` uses, on the
/// authentication lane. A configured socket is tried first and the remote transport picks up
/// whatever budget is left, so one PAM call can never outlive its deadline.
async fn await_auth_decision(
    directory: &Path,
    request: &AuthRequestV1,
    payload: Vec<u8>,
    deadline: tokio::time::Instant,
    remote: Option<&RemoteTarget>,
    has_browser_recipient: bool,
    progress: &std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
) -> Result<PendingDecision<AuthDecisionV1>> {
    let silence =
        match try_agent_socket(directory, &request.request_id, &payload, deadline, progress).await?
        {
            SocketOutcome::Verdict(bytes) => {
                return decode_socket_auth_decision(&bytes).map(PendingDecision::Socket);
            }
            SocketOutcome::Unconfigured => None,
            SocketOutcome::Silent(SocketSilence::NoAgent { path, error }) => {
                eprintln!(
                    "Transport failed: socket {}: {}",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&error)
                );
                Some(format!("no agent on {} ({error})", path.display()))
            }
            SocketOutcome::Silent(SocketSilence::NoAck { path, error }) => {
                eprintln!(
                    "Daemon not responding: socket {}: {}",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&error)
                );
                Some(format!(
                    "daemon not responding on {} ({error})",
                    path.display()
                ))
            }
            // An agent acknowledged and then produced no confirmed verdict: a
            // clean hangup, a truncated frame, or a claimed length this build
            // refuses (`try_agent_socket`'s `Dropped` arms). On this lane that
            // must not become exit 1: a PAM stack written as `default=die`
            // turns a hard failure into "sudo is denied and there is no
            // password prompt", so any of these would lock the operator out
            // over an agent crash, a restart, or a corrupted write. None of
            // them is evidence about the request, so all of them are
            // unavailable and the stack keeps its password path -- the
            // command-approval lane now agrees (see its own `Dropped` arm).
            //
            // A message that decodes as something other than the expected
            // `AuthDecisionV1`, or a decision that fails verification, is
            // unavailable too (`decode_socket_auth_decision`,
            // `socket_decision_outcome`): whoever holds the socket path can
            // send one.
            //
            // NATS is not tried afterwards. An agent that answered the socket
            // is the transport this host is using, and re-publishing would
            // spend the rest of the PAM deadline on a lane this deployment
            // does not use; the prompt answer is the password prompt.
            SocketOutcome::Dropped { path, error } => {
                eprintln!(
                    "Transport failed: socket {}: {}",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&error)
                );
                return Err(approval_unavailable(format!(
                    "{error} on {} — abandoning authentication request {}",
                    path.display(),
                    request.request_id
                )));
            }
        };
    let Some(remote) = remote else {
        return Err(approval_unavailable(match silence {
            Some(detail) => format!(
                "{detail} and no NATS fallback is configured — abandoning authentication request {}",
                request.request_id
            ),
            // `transports_from` refuses an empty transport set, so this is
            // only reachable if that contract ever changes.
            None => "no authentication transport is configured".to_owned(),
        }));
    };
    remote_auth_fallback(
        directory,
        request,
        payload,
        deadline,
        remote,
        has_browser_recipient,
        progress.clone(),
    )
    .await
    .map(PendingDecision::Remote)
}

async fn remote_auth_fallback(
    directory: &Path,
    request: &AuthRequestV1,
    payload: Vec<u8>,
    deadline: tokio::time::Instant,
    remote: &RemoteTarget,
    has_browser_recipient: bool,
    progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
) -> Result<oshioki_transport::DecisionStream<AuthDecisionV1>> {
    let name = remote.name();
    let display = remote.display();
    let remaining = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .unwrap_or(Duration::ZERO);
    if remaining.is_zero() {
        return Err(approval_unavailable(
            "authentication deadline exceeded before the remote fallback ran",
        ));
    }
    let connect_timeout = remaining.min(DAEMON_ACK_TIMEOUT);
    let transport = match tokio::time::timeout(connect_timeout, transport_from(directory)).await {
        Err(_) => {
            let error = format!(
                "{name} connection timed out after {}ms",
                connect_timeout.as_millis()
            );
            eprintln!(
                "Transport failed: {name} fallback to {}: {}",
                sanitize_terminal_text(&display),
                sanitize_terminal_text(&error)
            );
            return Err(approval_unavailable(format!(
                "{name} fallback to {display} failed: connect: {error}"
            )));
        }
        Ok(Err(error)) => {
            eprintln!(
                "Transport failed: {name} fallback to {} failed: connect: {}",
                sanitize_terminal_text(&display),
                display_error(&error)
            );
            return Err(approval_unavailable(format!(
                "{name} fallback to {display} failed: connect: {error:#}"
            )));
        }
        Ok(Ok(transport)) => transport,
    };
    let remaining = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .unwrap_or(Duration::ZERO);
    if remaining.is_zero() {
        return Err(approval_unavailable(
            "authentication deadline exceeded before the remote verdict wait",
        ));
    }
    // The authentication page lives at `/a/<id>`, not `/r/<id>`: the server
    // stores the two lanes separately and serves a different page for each,
    // so a command link here would be a dead URL.
    //
    // `if let Ok(config)` deliberately, not `?`: the link is a convenience
    // for a browser recipient, and a missing or invalid `hook.json` must
    // never fail an authentication that the transport could still answer.
    if has_browser_recipient && let Ok(config) = load_hook_config_from(directory) {
        eprintln!(
            "Authentication URL (expires in {} seconds):\n  {}",
            remaining.as_secs(),
            terminal_authentication_url(&config.server_base_url, &request.request_id)
        );
        let _ = io::stderr().flush();
    }
    let decisions = transport
        .request_authentication(
            &request.trusted.host,
            &request.request_id,
            payload,
            remaining,
            has_browser_recipient,
            progress,
        )
        .await
        .with_context(|| format!("{name} fallback to {display} failed: wait for a verdict"))?;
    Ok(Box::pin(decisions.map(move |item| {
        item.with_context(|| format!("{name} fallback to {display} failed: wait for a verdict"))
    })))
}

/// Applies one authentication decision. There is no `Deny` arm on this lane:
/// a decision either verifies against a pinned hardware device over the exact
/// bytes that were sealed, or it is [`InvalidDecision`] and the caller keeps
/// waiting (NATS) or reports unavailable (socket). Nothing here may widen into
/// a success, and nothing a co-tenant publisher can send may become
/// `PAM_AUTH_ERR`, which a Linux `default=die` stack turns into a lockout.
async fn apply_auth_decision(
    decision: &AuthDecisionV1,
    request: &AuthRequestV1,
    raw_request: &[u8],
    recipients: &[DevicePublicRecordV1],
    snapshot_epoch: u64,
    directory: &Path,
) -> Result<()> {
    // Authenticity first, expiry second, as on the command lane: a forged
    // assertion must stay an invalid decision however late it arrives, or a
    // publisher could turn it into `PAM_AUTH_ERR` once the request expired.
    // Verification checks the signature over the exact sealed bytes; it runs
    // at the request's own issue time so the protocol's freshness check does
    // not fold expiry into an authenticity failure. Expiry is then checked
    // against the real clock, and again under the registry lock.
    let verified_at = request.issued_at;
    let expired = || -> Result<()> {
        if request.expires_at <= now() {
            bail!("authentication request expired before its decision was applied");
        }
        Ok(())
    };
    match decision {
        AuthDecisionV1::AuthenticateNative(approval) => {
            approval.validate_shape().map_err(|error| {
                invalid_because("validate native authentication decision", error)
            })?;
            if approval.request_id != request.request_id {
                return Err(invalid_decision("authentication request id mismatch"));
            }
            let device = recipients
                .iter()
                .find(|device| {
                    device.kind == DeviceKindV1::SecureEnclave
                        && device.fingerprint == approval.device_fingerprint
                })
                .ok_or_else(|| {
                    invalid_decision(
                        "native authentication does not name one pinned Secure Enclave device",
                    )
                })?;
            verify_native_authentication_v1(approval, raw_request, device, verified_at).map_err(
                |error| invalid_because("native authentication verification failed", error),
            )?;
            expired()?;
            final_authorization(
                directory,
                device,
                snapshot_epoch,
                request.expires_at,
                None,
                true,
            )
            .await?;
            info!(target: "audit", request_id=%request.request_id, fingerprint=%device.fingerprint, kind=%device.kind, service=%request.trusted.service, pam_user=%request.trusted.pam_user, "sudo authentication accepted");
            Ok(())
        }
        AuthDecisionV1::AuthenticateWebauthn(approval) => {
            approval.validate_shape().map_err(|error| {
                invalid_because("validate WebAuthn authentication decision", error)
            })?;
            if approval.request_id != request.request_id {
                return Err(invalid_decision("authentication request id mismatch"));
            }
            let device = recipients
                .iter()
                .find(|device| {
                    device.kind == DeviceKindV1::Webauthn
                        && device.fingerprint == approval.device_fingerprint
                        && device.credential_id == approval.credential_id
                })
                .ok_or_else(|| {
                    invalid_decision(
                        "WebAuthn authentication does not name one exact pinned credential",
                    )
                })?;
            let outcome = verify_webauthn_authentication_v1(
                approval,
                raw_request,
                device,
                &load_hook_config_from(directory)
                    .map_err(|error| host_fault("read the hook configuration", &error))?,
                verified_at,
            )
            .map_err(|error| {
                invalid_because("WebAuthn authentication verification failed", error)
            })?;
            expired()?;
            final_authorization(
                directory,
                device,
                snapshot_epoch,
                request.expires_at,
                Some(outcome.observed_sign_count),
                true,
            )
            .await?;
            info!(target: "audit", request_id=%request.request_id, fingerprint=%device.fingerprint, kind=%device.kind, service=%request.trusted.service, pam_user=%request.trusted.pam_user, "sudo authentication accepted");
            Ok(())
        }
    }
}

fn approval_url(server_base_url: &str, request_id: &str) -> String {
    format!("{server_base_url}/r/{request_id}")
}

/// The authentication lane's page. A separate path from `approval_url`
/// because the server keeps the two lanes separate: an authentication id is
/// not a request id and does not render as one.
fn authentication_url(server_base_url: &str, request_id: &str) -> String {
    format!("{server_base_url}/a/{request_id}")
}

fn terminal_authentication_url(server_base_url: &str, request_id: &str) -> String {
    escape_for_terminal(&authentication_url(server_base_url, request_id))
}

fn terminal_approval_url(server_base_url: &str, request_id: &str) -> String {
    escape_for_terminal(&approval_url(server_base_url, request_id))
}

/// The system configuration and its enrollment state are root-owned. A
/// caller-supplied config directory is intentionally allowed for local
/// development and tests, where the caller owns the state instead.
fn require_enroll_privileges(directory: &Path) -> Result<()> {
    if enroll_needs_root(directory, nix::unistd::geteuid().as_raw()) {
        bail!(
            "`oshioki enroll` needs the system configuration; run `sudo oshioki enroll` (or set OSHIOKI_CONFIG_DIR for a user-owned development configuration)"
        );
    }
    Ok(())
}

fn enroll_needs_root(directory: &Path, effective_uid: u32) -> bool {
    directory == Path::new(DEFAULT_CONFIG_DIR) && effective_uid != 0
}

/// Parses and checks the configured browser origin before creating any
/// enrollment state. Local-only origins are useful for development, but a
/// phone cannot use the Mac's loopback interface.
fn enrollment_origin(
    config: &HookConfigV1,
    allow_localhost: bool,
    browser_only: bool,
) -> Result<Url> {
    let origin = Url::parse(&config.server_base_url)
        .map_err(|_| anyhow::anyhow!("invalid enrollment origin in hook configuration"))?;
    let valid_shape = origin.scheme() == "https"
        && origin.host_str().is_some()
        && origin.username().is_empty()
        && origin.password().is_none()
        && (origin.path().is_empty() || origin.path() == "/")
        && origin.query().is_none()
        && origin.fragment().is_none();
    if !valid_shape {
        bail!("invalid enrollment origin in hook configuration");
    }
    if !allow_localhost
        && origin
            .host()
            .as_ref()
            .is_some_and(is_local_only_enrollment_host)
    {
        if browser_only {
            bail!(
                "the enrollment origin is reachable only from this computer; choose a new `--profile` and set `--server-url` to an HTTPS origin reachable from your browser"
            );
        }
        bail!(
            "the enrollment origin is reachable only from this computer; run `oshioki-phone-setup` as your normal user to configure a phone-reachable HTTPS origin (Tailscale is preferred), or pass `--allow-localhost` for local development"
        );
    }
    Ok(origin)
}

fn is_local_only_enrollment_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.');
            let suffix = ".localhost";
            domain.eq_ignore_ascii_case("localhost")
                || (domain.len() > suffix.len()
                    && domain[domain.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
        }
        Host::Ipv4(address) => address.is_loopback() || address.is_unspecified(),
        Host::Ipv6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address
                    .to_ipv4()
                    .is_some_and(|address| address.is_loopback() || address.is_unspecified())
        }
    }
}

/// Checks that the public server is reachable over HTTPS and serves the same
/// `WebAuthn` configuration as the hook. Older servers may omit the metadata,
/// but a partial or conflicting pair is rejected.
async fn preflight_enrollment_server(
    config: &HookConfigV1,
    origin: &Url,
    directory: &Path,
) -> Result<bool> {
    let curl = CurlConfig::for_directory(directory);
    let direct = selected_transport(&read_env_file(&directory.join("config.env"))?)? == "tailscale";
    if direct {
        oshioki_transport::tailscale::validate_origin(&config.origin)?;
    }
    let health_url = origin
        .join("/healthz")
        .map_err(|_| anyhow::anyhow!("invalid enrollment health URL"))?;
    let body = http_get(health_url.as_str(), curl)
        .await
        .context("enrollment server health check failed")?;
    let health: ServerHealthV1 = serde_json::from_slice(&body)
        .context("enrollment server returned an invalid health response")?;
    validate_server_health(config, &health)?;
    match health.transport.as_deref() {
        Some("tailscale") if direct && health.origin.is_some() => Ok(true),
        Some("nats") | None if !direct => Ok(false),
        _ => bail!("enrollment server and requester use different approval transports"),
    }
}

fn validate_server_health(config: &HookConfigV1, health: &ServerHealthV1) -> Result<()> {
    if health.status != "ok" {
        bail!("enrollment server is not ready");
    }
    match (health.origin.as_deref(), health.rp_id.as_deref()) {
        (None, None) => Ok(()),
        (Some(origin), Some(rp_id)) if origin == config.origin && rp_id == config.rp_id => Ok(()),
        (Some(_), Some(_)) => {
            bail!("enrollment server WebAuthn configuration does not match the hook")
        }
        _ => bail!("enrollment server returned incomplete WebAuthn configuration"),
    }
}

/// The approval server as it is safe to print: host only, credentials gone.
/// Falls back to a description rather than an empty string so every message
/// built from it still reads as a sentence.
fn enrollment_transport_display(directory: &Path) -> String {
    transports_from(directory)
        .ok()
        .and_then(|transports| transports.remote)
        .map_or_else(
            || "the configured approval transport".to_owned(),
            |target| target.display(),
        )
}

/// Connect the way `check` and `authenticate` do: under a timeout. Enroll was
/// the one verb whose connect was unbounded, and because it prints nothing
/// until after the intent is published, a NATS host that blackholes instead
/// of refusing turned a misconfiguration into a silent hang that
/// `oshioki-laptop-setup` could only report as "enrollment produced no URL".
async fn enrollment_transport(
    directory: &Path,
    remote_display: &str,
) -> Result<Box<dyn HookTransport>> {
    match tokio::time::timeout(ENROLLMENT_TRANSPORT_TIMEOUT, transport_from(directory)).await {
        Err(_) => bail!(
            "enrollment could not connect to {} within {}s: start the NATS server, or fix NATS_URL in {}/config.env",
            remote_display,
            ENROLLMENT_TRANSPORT_TIMEOUT.as_secs(),
            directory.display()
        ),
        Ok(result) => result,
    }
}

// Browser approval profiles always require an operator at the terminal.
async fn cmd_enroll_at(
    directory: &Path,
    resume: Option<&str>,
    allow_localhost: bool,
    browser_only: bool,
) -> Result<()> {
    cmd_enroll(directory, resume, allow_localhost, browser_only, None).await
}

fn show_reported_kind(directory: &Path, device: &DevicePublicRecordV1) {
    println!(
        "Device kind: {} (reported by the device, not independently verified)",
        device.kind
    );
    if device.kind == DeviceKindV1::Software && registry::requires_hardware(directory) {
        eprintln!("Warning: {}", registry::SOFTWARE_EXCLUDED);
    }
}

fn validate_confirmation(expected: Option<&str>, terminal: bool, browser_only: bool) -> Result<()> {
    if expected.is_none() && !terminal {
        if browser_only {
            bail!("run approvals setup in a terminal to confirm the browser fingerprint");
        }
        bail!(
            "run enroll in a terminal or pass --expect-fingerprint with the full fingerprint from the device"
        );
    }
    if let Some(value) = expected
        && value != "-"
    {
        let fingerprint = match value.split_once(':') {
            Some(("secure-enclave" | "webauthn" | "software", fingerprint)) => fingerprint,
            Some(_) => bail!("unknown expected device kind"),
            None => value,
        };
        if oshioki_protocol::decode_base64url(fingerprint).map_or(true, |bytes| bytes.len() != 16) {
            bail!("--expect-fingerprint requires the full device fingerprint");
        }
    }
    Ok(())
}

fn confirm_enrollment(
    directory: &Path,
    state: &EnrollmentStateV1,
    device: &DevicePublicRecordV1,
    expected: Option<&str>,
    input: &mut impl io::BufRead,
) -> Result<()> {
    // Spend the invitation before prompting. Only one concurrent resume may proceed.
    let path = enrollment_path_at(directory, &state.enrollment_id)?;
    fs::remove_file(&path).context("consume enrollment invitation")?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    show_reported_kind(directory, device);
    io::stdout().flush()?;
    require_activation_time(state)?;
    let matches = match expected {
        Some("-") => {
            let mut line = String::new();
            input.read_line(&mut line)?;
            line.trim() == device.fingerprint
        }
        Some(value) => {
            value == device.fingerprint
                || value == format!("{}:{}", device.kind, device.fingerprint)
        }
        None => prompt_for_fingerprint(state, &device.fingerprint, input, &mut io::stderr())?,
    };
    if !matches {
        bail!("fingerprint confirmation failed or cancelled; start a new enrollment");
    }
    require_activation_time(state)?;
    println!("Fingerprint: {}", device.fingerprint);
    Ok(())
}

fn require_activation_time(state: &EnrollmentStateV1) -> Result<()> {
    if state.expires_at.saturating_sub(now()) <= ACTIVATION_TIMEOUT.as_secs().cast_signed() {
        bail!("too little time left to activate the device. Start a new enrollment");
    }
    Ok(())
}

fn prompt_for_fingerprint(
    state: &EnrollmentStateV1,
    fingerprint: &str,
    input: &mut impl io::BufRead,
    output: &mut impl io::Write,
) -> Result<bool> {
    // The operator must get these 72 bits from the trusted device.
    writeln!(
        output,
        "If the device shows no fingerprint, press Enter and update its server or agent."
    )?;
    writeln!(
        output,
        "If you trust the device and its reported kind matches, type the first 12 fingerprint characters from the device. Keep case. Enter cancels."
    )?;
    for attempt in 1..=3 {
        require_activation_time(state)?;
        write!(output, "Fingerprint ({attempt}/3): ")?;
        output.flush()?;
        let mut line = String::new();
        input.read_line(&mut line)?;
        line.retain(|c| !c.is_whitespace());
        if line.is_empty() {
            return Ok(false);
        }
        if line.as_str() == &fingerprint[..12] {
            return Ok(true);
        }
        writeln!(output, "Fingerprint did not match.")?;
    }
    Ok(false)
}

fn verify_submission(
    submission: &EnrollmentSubmissionV1,
    secret_bytes: &[u8; 32],
    config: &HookConfigV1,
) -> Result<DevicePublicRecordV1> {
    match submission {
        EnrollmentSubmissionV1::Webauthn(submission) => {
            verify_enrollment_v1(submission, secret_bytes, config).context("verify enrollment")
        }
        EnrollmentSubmissionV1::Software(submission) => {
            verify_software_native_enrollment_v1(submission, secret_bytes)
                .context("verify software native enrollment")
        }
        EnrollmentSubmissionV1::SecureEnclave(submission) => {
            verify_native_enrollment_v1(submission, secret_bytes)
                .context("verify native enrollment")
        }
    }
}

async fn cmd_enroll(
    directory: &Path,
    resume: Option<&str>,
    allow_localhost: bool,
    browser_only: bool,
    expected: Option<&str>,
) -> Result<()> {
    require_enroll_privileges(directory)?;
    validate_confirmation(expected, io::stdin().is_terminal(), browser_only)?;
    let config = load_hook_config_from(directory)?;
    let origin = enrollment_origin(&config, allow_localhost, browser_only)?;
    let direct = preflight_enrollment_server(&config, &origin, directory).await?;
    let state = if let Some(id) = resume {
        load_enrollment_state_at(directory, id)?
    } else {
        create_enrollment_state_at(directory)?
    };
    let state_path = enrollment_path_at(directory, &state.enrollment_id)?;
    prune_expired_enrollment_states_at(directory, &state.enrollment_id);
    if state.expires_at <= now() {
        remove_enrollment_state(&state_path);
        bail!("enrollment expired");
    }
    let secret_bytes: [u8; 32] = oshioki_protocol::decode_base64url(&state.secret)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid enrollment secret"))?;
    let remote_display = enrollment_transport_display(directory);
    let owner = registry::enrollment_owner(directory)?;
    let transport = enrollment_transport(directory, &remote_display).await?;
    let reply_subject = format!("oshioki.enrollment.submission.{}", state.enrollment_id);
    let activation_secret = (!direct).then(|| state.activation_secret.clone()).flatten();
    let activation_secret_hash = activation_secret
        .as_ref()
        .map(oshioki_protocol::OwnerSecret::sha256_hex);
    let intent = EnrollmentIntentV1 {
        owner_secret: Some(owner),
        activation_secret_hash,
        version: VERSION_V1,
        enrollment_id: state.enrollment_id.clone(),
        secret_hash: URL_SAFE_NO_PAD.encode(Sha256::digest(secret_bytes)),
        expires_at: state.expires_at,
        reply_subject,
    };
    let enrollment_url = format!(
        "{}/enroll/{}#{}",
        config.server_base_url, state.enrollment_id, state.secret
    );
    let remaining = u64::try_from(state.expires_at - now()).context("enrollment expiry")?;
    let submission_deadline = tokio::time::Instant::now()
        + Duration::from_secs(remaining.min(ENROLLMENT_TIMEOUT.as_secs()));
    // Deliver the intent first so the enrollment URL never outruns the row
    // the server builds from it: publish, confirm, then print, then wait.
    let reply_stream = match tokio::time::timeout(
        ENROLLMENT_TRANSPORT_TIMEOUT,
        transport.publish_enrollment_intent(&intent),
    )
    .await
    {
        Err(_) => bail!(
            "enrollment intent was not acknowledged by {} within {}s: the enrollment server may not be subscribed",
            remote_display,
            ENROLLMENT_TRANSPORT_TIMEOUT.as_secs()
        ),
        Ok(result) => result?,
    };
    if browser_only || direct {
        println!("Enrollment URL (expires in five minutes):\n  {enrollment_url}");
    } else {
        println!(
            "Enrollment URL (expires in five minutes):\n  {enrollment_url}\nNative agent:\n  oshioki-agent pair - --label my-device"
        );
    }
    let submission = transport
        .await_submission(&state.enrollment_id, reply_stream, submission_deadline)
        .await?;
    if (browser_only || direct) && !matches!(&submission, EnrollmentSubmissionV1::Webauthn(_)) {
        remove_enrollment_state(&state_path);
        bail!("this profile accepts browser authenticators only");
    }
    let device = verify_submission(&submission, &secret_bytes, &config)?;
    confirm_enrollment(
        directory,
        &state,
        &device,
        expected,
        &mut io::stdin().lock(),
    )?;
    enroll_device_with(directory, &device, direct, || {
        activate_device(
            transport.as_ref(),
            &state.enrollment_id,
            &device,
            activation_secret.clone(),
            &config,
            CurlConfig::for_directory(directory),
            direct,
        )
    })
    .await?;
    println!(
        "Device enrolled: {} ({})",
        device.fingerprint,
        escape_for_terminal(&device.label)
    );
    Ok(())
}

/// Publishes the activation, then reads the device back from the server until
/// the record it serves is the one that was just enrolled.
///
/// The read-back is the confirmation. A message on NATS would be cheaper, but
/// every consumer can publish on the device subjects, so the device being
/// enrolled could acknowledge its own activation; only the server's own HTTPS
/// answer says what the server actually stored. A server that predates this
/// device kind, or that cannot store the record at all, drops the activation
/// silently, and without this check both `enroll` and the agent would report
/// success.
async fn activate_device(
    transport: &dyn HookTransport,
    enrollment_id: &str,
    device: &DevicePublicRecordV1,
    activation_secret: Option<oshioki_protocol::OwnerSecret>,
    config: &HookConfigV1,
    curl: CurlConfig,
    direct: bool,
) -> Result<()> {
    let activation = ActivationV1 {
        version: VERSION_V1,
        enrollment_id: enrollment_id.to_owned(),
        device: device.clone(),
        activation_secret,
    };
    transport.publish_activation(&activation).await?;
    let url = format!(
        "{}/api/v1/devices/{}",
        config.server_base_url, device.fingerprint
    );
    let deadline = tokio::time::Instant::now() + ACTIVATION_TIMEOUT;
    let mut last_error;
    let mut label_hint = String::new();
    loop {
        match served_device(&url, curl).await {
            Ok(served) if served == *device && served.active => return Ok(()),
            // Require the complete activated record, including the token and counter.
            Ok(served) => {
                label_hint = pairing_label_hint(device, &served);
                last_error = "the server serves a different record".into();
            }
            Err(error) => {
                last_error = format!("{error:#}");
                // The server only activates against the stored submission,
                // which travels over NATS on its own subject; this restatement
                // may overtake it, and the first publish may have been lost.
                // Restating is safe — a stored activation is idempotent — so
                // a slow submission heals here instead of failing the enroll.
                transport.publish_activation(&activation).await?;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep_until(
            (tokio::time::Instant::now() + Duration::from_millis(500)).min(deadline),
        )
        .await;
    }
    if direct {
        bail!(
            "server confirmation for {} timed out ({}). Check the server connection and enroll a fresh browser credential",
            device.fingerprint,
            escape_for_terminal(&last_error)
        );
    }
    let recovery = if device.kind == DeviceKindV1::Webauthn {
        "If the record was revoked or belongs to another host, enroll a fresh browser credential."
    } else if label_hint.is_empty() {
        "If the identity cannot be reactivated, use oshioki-agent pair --force with a fresh enrollment URL. Replacing the agent identity requires re-pairing every host."
    } else {
        label_hint.as_str()
    };
    bail!(
        "device {} ({}) is pinned on this host and can approve sudo here, but the server did \
         not serve it within {} seconds ({}): the server state is unknown, not rejected. \
         Check it with `curl {}`. {recovery} If another enrollment is pending, wait up to \
         five minutes for it to expire before running `oshioki enroll` again.",
        device.fingerprint,
        device.kind,
        ACTIVATION_TIMEOUT.as_secs(),
        escape_for_terminal(&last_error),
        url
    )
}

fn pairing_label_hint(device: &DevicePublicRecordV1, served: &DevicePublicRecordV1) -> String {
    if served.fingerprint == device.fingerprint && served.label != device.label {
        format!(
            "The server label is {:?}. Pair again with that label using `--label`.",
            served.label
        )
    } else {
        String::new()
    }
}

async fn served_device(url: &str, curl: CurlConfig) -> Result<DevicePublicRecordV1> {
    let body = http_get(url, curl).await?;
    let served: DevicePublicRecordV1 =
        serde_json::from_slice(&body).context("decode device record")?;
    served.validate()?;
    Ok(served)
}

// Lifecycle operations hold only the independent management lock over network
// work. All waits are bounded; decisions can continue their short registry gate.
async fn enroll_device_with<F, Fut>(
    directory: &Path,
    device: &DevicePublicRecordV1,
    direct: bool,
    activate: F,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let _lifecycle = registry::LifecycleGuard::acquire(directory)?;
    if direct {
        // Direct routing validates every recipient. Never publish an unconfirmed
        // device to concurrent requests or let it strand the other browsers.
        registry::check_pin(directory, device)?;
        tokio::time::timeout(ENROLLMENT_TRANSPORT_TIMEOUT, activate())
            .await
            .context("direct activation timed out. The local approval list is unchanged")?
            .with_context(|| {
                format!(
                    "could not confirm {}. The local approval list is unchanged",
                    device.fingerprint
                )
            })?;
        return registry::pin(directory, device).with_context(|| {
            format!("server activated {} but this host could not save the pin. Check the registry before retrying", device.fingerprint)
        });
    }
    registry::pin(directory, device)?;
    tokio::time::timeout(ENROLLMENT_TRANSPORT_TIMEOUT, activate())
        .await
        .context("device pinned locally; remote activation confirmation timed out")?
}

#[derive(Debug)]
struct RevokeFailure {
    phase: &'static str,
    detail: anyhow::Error,
    readback: String,
}
impl fmt::Display for RevokeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:#}; {}", self.phase, self.detail, self.readback)
    }
}
impl StdError for RevokeFailure {}

fn revoke_failure(
    directory: &Path,
    fingerprint: &str,
    phase: &'static str,
    detail: anyhow::Error,
) -> anyhow::Error {
    // Readback is evidence of present state, never proof of a failed fsync's
    // durability. A cleanup rename may have completed despite the error.
    let readback = match registry::snapshot(directory) {
        Ok(state) => match state
            .registry
            .devices
            .iter()
            .find(|device| device.fingerprint == fingerprint)
        {
            Some(device) if device.active => "local readback: device active".into(),
            Some(_) => "local readback: device inactive".into(),
            None => "local readback: device absent".into(),
        },
        Err(error) => format!("local readback unavailable: {error:#}"),
    };
    anyhow::Error::new(RevokeFailure {
        phase,
        detail,
        readback,
    })
}

fn approval_plugin_configured(directory: &Path) -> bool {
    #[cfg(test)]
    let path = directory.join("sudo.conf");
    #[cfg(not(test))]
    let path = {
        let _ = directory;
        Path::new("/etc/sudo.conf")
    };
    match fs::read_to_string(path) {
        Ok(config) => config.lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("Plugin")
                && words.next() == Some("approval_exec")
                && words
                    .next()
                    .is_some_and(|path| Path::new(path).ends_with("oshioki.dylib"))
        }),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

// Called under the registry lock, before either the tombstone or the remote request.
fn check_revocation_path(
    directory: &Path,
    registry: &DeviceRegistryV1,
    fingerprint: &str,
) -> Result<()> {
    let mut remaining = registry
        .devices
        .iter()
        .filter(|d| d.active && d.fingerprint != fingerprint);
    if !registry
        .devices
        .iter()
        .any(|d| d.active && d.fingerprint == fingerprint)
        || remaining
            .clone()
            .any(oshioki_protocol::auth_v1::is_hardware_auth_device)
    {
        return Ok(());
    }
    let no_devices = remaining.next().is_none();
    let managed = registry::requires_hardware(directory);
    // Removing only the rule still leaves the plugin requiring approval after
    // sudo's password check. Disable both before revoking the last device.
    if cfg!(target_os = "macos")
        && (managed || (no_devices && approval_plugin_configured(directory)))
    {
        bail!(
            "revoking this device could lock you out of sudo. First run `sudo install-oshioki-hook --disable-prelaunch` to restore ordinary sudo, then run `sudo oshioki revoke {fingerprint}`. If the device is lost, let the approval request expire and enter your password. If your Mac doesn't ask for one, run both from a recovery root shell without sudo"
        );
    }
    #[cfg(target_os = "linux")]
    if managed || no_devices {
        eprintln!(
            "After this device is disabled, use your password for interactive sudo. No eligible device will remain."
        );
    }
    Ok(())
}

async fn revoke_with<F, Fut, W>(
    directory: &Path,
    fingerprint: &str,
    remote: F,
    mut write: W,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
    W: FnMut(&registry::Transaction<'_>, &registry::LocalRegistry) -> Result<()>,
{
    // Same shape as protocol fingerprints; do not permit subject/path injection.
    if oshioki_protocol::decode_base64url(fingerprint).map_or(true, |bytes| bytes.len() != 16) {
        bail!("invalid device fingerprint");
    }
    let _lifecycle = registry::LifecycleGuard::acquire(directory)?;
    let pending = (|| -> Result<_> {
        let transaction = registry::Transaction::acquire(directory)?;
        let mut state = transaction.load()?;
        check_revocation_path(directory, &state.registry, fingerprint)?;
        if let Some(device) = state
            .registry
            .devices
            .iter_mut()
            .find(|device| device.fingerprint == fingerprint)
        {
            let was_active = device.active;
            device.active = false;
            let tombstone = device.clone();
            if was_active {
                state.revocation_epoch = state
                    .revocation_epoch
                    .checked_add(1)
                    .context("local revocation epoch exhausted")?;
            }
            // Recommit a pending tombstone too: a prior rename may have failed fsync.
            write(&transaction, &state)?;
            Ok(Some((tombstone, state.revocation_epoch)))
        } else {
            // Retry after a cleanup rename whose directory fsync failed.
            Ok(None)
        }
    })()
    .map_err(|error| {
        revoke_failure(
            directory,
            fingerprint,
            "local disable not durably confirmed; remote revoke was not attempted",
            error,
        )
    })?;
    // Construct/connect the transport only after the durable inactive commit.
    tokio::time::timeout(ENROLLMENT_TRANSPORT_TIMEOUT + ACTIVATION_TIMEOUT, remote())
        .await
        .context("remote revocation confirmation timed out")
        .and_then(std::convert::identity)
        .map_err(|error| {
            revoke_failure(
                directory,
                fingerprint,
                if pending.is_some() {
                    "local device disabled; remote revoke pending"
                } else {
                    "local device absent; remote revoke pending"
                },
                error,
            )
        })?;
    (|| -> Result<()> {
        let transaction = registry::Transaction::acquire(directory)?;
        let mut state = transaction.load()?;
        if let Some((device, epoch)) = pending {
            if state.revocation_epoch != epoch
                || !state
                    .registry
                    .devices
                    .iter()
                    .any(|stored| stored == &device && !stored.active)
            {
                bail!("pending revocation identity changed before cleanup");
            }
            state
                .registry
                .devices
                .retain(|stored| stored.fingerprint != fingerprint);
            write(&transaction, &state)?;
        } else {
            // No cooperating lifecycle operation can pin between these phases.
            if state
                .registry
                .devices
                .iter()
                .any(|stored| stored.fingerprint == fingerprint)
            {
                bail!("device appeared during absent revocation retry");
            }
            fs::File::open(directory)?.sync_all()?;
        }
        Ok(())
    })()
    .map_err(|error| {
        revoke_failure(
            directory,
            fingerprint,
            "server acknowledged request; local cleanup not durably confirmed",
            error,
        )
    })
}

async fn cmd_revoke(fingerprint: &str) -> Result<()> {
    let directory = config_dir();
    revoke_with(
        &directory,
        fingerprint,
        || async {
            let transport = transport_from(&directory).await?;
            let owner = registry::owner_secret(&directory).unwrap_or_else(|_| {
                eprintln!(
                    "Could not read owner.json. Remote revocation may require the original file."
                );
                None
            });
            transport.revoke(fingerprint, owner).await
        },
        registry::persist,
    )
    .await?;
    println!("Device disabled on this host: {fingerprint}");
    report_revocation(
        fingerprint,
        server_device_active(&directory, fingerprint).await,
    )
}

fn report_revocation(fingerprint: &str, active: Option<bool>) -> Result<()> {
    if active == Some(false) {
        println!("No active server record.");
    }
    println!(
        "For a lost device, run `sudo oshioki revoke {fingerprint}` on every host that \
         enrolled or pinned it, even if the enrolling host or owner.json is gone."
    );
    match active {
        Some(true) => bail!(
            "Still active on the server. To disable server access, revoke on the enrolling host with its original owner.json."
        ),
        Some(false) => Ok(()),
        None => bail!("Could not verify server status. Check server connectivity and retry."),
    }
}

async fn server_device_active(directory: &Path, fingerprint: &str) -> Option<bool> {
    let config = load_hook_config_from(directory).ok()?;
    let url = format!("{}/api/v1/devices/{fingerprint}", config.server_base_url);
    // Keep the response body even for 404. A proxy may have answered.
    let output = curl_command(&url, CurlConfig::for_directory(directory))
        .args([
            "--no-fail",
            "--max-time",
            "3",
            "--max-filesize",
            "262144",
            "--write-out",
            "\n%{http_code}",
        ])
        .output()
        .await
        .ok()?;
    device_lookup_status(&output.stdout, fingerprint)
}

async fn cmd_pin(expected: &str) -> Result<()> {
    let directory = config_dir();
    let config = load_hook_config_from(&directory)?;
    let body = http_get(
        &format!("{}/api/v1/devices/{expected}", config.server_base_url),
        CurlConfig::for_directory(&directory),
    )
    .await?;
    let device: DevicePublicRecordV1 =
        serde_json::from_slice(&body).context("decode device record")?;
    device.validate()?;
    if device.fingerprint != expected {
        bail!("server device fingerprint mismatch");
    }
    pin_device_record(&directory, &device, &mut io::stdin().lock())
}

/// Pins a device record file exported for offline pairing. The record is
/// validated and pinning still needs the typed fingerprint confirmation,
/// but unlike `pin` there is no independent expected fingerprint to check
/// the record against: provenance is the file itself, so the confirmation
/// only proves the operator meant this record (and in `--local` setup it is
/// piped from the same export, making the step automatic).
fn cmd_pin_record(path: &Path) -> Result<()> {
    let raw = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let device: DevicePublicRecordV1 =
        serde_json::from_slice(&raw).context("decode device record")?;
    pin_device_record(&config_dir(), &device, &mut io::stdin().lock())
}

/// Shows a device record and pins it on typed fingerprint confirmation.
/// Shared by `pin` (record fetched from the server) and `pin-record`
/// (record carried over in a file): both write the same registry entry, so
/// a locally paired device approves exactly like an enrolled one.
fn pin_device_record(
    directory: &Path,
    device: &DevicePublicRecordV1,
    input: &mut impl io::BufRead,
) -> Result<()> {
    device.validate().context("device record")?;
    println!(
        "Fingerprint: {}\nLabel: {}\nCredential: {}",
        device.fingerprint,
        escape_for_terminal(&device.label),
        device.credential_id
    );
    show_reported_kind(directory, device);
    print!("Check the kind and type the full fingerprint from your trusted device to confirm: ");
    io::stdout().flush()?;
    let mut confirmation = String::new();
    input.read_line(&mut confirmation)?;
    if confirmation.trim() != device.fingerprint {
        bail!("fingerprint confirmation mismatch");
    }
    let _lifecycle = registry::LifecycleGuard::acquire(directory)?;
    registry::pin(directory, device)?;
    println!("Device pinned: {}", device.fingerprint);
    Ok(())
}

/// Where PAM service files live. Fixed, never configurable: this is a
/// report about the host's real sudo stack, and a redirectable path would
/// make it a report about nothing.
const PAM_D_DIR: &str = "/etc/pam.d";
const SUDO_CONF_PATH: &str = "/etc/sudo.conf";
/// The marker comment `scripts/install-oshioki-hook` writes around its owned
/// PAM entry. Kept identical to `PAM_BEGIN_MARK` there.
const PAM_BEGIN_MARK: &str = "# BEGIN oshioki pam";
#[cfg(target_os = "macos")]
const PAM_MODULE_FILE: &str = "liboshioki_pam.dylib";
#[cfg(not(target_os = "macos"))]
const PAM_MODULE_FILE: &str = "liboshioki_pam.so";

/// PAM service files the installer is allowed to own, in report order.
#[cfg(target_os = "macos")]
const PAM_SERVICES: [&str; 1] = ["sudo_local"];
#[cfg(not(target_os = "macos"))]
const PAM_SERVICES: [&str; 2] = ["sudo", "sudo-i"];

/// Directories the module may have been installed into. The installer
/// discovers exactly one of these from the packaging database; status only
/// needs to find the file, so it checks all of them and reports the first
/// hit.
///
/// The multiarch directories are enumerated, not derived. `std::env::consts::ARCH`
/// is the Rust architecture name, which is not the Debian multiarch triplet
/// component on every port (`powerpc64le` vs `powerpc64le-linux-gnu`,
/// `arm` vs `arm-linux-gnueabihf`, …), so deriving the path would silently
/// report "no module" on exactly the ports where it was hardest to install.
/// Listing `/usr/lib/*/security` and `/lib/*/security` finds it whatever the
/// triplet is called.
fn pam_module_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![PathBuf::from("/usr/local/lib/pam")]
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut candidates = vec![
            PathBuf::from("/usr/lib/security"),
            PathBuf::from("/lib/security"),
        ];
        for parent in ["/usr/lib", "/lib"] {
            let Ok(entries) = fs::read_dir(parent) else {
                continue;
            };
            for entry in entries.flatten() {
                let security = entry.path().join("security");
                if security.is_dir() {
                    candidates.push(security);
                }
            }
        }
        candidates
    }
}

/// Read a file for the status report, distinguishing "this file says no"
/// from "this process was not allowed to look".
///
/// `oshioki status` runs unprivileged as often as not, and `/etc/pam.d` or
/// `/etc/sudo.conf` can be unreadable. Treating that as absence would print
/// `sudo authentication: none` on a host that is in fact fully configured —
/// the most misleading answer available.
enum Readable {
    Text(String),
    Denied,
    Absent,
}

fn read_for_status(path: &Path) -> Readable {
    match fs::read_to_string(path) {
        Ok(text) => Readable::Text(text),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Readable::Denied,
        Err(_) => Readable::Absent,
    }
}

/// One line describing how sudo currently authenticates on this host.
///
/// Derived from the filesystem, not from any state this tool writes: which
/// `/etc/pam.d` services carry the installer's marker, whether the module
/// file is actually present, and whether the legacy `approval_exec` plugin is
/// still configured in `sudo.conf`. Contextual PAM is reported only when both
/// an owned PAM entry and the module file exist — a marker with no module is
/// the `module_unknown=ignore` degraded state and must not read as enabled.
fn describe_sudo_authentication(pam_d: &Path, sudo_conf: &Path, module_dirs: &[PathBuf]) -> String {
    let mut services: Vec<&str> = Vec::new();
    let mut denied: Vec<String> = Vec::new();
    for service in PAM_SERVICES {
        match read_for_status(&pam_d.join(service)) {
            Readable::Text(text) => {
                if text.lines().any(|line| line.trim_end() == PAM_BEGIN_MARK) {
                    services.push(service);
                }
            }
            Readable::Denied => denied.push(pam_d.join(service).display().to_string()),
            Readable::Absent => {}
        }
    }
    let module = module_dirs
        .iter()
        .map(|directory| directory.join(PAM_MODULE_FILE))
        .find(|candidate| candidate.is_file());
    let legacy = match read_for_status(sudo_conf) {
        Readable::Text(text) => text
            .lines()
            .any(|line| line.trim_start().starts_with("Plugin approval_exec ")),
        Readable::Denied => {
            denied.push(sudo_conf.display().to_string());
            false
        }
        Readable::Absent => false,
    };

    // A file we could not read could have said anything. Only claim "none"
    // when every input was actually inspected.
    if services.is_empty() && !legacy && !denied.is_empty() {
        return format!("unknown (cannot read {})", denied.join(", "));
    }

    match (services.is_empty(), module) {
        (false, Some(path)) => format!(
            "contextual PAM (module {}; services {})",
            path.display(),
            services.join(", ")
        ),
        (false, None) => format!(
            "contextual PAM entry present in {} but the module file is missing (sudo falls back to a password)",
            services.join(", ")
        ),
        (true, _) if legacy => "legacy approval plugin".to_owned(),
        (true, Some(path)) => format!(
            "none (module staged at {} but no PAM service references it)",
            path.display()
        ),
        (true, None) => "none".to_owned(),
    }
}

fn cmd_status() -> Result<()> {
    println!(
        "sudo authentication: {}",
        describe_sudo_authentication(
            Path::new(PAM_D_DIR),
            Path::new(SUDO_CONF_PATH),
            &pam_module_candidates(),
        )
    );
    let registry = load_registry()?;
    println!("Enrolled devices ({}):", registry.devices.len());
    println!("Device kinds are reported by the device and are not independently verified.");
    for device in registry.devices {
        println!(
            "  {}  {}  reported-kind={}  active={}",
            device.fingerprint,
            escape_for_terminal(&device.label),
            device.kind,
            device.active
        );
    }
    Ok(())
}

async fn cmd_test() -> Result<()> {
    execute_request(build_synthetic_request(), APPROVAL_TIMEOUT).await
}

async fn cmd_watch() -> Result<()> {
    let config = load_hook_config()?;
    let transport = transport_from(&config_dir()).await?;
    let mut subscription = transport.watch_requests().await?;
    while let Some(message) = subscription.next().await {
        let envelope: RequestEnvelopeV1 = match serde_json::from_slice(&message.payload) {
            Ok(value) => value,
            Err(error) => {
                warn!(%error, "ignoring malformed request");
                continue;
            }
        };
        envelope.validate()?;
        let url = approval_url(&config.server_base_url, &envelope.request_id);
        let opener = std::env::var("OSHIOKI_OPENER").unwrap_or_else(|_| "/usr/bin/open".into());
        let status = opener_command(&opener, &url)
            .status()
            .context("launch approval URL")?;
        if !status.success() {
            warn!(%status, "approval URL opener failed");
        }
    }
    bail!("request subscription closed")
}

fn opener_command(opener: &str, url: &str) -> Command {
    let mut command = Command::new(opener);
    command.arg(url);
    command
}

#[cfg(target_os = "linux")]
fn default_groups(user: &nix::unistd::User) -> Option<Vec<u32>> {
    let name = std::ffi::CString::new(user.name.as_str()).ok()?;
    let groups = nix::unistd::getgrouplist(&name, user.gid).ok()?;
    Some(groups.iter().map(|gid| gid.as_raw()).collect())
}

#[cfg(not(target_os = "linux"))]
fn default_groups(user: &nix::unistd::User) -> Option<Vec<u32>> {
    // nix does not expose getgrouplist on Darwin. Ask for a numeric account
    // in a fixed environment, never for the hook process's own groups.
    let output = Command::new("/usr/bin/id")
        .env_clear()
        .args(["-G", &user.uid.as_raw().to_string()])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .split_whitespace()
        .map(|gid| gid.parse().ok())
        .collect()
}

/// Only omit the groups we can prove are the target's defaults. A slow
/// directory service must not hold up sudo or erase supplied credentials.
fn omit_default_groups(uid: u32, context: &mut ExecutionContext) {
    if context.runas_gid.is_none() && context.runas_groups.is_none() {
        return;
    }
    let need_groups = context.runas_groups.is_some();
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new().spawn(move || {
        if let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) {
            let groups = if need_groups {
                default_groups(&user)
            } else {
                None
            };
            let _ = tx.send((user.gid.as_raw(), groups));
        }
    });
    let Ok((primary, defaults)) = rx.recv_timeout(NAME_LOOKUP_BUDGET) else {
        return;
    };
    if context.runas_gid == Some(primary) {
        context.runas_gid = None;
    }
    if let (Some(groups), Some(defaults)) = (&context.runas_groups, defaults)
        && same_group_membership(groups, &defaults)
    {
        context.runas_groups = None;
    }
}

fn same_group_membership(actual: &[u32], defaults: &[u32]) -> bool {
    use std::collections::BTreeSet;
    actual.iter().collect::<BTreeSet<_>>() == defaults.iter().collect()
}

fn working_folders(values: &[(String, String)], jailed: bool) -> (&str, Option<&str>) {
    let mut fields = values.iter();
    let first = fields.find_map(|(key, value)| {
        (key == "info.cwd" && !value.is_empty()).then_some(value.as_str())
    });
    let mut caller = values.iter().find_map(|(key, value)| {
        (key == "caller.cwd" && !value.is_empty()).then_some(value.as_str())
    });
    let mut execution = first;
    if caller.is_none() && !values.iter().any(|(key, _)| key == "caller.uid") {
        // v0.6.0 wrote policy fields before caller fields under the same
        // prefix. A later policy key identifies a lone cwd as policy too.
        caller = fields.clone().rev().find_map(|(key, value)| {
            (key == "info.cwd" && !value.is_empty()).then_some(value.as_str())
        });
        if jailed
            && caller.is_none()
            && !fields.any(|(key, _)| {
                matches!(
                    key.as_str(),
                    "info.chroot" | "info.command" | "info.runas_uid" | "info.cwd_optional"
                )
            })
        {
            caller = execution.take();
        }
    }
    // getcwd can fail for a deleted directory. Absolute cwd paths cannot
    // be confused with this label on a previous reader.
    let cwd = if jailed {
        execution.unwrap_or("/")
    } else {
        execution
            .or(caller)
            .unwrap_or("[working folder unavailable]")
    };
    (cwd, caller.filter(|dir| jailed || *dir != cwd))
}

fn execution_context<'a>(
    values: &[(String, String)],
    command: &str,
    argv: &[String],
    get: impl Fn(&str) -> Option<&'a str>,
) -> Result<(u32, String, Option<ExecutionContext>)> {
    let id = |key: &str| {
        get(key)
            .map(str::parse::<u32>)
            .transpose()
            .map_err(|_| approval_unavailable(format!("invalid sudo {key}")))
    };
    let flag = |key: &str| match get(key) {
        None | Some("false" | "no" | "0" | "off") => Ok(false),
        Some("true" | "yes" | "1" | "on" | "") => Ok(true),
        _ => Err(approval_unavailable(format!("invalid sudo {key}"))),
    };
    let (cwd, caller_cwd) = working_folders(values, get("info.chroot").is_some());
    let uid = id("info.runas_uid")?
        .ok_or_else(|| approval_unavailable("sudo did not supply a target UID"))?;
    let gid = id("info.runas_gid")?;
    let preserve_groups = flag("info.preserve_groups")?;
    let runas_groups = match get("info.runas_groups").filter(|_| !preserve_groups) {
        None => None,
        Some("") => Some(Vec::new()),
        Some(list) => Some(
            list.split(',')
                .map(str::parse)
                .collect::<Result<Vec<u32>, _>>()
                .map_err(|_| approval_unavailable("invalid sudo supplementary groups"))?,
        ),
    };
    let edit = if flag("info.sudoedit")? {
        let nfiles = get("info.sudoedit_nfiles")
            .ok_or_else(|| approval_unavailable("sudo did not supply sudoedit_nfiles"))?
            .parse::<usize>()
            .map_err(|_| approval_unavailable("invalid sudo info.sudoedit_nfiles"))?;
        if nfiles == 0 {
            return Err(approval_unavailable("invalid sudo info.sudoedit_nfiles"));
        }
        let min_argv = nfiles
            .checked_add(2)
            .ok_or_else(|| approval_unavailable("invalid sudo info.sudoedit_nfiles"))?;
        if argv.len() < min_argv {
            return Err(approval_unavailable("malformed sudoedit argv"));
        }
        let sep_idx = argv.len() - nfiles - 1;
        if argv[sep_idx] != "--" {
            return Err(approval_unavailable("sudoedit argv missing -- separator"));
        }
        let editor_argv = argv[..sep_idx].to_vec();
        let files = argv[sep_idx + 1..].to_vec();
        if command.is_empty()
            || command.contains(['\0', '\r', '\n'])
            || editor_argv
                .iter()
                .chain(&files)
                .any(|entry| entry.is_empty() || entry.contains(['\0', '\r', '\n']))
        {
            return Err(approval_unavailable("malformed sudoedit context"));
        }
        let follow_symlinks = flag("info.sudoedit_follow")?;
        Some(EditContext {
            files,
            editor_argv,
            follow_symlinks,
        })
    } else {
        None
    };
    let mut context = ExecutionContext {
        caller_cwd: caller_cwd.map(str::to_owned),
        cwd_optional: flag("info.cwd_optional")?,
        runas_euid: id("info.runas_euid")?.filter(|effective| *effective != uid),
        runas_gid: gid,
        runas_egid: id("info.runas_egid")?.filter(|effective| Some(*effective) != gid),
        runas_groups,
        preserve_groups,
        chroot: get("info.chroot").map(str::to_owned),
        selinux_role: get("info.selinux_role").map(str::to_owned),
        selinux_type: get("info.selinux_type").map(str::to_owned),
        apparmor_profile: get("info.apparmor_profile").map(str::to_owned),
        edit,
    };
    // With separate real and effective users, neither one's groups are
    // implicit to the reviewer. Keep the complete supplied group context.
    if context.runas_euid.is_none() {
        omit_default_groups(uid, &mut context);
    }
    let execution = (context != ExecutionContext::default()).then_some(context);
    Ok((uid, cwd.to_owned(), execution))
}

fn build_request(values: &[(String, String)]) -> Result<RequestV1> {
    let issued_at = now();
    let mut nonce = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let last_value = |key: &str| {
        values
            .iter()
            .rev()
            .find_map(|(candidate, value)| (candidate == key).then_some(value.as_str()))
    };
    // A current plugin emits this marker and the exact environment count.
    // Requiring it prevents a new hook from silently accepting the partial
    // environment produced by an older plugin. This is private framing.
    if last_value("meta.env_complete") != Some("1") {
        bail!("plugin payload does not attest to a complete environment");
    }
    let protocol_version = last_value("meta.protocol_version")
        .and_then(|value| value.parse::<u8>().ok())
        .context("missing or invalid plugin/hook protocol version")?;
    if protocol_version != PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION {
        bail!("unsupported plugin/hook protocol version: {protocol_version}");
    }
    let expected_env_count = last_value("meta.env_count")
        .and_then(|value| value.parse::<usize>().ok())
        .context("missing or invalid environment count")?;
    let command = last_value("info.command")
        .map(str::to_owned)
        .context("missing info.command")?;
    let argv: Vec<String> = values
        .iter()
        .filter_map(|(key, _)| key.strip_prefix("argv.")?.parse::<u32>().ok())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(|index| last_value(&format!("argv.{index}")).map(str::to_owned))
        .collect();
    // Preserve every environment entry in the order supplied by sudo,
    // including duplicate names. Ordering and duplicates are execution input;
    // a map or a finite allowlist here would make distinct sudo requests share
    // one approval.
    let env: Vec<EnvEntryV1> = values
        .iter()
        .filter_map(|(key, value)| {
            Some(EnvEntryV1 {
                name: key.strip_prefix("env.")?.to_owned(),
                value: value.clone(),
            })
        })
        .collect();
    if env.len() != expected_env_count {
        bail!(
            "environment count mismatch: payload says {expected_env_count}, received {}",
            env.len()
        );
    }
    let (runas_uid, cwd, execution) = execution_context(values, &command, &argv, last_value)?;
    let caller = |key: &str| {
        if last_value("caller.uid").is_some() {
            last_value(&format!("caller.{key}"))
        } else {
            last_value(&format!("info.{key}"))
        }
    };
    let request = RequestV1 {
        version: ExecutionContext::request_version(execution.as_ref()),
        request_id: Uuid::new_v4().to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        host: hostname(),
        user: caller("user").unwrap_or("unknown").to_owned(),
        uid: caller("uid")
            .and_then(|value| value.parse().ok())
            .unwrap_or(u32::MAX),
        runas_uid,
        execution,
        cwd,
        tty: caller("tty")
            .map(str::to_owned)
            .filter(|value| !value.is_empty()),
        command,
        argv,
        pid_chain: pid_chain(),
        session: session_label(values),
        reason: reason_label(values),
        origin: origin_locator(values),
        supports_filter_deny: true,
        env,
        issued_at,
        expires_at: issued_at + 90,
    };
    request
        .validate()
        .map_err(|error| host_fault("build the approval request", &error.into()))?;
    Ok(request)
}

/// Resolves the caller's session label from the bound request values.
///
/// The one supported mechanism: an `OSHIOKI_SESSION` entry from the
/// invoking user's original environment, bound by the plugin under the
/// `session.` prefix (distinct from `env.*`, which is the post-`env_reset`
/// environment the command actually executes with — see `gather_context`
/// in `plugin/src/lib.rs`). Documented in `docs/configuration.md`, along
/// with recipes for setting it from a coding agent, tmux, or an ssh client.
///
/// `None` when absent, empty, or invalid; the agent's own fallbacks
/// (`pid_chain`, then tty) apply in that case — see `session_name_for` in
/// `agent/src/main.rs`.
///
/// The label is bounded and trimmed to satisfy `RequestV1::validate`; an
/// overlong or empty result after trimming is treated as no match.
fn session_label(values: &[(String, String)]) -> Option<String> {
    let last_value = |key: &str| {
        values
            .iter()
            .rev()
            .find_map(|(candidate, value)| (candidate == key).then_some(value.as_str()))
    };
    last_value("session.OSHIOKI_SESSION").and_then(normalize_session_label)
}

fn reason_label(values: &[(String, String)]) -> Option<String> {
    values
        .iter()
        .rev()
        .find_map(|(candidate, value)| {
            (candidate == "session.OSHIOKI_REASON").then_some(value.as_str())
        })
        .and_then(normalize_reason)
}

fn origin_locator(values: &[(String, String)]) -> Option<OriginRefV1> {
    let last_value = |key: &str| {
        values
            .iter()
            .rev()
            .find_map(|(candidate, value)| (candidate == key).then_some(value.as_str()))
    };
    let kind = last_value("session.OSHIOKI_ORIGIN_KIND")?;
    let target = last_value("session.OSHIOKI_ORIGIN_TARGET")?;
    let origin = OriginRefV1 {
        kind: kind.to_owned(),
        target: target.to_owned(),
    };
    origin.validate().ok()?;
    Some(origin)
}

/// Bounds and trims a candidate session label to the limits
/// `RequestV1::validate` enforces: at most 64 characters, no control
/// characters, non-empty after trimming. Returns `None` rather than a
/// truncated value, since a clipped label could misrepresent the session.
fn normalize_session_label(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn build_synthetic_request() -> RequestV1 {
    let issued_at = now();
    let mut nonce = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    RequestV1 {
        version: VERSION_V1,
        request_id: Uuid::new_v4().to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        host: hostname(),
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
        uid: nix::unistd::getuid().as_raw(),
        runas_uid: 0,
        execution: None,
        cwd: std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .display()
            .to_string(),
        tty: std::env::var("SSH_TTY").ok(),
        command: "/usr/bin/true".into(),
        argv: vec!["/usr/bin/true".into()],
        pid_chain: pid_chain(),
        env: vec![],
        session: None,
        reason: None,
        origin: None,
        supports_filter_deny: true,
        issued_at,
        expires_at: issued_at + 90,
    }
}

#[cfg(test)]
fn seal_request(
    request: &RequestV1,
    raw: &[u8],
    devices: &[DevicePublicRecordV1],
) -> Result<RequestEnvelopeV1> {
    seal_request_with_filter_keys(request, raw, devices).map(|(envelope, _)| envelope)
}

fn seal_request_with_filter_keys(
    request: &RequestV1,
    raw: &[u8],
    devices: &[DevicePublicRecordV1],
) -> Result<(RequestEnvelopeV1, HashMap<String, FilterDenyKey>)> {
    if devices.len() > oshioki_protocol::v1::MAX_DEVICES {
        bail!("more than eight active devices");
    }
    let mut sealed = Vec::with_capacity(devices.len());
    let mut filter_keys = HashMap::with_capacity(devices.len());
    for device in devices {
        let (body, key) = seal_v1_with_filter_key(raw, device)?;
        filter_keys.insert(device.fingerprint.clone(), key);
        sealed.push(body);
    }
    let envelope = RequestEnvelopeV1 {
        version: VERSION_V1,
        request_id: request.request_id.clone(),
        host: request.host.clone(),
        user: request.user.clone(),
        issued_at: request.issued_at,
        expires_at: request.expires_at,
        sealed,
    };
    envelope.validate()?;
    Ok((envelope, filter_keys))
}

fn parse_sudo_stdin() -> Result<Vec<(String, String)>> {
    let mut values = Vec::new();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (key, value) = line
            .split_once('=')
            .context("malformed plugin payload line")?;
        values.push((key.to_owned(), value.to_owned()));
    }
    if values.is_empty() {
        bail!("stdin empty; expected sudo plugin payload");
    }
    Ok(values)
}

/// The operator's config directory for the non-sudo verbs; `OSHIOKI_CONFIG_DIR`
/// selects a user-owned development configuration. The sudo verbs serve an
/// untrusted caller and always get the system directory.
fn config_dir() -> PathBuf {
    if sudo_lane::active() {
        return PathBuf::from(DEFAULT_CONFIG_DIR);
    }
    std::env::var_os("OSHIOKI_CONFIG_DIR")
        .map_or_else(|| PathBuf::from(DEFAULT_CONFIG_DIR), PathBuf::from)
}
fn check_config_dir() -> &'static Path {
    Path::new(DEFAULT_CONFIG_DIR)
}
fn load_hook_config() -> Result<HookConfigV1> {
    load_hook_config_from(&config_dir())
}
fn load_hook_config_from(directory: &Path) -> Result<HookConfigV1> {
    let config: HookConfigV1 = read_json(&directory.join("hook.json"))?;
    config.validate()?;
    Ok(config)
}
fn load_registry() -> Result<DeviceRegistryV1> {
    load_registry_from(&config_dir())
}
fn load_registry_from(directory: &Path) -> Result<DeviceRegistryV1> {
    Ok(registry::snapshot(directory)?.registry)
}
#[cfg(test)]
fn write_registry_to(directory: &Path, registry: &DeviceRegistryV1) -> Result<()> {
    // Fixture writer only. Production mutations always load inside a transaction.
    registry.validate()?;
    atomic_write_json(&directory.join("devices.json"), registry, 0o600)
}

fn create_enrollment_state_at(directory: &Path) -> Result<EnrollmentStateV1> {
    let mut secret = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut secret);
    let state = EnrollmentStateV1 {
        version: VERSION_V1,
        enrollment_id: Uuid::new_v4().to_string(),
        secret: URL_SAFE_NO_PAD.encode(secret),
        expires_at: now() + 300,
        activation_secret: Some(oshioki_protocol::OwnerSecret::generate()),
    };
    atomic_write_json(
        &enrollment_path_at(directory, &state.enrollment_id)?,
        &state,
        0o600,
    )?;
    Ok(state)
}
fn load_enrollment_state_at(directory: &Path, id: &str) -> Result<EnrollmentStateV1> {
    let state: EnrollmentStateV1 = read_json(&enrollment_path_at(directory, id)?)?;
    if state.version != VERSION_V1 || state.enrollment_id != id {
        bail!("invalid enrollment state");
    }
    Ok(state)
}
fn enrollment_path_at(directory: &Path, id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!("invalid enrollment id");
    }
    Ok(directory.join("enrollments").join(format!("{id}.json")))
}

fn remove_enrollment_state(path: &Path) {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            warn!(path=%path.display(), %error, "failed to remove enrollment state");
        }
        _ => {}
    }
}

fn prune_expired_enrollment_states_at(config_directory: &Path, current_id: &str) {
    let directory = config_directory.join("enrollments");
    let Ok(entries) = fs::read_dir(&directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(state) = read_json::<EnrollmentStateV1>(&path) else {
            continue;
        };
        if state.enrollment_id != current_id && state.expires_at <= now() {
            remove_enrollment_state(&path);
        }
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtomicWriteStage {
    BeforeRename,
    AfterRename,
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T, mode: u32) -> Result<()> {
    atomic_write_json_with(path, value, mode, |_| Ok(()))
}

fn atomic_write_json_with<T: Serialize>(
    path: &Path,
    value: &T,
    mode: u32,
    stage: impl Fn(AtomicWriteStage) -> Result<()>,
) -> Result<()> {
    let parent = path.parent().context("state file has no parent")?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .context("invalid state filename")?,
        Uuid::new_v4()
    ));
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true).mode(mode);
        let mut file = options.open(&temporary)?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        stage(AtomicWriteStage::BeforeRename).context("atomic state write failed before rename")?;
        fs::rename(&temporary, path).context("atomic state rename failed")?;
        stage(AtomicWriteStage::AfterRename)
            .context("atomic state write failed after rename; durability unconfirmed")?;
        fs::File::open(parent)?
            .sync_all()
            .context("atomic state directory fsync failed after rename; durability unconfirmed")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Reads the selected transport name from `config.env`, failing closed on an
/// unknown value. Absent or empty means `nats`. The flag
/// comes from `config.env` rather than the process environment: sudo scrubs
/// the environment, so this file is the hook's only channel.
fn selected_transport(env: &HashMap<String, String>) -> Result<&'static str> {
    match env.get("OSHIOKI_TRANSPORT").map(String::as_str) {
        None | Some("" | "nats") => Ok("nats"),
        Some("tailscale") => {
            if ["NATS_URL", "NATS_USER", "NATS_PASS"]
                .iter()
                .any(|key| env.get(*key).is_some_and(|s| !s.is_empty()))
            {
                bail!("choose one remote transport, Tailscale or NATS");
            }
            Ok("tailscale")
        }
        Some(other) => bail!("unsupported transport: {other}"),
    }
}

/// Read transport selection only from the protected configuration file.
async fn transport_from(directory: &Path) -> Result<Box<dyn HookTransport>> {
    let env = read_env_file(&directory.join("config.env"))?;
    if selected_transport(&env)? == "tailscale" {
        let config = load_hook_config_from(directory)?;
        let scope = match env.get("OSHIOKI_TAILSCALE_SCOPE").map(String::as_str) {
            None | Some("sudo") => Scope::Sudo,
            Some("tools") => Scope::Tools,
            Some(_) => bail!("unknown Tailscale approval scope"),
        };
        let owner =
            registry::owner_secret(directory)?.context("missing Tailscale enrollment owner")?;
        return Ok(Box::new(TailscaleTransport::new(
            &config.origin,
            owner,
            scope,
        )?));
    }
    Ok(Box::new(NatsTransport::from_config_dir(directory).await?))
}
fn read_env_file(path: &Path) -> Result<HashMap<String, String>> {
    // The path rides along: this read opens every hook invocation, and a
    // half-installed host should learn which file is missing, not just
    // that something is.
    let content = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect())
}

/// Whose curl configuration a request may honour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CurlConfig {
    /// The system configuration, and every request made by a sudo verb:
    /// curl reads no `.curlrc`, which could otherwise redirect, disable TLS
    /// checks, or write the response to an arbitrary path as root.
    System,
    /// A user-owned development configuration chosen with
    /// `OSHIOKI_CONFIG_DIR` for a non-sudo verb. It keeps the caller's curl
    /// config; the local E2E harness uses `CURL_HOME` to resolve its
    /// throwaway test hostname.
    Caller,
}

impl CurlConfig {
    fn for_directory(directory: &Path) -> Self {
        Self::resolve(directory, sudo_lane::active())
    }

    fn resolve(directory: &Path, sudo_lane: bool) -> Self {
        if sudo_lane || directory == Path::new(DEFAULT_CONFIG_DIR) {
            Self::System
        } else {
            Self::Caller
        }
    }
}

fn curl_command(url: &str, curl: CurlConfig) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("/usr/bin/curl");
    // `-q` is only honoured as the first argument.
    if curl == CurlConfig::System {
        command.arg("-q");
    }
    command.args([
        "--fail",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--max-time",
        "15",
        url,
    ]);
    command
}

async fn http_get(url: &str, curl: CurlConfig) -> Result<Vec<u8>> {
    let output = curl_command(url, curl).output().await?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        bail!("device lookup failed: {}", detail.trim());
    }
    if output.stdout.len() > 256 * 1024 {
        bail!("device response too large");
    }
    Ok(output.stdout)
}
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
fn hostname() -> String {
    Command::new("/usr/bin/uname")
        .arg("-n")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

fn pid_chain() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        pid_chain_linux()
    }
    #[cfg(target_os = "macos")]
    {
        pid_chain_darwin()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}
#[cfg(target_os = "linux")]
fn pid_chain_linux() -> Vec<String> {
    let mut chain = Vec::new();
    let mut pid = std::process::id();
    for _ in 0..5 {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            break;
        };
        let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
            break;
        };
        let fields = stat[close + 1..].split_whitespace().collect::<Vec<_>>();
        chain.push(format!("{pid}:{}", &stat[open + 1..close]));
        let Some(parent) = fields.get(1).and_then(|value| value.parse::<u32>().ok()) else {
            break;
        };
        if parent <= 1 {
            break;
        }
        pid = parent;
    }
    chain
}
#[cfg(target_os = "macos")]
fn pid_chain_darwin() -> Vec<String> {
    let mut chain = Vec::new();
    let mut pid = std::process::id();
    for _ in 0..5 {
        let Ok(output) = Command::new("/bin/ps")
            .args(["-o", "ppid=,comm=", "-p", &pid.to_string()])
            .output()
        else {
            break;
        };
        if !output.status.success() {
            break;
        }
        let value = String::from_utf8_lossy(&output.stdout);
        let mut fields = value.split_whitespace();
        let Some(parent) = fields.next().and_then(|value| value.parse::<u32>().ok()) else {
            break;
        };
        let Some(command) = fields.next() else { break };
        chain.push(format!("{pid}:{command}"));
        if parent <= 1 {
            break;
        }
        pid = parent;
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn curl_argv(url: &str, curl: CurlConfig) -> Vec<String> {
        curl_command(url, curl)
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn system_curl_ignores_curl_config_files_and_caller_lane_keeps_them() {
        let url = "https://sudo.test/api/v1/requests/x/verdict";
        let system = curl_argv(url, CurlConfig::System);
        // `-q` only takes effect as the very first argument.
        assert_eq!(system.first().map(String::as_str), Some("-q"));
        assert_eq!(system.last().map(String::as_str), Some(url));
        assert!(!curl_argv(url, CurlConfig::Caller).contains(&"-q".to_owned()));
        assert_eq!(
            CurlConfig::resolve(Path::new(DEFAULT_CONFIG_DIR), false),
            CurlConfig::System
        );
        assert_eq!(
            CurlConfig::resolve(Path::new("/home/dev/oshioki"), false),
            CurlConfig::Caller
        );
        assert_eq!(
            CurlConfig::resolve(Path::new("/home/dev/oshioki"), true),
            CurlConfig::System
        );
    }

    /// The root sudo verbs must not let a caller-exported
    /// `OSHIOKI_CONFIG_DIR` pick a non-system config, nor a `CURL_HOME` /
    /// `HOME` `.curlrc` reach the denial-confirmation GET. Run in a child
    /// process so the lane flag and environment stay out of other tests.
    #[test]
    fn sudo_lane_curl_ignores_caller_config_dir_and_curl_home() {
        let executable = std::env::current_exe().unwrap();
        let output = std::process::Command::new(executable)
            .args([
                "--exact",
                "tests::sudo_lane_curl_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("OSHIOKI_SUDO_LANE_TEST_CHILD", "1")
            .env("OSHIOKI_CONFIG_DIR", "/tmp/oshioki-attacker")
            .env("CURL_HOME", "/tmp/oshioki-attacker")
            .env("HOME", "/tmp/oshioki-attacker")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("SUDO-LANE-CURL-OK"), "{stdout}");
    }

    #[test]
    fn sudo_lane_curl_child() {
        if std::env::var_os("OSHIOKI_SUDO_LANE_TEST_CHILD").is_none() {
            return;
        }
        assert_eq!(
            std::env::var_os("OSHIOKI_CONFIG_DIR").as_deref(),
            Some(std::ffi::OsStr::new("/tmp/oshioki-attacker"))
        );
        assert!(std::env::var_os("CURL_HOME").is_some());
        sudo_lane::activate();
        assert_eq!(config_dir(), Path::new(DEFAULT_CONFIG_DIR));
        let curl = CurlConfig::for_directory(&config_dir());
        assert_eq!(curl, CurlConfig::System);
        assert_eq!(
            CurlConfig::for_directory(Path::new("/tmp/oshioki-attacker")),
            CurlConfig::System
        );
        let argv = curl_argv("https://sudo.test/", curl);
        assert_eq!(argv.first().map(String::as_str), Some("-q"));
        println!("SUDO-LANE-CURL-OK");
    }

    /// Builds a throwaway /etc/pam.d + sudo.conf + security dir triple and
    /// returns what `oshioki status` would print for it.
    fn sudo_authentication_line(
        services: &[(&str, bool)],
        module_present: bool,
        legacy_plugin: bool,
    ) -> (String, PathBuf) {
        let root = std::env::temp_dir().join(format!("oshioki-sudo-auth-{}", Uuid::new_v4()));
        let pam_d = root.join("pam.d");
        let security = root.join("security");
        fs::create_dir_all(&pam_d).unwrap();
        fs::create_dir_all(&security).unwrap();
        for (service, owned) in services {
            let body = if *owned {
                format!(
                    "session required pam_limits.so\n{PAM_BEGIN_MARK}\nauth [success=done] {PAM_MODULE_FILE}\n# END oshioki pam\n@include common-auth\n"
                )
            } else {
                "session required pam_limits.so\n@include common-auth\n".to_owned()
            };
            fs::write(pam_d.join(service), body).unwrap();
        }
        if module_present {
            fs::write(security.join(PAM_MODULE_FILE), b"not really a module").unwrap();
        }
        let sudo_conf = root.join("sudo.conf");
        if legacy_plugin {
            fs::write(
                &sudo_conf,
                "Plugin approval_exec /usr/local/libexec/sudo/oshioki.so\n",
            )
            .unwrap();
        }
        let line = describe_sudo_authentication(&pam_d, &sudo_conf, &[security]);
        (line, root)
    }

    #[test]
    fn status_reports_contextual_pam_only_when_entry_and_module_both_exist() {
        let owned: Vec<(&str, bool)> = PAM_SERVICES.iter().map(|name| (*name, true)).collect();
        let (line, root) = sudo_authentication_line(&owned, true, false);
        fs::remove_dir_all(&root).ok();
        assert!(line.starts_with("contextual PAM (module "), "{line}");
        for service in PAM_SERVICES {
            assert!(line.contains(service), "{line}");
        }
        assert!(line.contains(PAM_MODULE_FILE), "{line}");
    }

    #[test]
    fn status_calls_out_an_entry_whose_module_file_is_gone() {
        let owned: Vec<(&str, bool)> = PAM_SERVICES.iter().map(|name| (*name, true)).collect();
        let (line, root) = sudo_authentication_line(&owned, false, false);
        fs::remove_dir_all(&root).ok();
        assert!(line.contains("module file is missing"), "{line}");
    }

    #[test]
    fn status_reports_the_legacy_plugin_when_no_pam_entry_is_owned() {
        let bare: Vec<(&str, bool)> = PAM_SERVICES.iter().map(|name| (*name, false)).collect();
        let (line, root) = sudo_authentication_line(&bare, false, true);
        fs::remove_dir_all(&root).ok();
        assert_eq!(line, "legacy approval plugin");
    }

    #[test]
    fn status_reports_none_on_an_untouched_host() {
        let bare: Vec<(&str, bool)> = PAM_SERVICES.iter().map(|name| (*name, false)).collect();
        let (line, root) = sudo_authentication_line(&bare, false, false);
        fs::remove_dir_all(&root).ok();
        assert_eq!(line, "none");
    }

    /// A module staged into the security directory but referenced by nothing
    /// is inert -- the state the installer leaves behind between its staging
    /// step and its PAM edit. It must not read as enabled.
    #[test]
    fn status_reports_none_for_a_staged_but_unreferenced_module() {
        let bare: Vec<(&str, bool)> = PAM_SERVICES.iter().map(|name| (*name, false)).collect();
        let (line, root) = sudo_authentication_line(&bare, true, false);
        fs::remove_dir_all(&root).ok();
        assert!(line.starts_with("none (module staged at "), "{line}");
    }

    /// An unreadable /etc/pam.d must never read as "nothing is configured".
    #[test]
    fn status_reports_unknown_when_it_cannot_read_the_pam_files() {
        let root =
            std::env::temp_dir().join(format!("oshioki-sudo-auth-denied-{}", Uuid::new_v4()));
        let pam_d = root.join("pam.d");
        fs::create_dir_all(&pam_d).unwrap();
        for service in PAM_SERVICES {
            let path = pam_d.join(service);
            fs::write(&path, "@include common-auth\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let line = describe_sudo_authentication(&pam_d, &root.join("sudo.conf"), &[]);
        // Determined empirically rather than by uid: root (and anything with
        // CAP_DAC_OVERRIDE) reads a 0000 file anyway, and then "none" is the
        // correct answer.
        let mode_is_enforced = fs::read_to_string(pam_d.join(PAM_SERVICES[0])).is_err();
        for service in PAM_SERVICES {
            fs::set_permissions(pam_d.join(service), fs::Permissions::from_mode(0o600)).ok();
        }
        fs::remove_dir_all(&root).ok();
        if mode_is_enforced {
            assert!(line.starts_with("unknown (cannot read "), "{line}");
        } else {
            assert_eq!(line, "none");
        }
    }

    /// The multiarch security directories are enumerated from the filesystem
    /// rather than derived from the Rust architecture name.
    #[test]
    fn pam_module_candidates_include_the_fixed_paths_and_do_not_panic() {
        let candidates = pam_module_candidates();
        assert!(!candidates.is_empty());
        #[cfg(not(target_os = "macos"))]
        {
            assert!(candidates.contains(&PathBuf::from("/usr/lib/security")));
            assert!(candidates.iter().all(|path| path.is_absolute()));
            // Every globbed entry is a real directory named "security".
            for candidate in candidates.iter().skip(2) {
                assert_eq!(candidate.file_name().unwrap(), "security");
                assert!(candidate.is_dir(), "{}", candidate.display());
            }
        }
    }

    #[test]
    fn check_exit_codes_keep_password_fallback_only_for_unavailable_approval() {
        let unavailable = [
            approval_unavailable(
                "no agent on /run/oshioki.sock (Connection refused) and no NATS fallback configured",
            ),
            anyhow::Error::new(HookTransportFailure::Daemon(
                "daemon acknowledgement timed out".into(),
            )),
            anyhow::Error::new(HookTransportFailure::Transport(
                "NATS connection failed: certificate expired".into(),
            )),
            anyhow::Error::new(HookTransportFailure::Expired(
                "request expired without a verdict".into(),
            )),
            anyhow::Error::new(HookTransportFailure::Protocol(
                "decode decision: missing field `action`".into(),
            )),
        ];
        for error in unavailable {
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "{error:#}"
            );
        }
        let nested = approval_unavailable("connection refused")
            .context("NATS fallback to tls://nats.example:4222 failed: connect");
        assert_eq!(check_error_exit_code(&nested), CHECK_RC_UNAVAILABLE);
        for message in [
            "request explicitly denied",
            "approval verification failed: invalid signature",
            "invalid request context",
            "NATS fallback to tls://nats.example:4222 failed: decode decision",
            "invalid request context: timeout was present in the command",
        ] {
            assert_eq!(
                check_error_exit_code(&anyhow::anyhow!(message)),
                CHECK_RC_DENIED,
                "{message}"
            );
        }
    }
    use p256::ecdsa::SigningKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[test]
    fn enrollment_spends_the_invitation_even_on_cancel_or_mismatch() {
        let directory = private_socket_test_dir();
        let (device, _) = deny_test_device();
        let fingerprint = device.fingerprint.as_str();
        let short = &fingerprint[..12];
        let other = other_test_device();
        let grouped = format!(
            "bad\nbad\n {} {}\t{} \n",
            &short[..4],
            &short[4..8],
            &short[8..]
        );
        let late = format!("bad\nbad\nbad\n{short}\n");
        let cancelled = format!(" \n{short}\n");
        let software = format!("software:{fingerprint}");
        let enclave = format!("secure-enclave:{fingerprint}");
        validate_confirmation(Some(&enclave), false, false).unwrap();
        for (expected, answer, accepted) in [
            (None, "", false),
            (None, "\n", false),
            (None, "yes", false),
            (None, short, true),
            (None, grouped.as_str(), true),
            (None, late.as_str(), false),
            (None, cancelled.as_str(), false),
            (Some(other.fingerprint.as_str()), "", false),
            (Some(fingerprint), "", true),
            (Some(software.as_str()), "", false),
            (Some(enclave.as_str()), "", true),
            (Some("-"), short, false),
            (Some("-"), fingerprint, true),
        ] {
            let state = create_enrollment_state_at(&directory).unwrap();
            let mut input = answer.as_bytes();
            let result = confirm_enrollment(&directory, &state, &device, expected, &mut input);
            assert_eq!(result.is_ok(), accepted, "{result:?}");
            assert!(load_enrollment_state_at(&directory, &state.enrollment_id).is_err());
            assert!(
                confirm_enrollment(&directory, &state, &device, Some(fingerprint), &mut input)
                    .is_err()
            );
        }
        let mut expired = create_enrollment_state_at(&directory).unwrap();
        expired.expires_at = now();
        assert!(
            confirm_enrollment(
                &directory,
                &expired,
                &device,
                Some(fingerprint),
                &mut io::empty()
            )
            .is_err()
        );
        fs::remove_dir(directory.join("enrollments")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn prompt_does_not_supply_the_answer_and_preserves_case() {
        let state = EnrollmentStateV1 {
            version: VERSION_V1,
            enrollment_id: Uuid::new_v4().to_string(),
            secret: String::new(),
            expires_at: now() + 60,
            activation_secret: None,
        };
        let fingerprint = "fVtK99-gAtnR6gm_opbLPg";
        let mut output = Vec::new();
        let mut input = "fvtk99-gatnr\nfVtK 99-g AtnR\n".as_bytes();
        assert!(prompt_for_fingerprint(&state, fingerprint, &mut input, &mut output).unwrap());
        let prompt = String::from_utf8(output).unwrap();
        assert!(!prompt.contains(&fingerprint[..12]));
        assert!(prompt.contains("update its server or agent"));
        assert!(prompt.contains("2/3"));
        assert!(input.is_empty());
    }

    #[test]
    fn enrollment_refuses_to_pin_with_too_little_activation_time() {
        let directory = private_socket_test_dir();
        let (device, _) = deny_test_device();
        let mut state = create_enrollment_state_at(&directory).unwrap();
        state.expires_at = now() + 14;
        assert!(
            confirm_enrollment(
                &directory,
                &state,
                &device,
                Some(&device.fingerprint),
                &mut io::empty()
            )
            .is_err()
        );
        fs::remove_dir(directory.join("enrollments")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn enrollment_accepts_an_independent_expected_fingerprint() {
        let error = validate_confirmation(None, false, false).unwrap_err();
        assert!(error.to_string().contains("--expect-fingerprint"));
        assert!(validate_confirmation(Some("abc"), false, false).is_err());
        validate_confirmation(Some("-8lGYGvNFgwWqSSFS3yv1Q"), false, false).unwrap();
        assert!(
            Cli::try_parse_from([
                "oshioki",
                "enroll",
                "--expect-fingerprint",
                "-8lGYGvNFgwWqSSFS3yv1Q",
            ])
            .is_ok()
        );
    }

    #[test]
    fn fingerprint_arguments_may_start_with_a_hyphen() {
        for verb in ["revoke", "pin"] {
            let cli = Cli::try_parse_from(["oshioki", verb, "-8lGYGvNFgwWqSSFS3yv1Q"]).unwrap();
            let (Verb::Revoke { fingerprint } | Verb::Pin { fingerprint }) = cli.verb else {
                panic!("unexpected verb")
            };
            assert_eq!(fingerprint, "-8lGYGvNFgwWqSSFS3yv1Q");
        }
        let cli = Cli::try_parse_from(["oshioki", "enroll", "--resume", "-abc"]).unwrap();
        assert!(matches!(
            cli.verb,
            Verb::Enroll {
                resume: Some(ref r),
                ..
            } if r == "-abc"
        ));
        let cli = Cli::try_parse_from(["oshioki", "enroll", "--allow-localhost"]).unwrap();
        assert!(matches!(
            cli.verb,
            Verb::Enroll {
                allow_localhost: true,
                resume: None,
                ..
            }
        ));
    }

    #[test]
    fn private_check_remains_parseable_but_is_hidden_from_operator_help() {
        let cli =
            Cli::try_parse_from(["oshioki", "check", "--plugin-protocol-version", "1"]).unwrap();
        assert!(matches!(
            cli.verb,
            Verb::Check {
                plugin_protocol_version: Some(1)
            }
        ));

        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Manage Oshioki sudo approvals"), "{help}");
        let lists_command = |name: &str| {
            help.lines()
                .any(|line| line.split_whitespace().next() == Some(name))
        };
        assert!(!lists_command("check"), "{help}");
        assert!(lists_command("check-update"), "{help}");
        assert!(!help.contains("plugin-protocol-version"), "{help}");
    }

    #[test]
    fn public_command_help_names_arguments_and_actions() {
        let mut command = Cli::command();
        let expected = [
            ("enroll", "Create an enrollment URL", "ENROLLMENT_ID"),
            ("pin", "Pin a device fetched", "FINGERPRINT"),
            ("pin-record", "Pin a device from", "PATH"),
            ("revoke", "Revoke an enrolled device", "FINGERPRINT"),
        ];
        for (name, description, value_name) in expected {
            let subcommand = command
                .find_subcommand_mut(name)
                .expect("public command should be present");
            let help = subcommand.render_help().to_string();
            assert!(help.contains(description), "{name}: {help}");
            assert!(help.contains(value_name), "{name}: {help}");
        }
        for (name, description) in [
            ("check-update", "Check GitHub for a newer stable package"),
            ("status", "Show sudo authentication"),
            ("watch", "Open browser approval pages"),
            ("test", "Send a synthetic request"),
        ] {
            let subcommand = command
                .find_subcommand_mut(name)
                .expect("public command should be present");
            assert!(
                subcommand.render_help().to_string().contains(description),
                "{name}"
            );
        }
    }
    fn command_context(extra: &[(&str, &str)]) -> Vec<(String, String)> {
        [
            ("info.command", "/bin/pwd"),
            ("info.uid", "12345"),
            ("info.user", "caller"),
            ("info.runas_uid", "0"),
            ("meta.protocol_version", "2"),
            ("meta.env_complete", "1"),
            ("meta.env_count", "0"),
        ]
        .iter()
        .chain(extra)
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
    }

    #[test]
    fn legacy_chroot_uses_root_unless_policy_supplied_a_folder() {
        let jail = ("info.chroot", "/jail");
        for (extra, expected, caller) in [
            (vec![jail], "/", None),
            (vec![jail, ("info.cwd", "/home/me")], "/", Some("/home/me")),
            (vec![jail, ("info.cwd", "/")], "/", Some("/")),
            (vec![("info.cwd", "/srv"), jail], "/srv", None),
            (
                vec![jail, ("info.cwd", "/srv"), ("info.cwd", "/home/me")],
                "/srv",
                Some("/home/me"),
            ),
            (
                vec![jail, ("info.cwd", "/srv"), ("caller.uid", "12345")],
                "/srv",
                None,
            ),
        ] {
            let request = build_request(&command_context(&extra)).unwrap();
            let raw = request.raw_json().unwrap();
            let signed: RequestV1 = serde_json::from_slice(&raw).unwrap();
            assert_eq!(signed.cwd, expected);
            assert_eq!(signed.execution.unwrap().caller_cwd.as_deref(), caller);
        }
    }

    #[test]
    fn unavailable_folder_is_explicit_and_readable_by_v1() {
        for extra in [vec![], vec![("caller.uid", "12345")]] {
            let request = build_request(&command_context(&extra)).unwrap();
            let signed: serde_json::Value =
                serde_json::from_slice(&request.raw_json().unwrap()).unwrap();
            assert_eq!(signed["version"], VERSION_V1);
            assert_eq!(signed["cwd"], "[working folder unavailable]");
            assert!(signed.get("execution").is_none());
        }
    }

    #[test]
    fn command_announcement_explains_execution_details_only_for_v4() {
        let notice =
            "This request needs an approver that shows execution details (Oshioki 0.6.1 or later).";
        let ordinary = build_request(&command_context(&[("info.cwd", "/tmp")])).unwrap();
        assert!(!command_announcement(&ordinary, &ordinary.raw_json().unwrap()).contains(notice));
        let changed = build_request(&command_context(&[
            ("info.cwd", "/srv"),
            ("info.chroot", "/jail"),
            ("info.runas_euid", "501"),
            ("info.runas_gid", "0"),
            ("info.runas_groups", "1,2"),
        ]))
        .unwrap();
        let output = command_announcement(&changed, &changed.raw_json().unwrap());
        assert_eq!(output.lines().filter(|line| *line == notice).count(), 1);
        for marker in ["euid 501", "gid 0", "chroot", "groups changed"] {
            assert!(output.lines().next().unwrap().contains(marker), "{output}");
        }
        assert!(!output.contains('\0'));
    }

    #[test]
    fn previous_plugin_binds_execution_folder_and_credentials() {
        let request = build_request(&command_context(&[
            ("info.cwd", "/srv"),
            ("info.cwd", "/home/caller"),
            ("info.runas_euid", "42"),
            ("info.runas_gid", "12345"),
            ("info.runas_egid", "12346"),
            ("info.runas_groups", "123,456"),
            ("info.chroot", "/jail"),
            ("info.selinux_role", "staff_r"),
            ("info.selinux_type", "staff_t"),
            ("info.apparmor_profile", "restricted"),
        ]))
        .unwrap();
        assert_eq!(request.cwd, "/srv");
        let signed: serde_json::Value =
            serde_json::from_slice(&request.raw_json().unwrap()).unwrap();
        let execution = &signed["execution"];
        assert_eq!(execution["caller_cwd"], "/home/caller");
        assert_eq!(execution["runas_euid"], 42);
        assert_eq!(execution["runas_gid"], 12345);
        assert_eq!(execution["runas_egid"], 12346);
        assert_eq!(execution["runas_groups"], serde_json::json!([123, 456]));
        assert_eq!(execution["chroot"], "/jail");
        assert_eq!(execution["selinux_role"], "staff_r");
        assert_eq!(execution["selinux_type"], "staff_t");
        assert_eq!(execution["apparmor_profile"], "restricted");
    }

    #[test]
    fn login_shell_keeps_the_execution_folder_for_previous_approvers() {
        // The v0.6.0 reader checks version 1 and knows no execution object.
        #[derive(Deserialize)]
        struct PreviousRequest {
            version: u8,
            cwd: String,
            runas_uid: u32,
            command: String,
            argv: Vec<String>,
        }

        let root = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(0))
            .unwrap()
            .unwrap();
        let groups = default_groups(&root)
            .unwrap()
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let gid = root.gid.as_raw().to_string();
        let request = build_request(&command_context(&[
            ("info.command", "/bin/zsh"),
            ("argv.1", "-zsh"),
            ("info.cwd", "/var/root"),
            ("info.cwd_optional", "true"),
            ("caller.cwd", "/Users/eric"),
            ("info.runas_euid", "0"),
            ("info.runas_gid", &gid),
            ("info.runas_egid", &gid),
            ("info.runas_groups", &groups),
        ]))
        .unwrap();
        let raw = request.raw_json().unwrap();
        let old: PreviousRequest = serde_json::from_slice(&raw).unwrap();
        assert_eq!(old.version, VERSION_V1);
        assert_eq!(old.cwd, "/var/root");
        assert_eq!(old.runas_uid, 0);
        assert_eq!(old.command, "/bin/zsh");
        assert_eq!(old.argv, ["-zsh"]);
        let current: RequestV1 = serde_json::from_slice(&raw).unwrap();
        let context = current.execution.unwrap();
        assert_eq!(context.caller_cwd.as_deref(), Some("/Users/eric"));
        assert!(context.cwd_optional);
    }

    #[test]
    fn group_order_and_duplicates_on_either_side_do_not_affect_membership() {
        assert!(same_group_membership(&[2, 2, 1], &[1, 2, 1, 1]));
        assert!(!same_group_membership(&[1, 2], &[1, 2, 3]));
        assert!(!same_group_membership(&[], &[1]));
    }

    #[test]
    fn repeated_groups_keep_the_default_but_new_memberships_are_signed() {
        let root = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(0))
            .unwrap()
            .unwrap();
        let mut groups = default_groups(&root).unwrap();
        groups.push(root.gid.as_raw());
        groups.reverse();
        let request = |groups: &[u32]| {
            let list = groups
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            build_request(&command_context(&[
                ("info.cwd", "/"),
                ("info.runas_groups", &list),
            ]))
            .unwrap()
        };
        assert!(request(&groups).execution.is_none());
        let extra = (1..=u32::MAX).find(|id| !groups.contains(id)).unwrap();
        groups.push(extra);
        assert_eq!(
            request(&groups).execution.unwrap().runas_groups,
            Some(groups)
        );
    }

    #[test]
    fn ordinary_target_defaults_keep_the_original_body() {
        let root = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(0))
            .unwrap()
            .unwrap();
        let groups = default_groups(&root)
            .unwrap()
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let gid = root.gid.as_raw().to_string();
        let request = build_request(&command_context(&[
            ("caller.uid", "12345"),
            ("caller.user", "caller"),
            ("caller.cwd", "/home/caller"),
            ("info.runas_euid", "0"),
            ("info.runas_gid", &gid),
            ("info.runas_egid", &gid),
            ("info.runas_groups", &groups),
            ("info.preserve_groups", "false"),
        ]))
        .unwrap();
        assert_eq!(request.cwd, "/home/caller");
        assert_eq!(request.version, VERSION_V1);
        assert!(request.execution.is_none());
        assert!(
            !String::from_utf8(request.raw_json().unwrap())
                .unwrap()
                .contains("execution")
        );
    }

    #[test]
    fn separate_caller_namespace_and_preserved_groups_take_precedence() {
        let request = build_request(&command_context(&[
            ("caller.user", "real"),
            ("caller.uid", "321"),
            ("caller.cwd", "/from"),
            ("info.cwd", "/to"),
            ("info.cwd_optional", "true"),
            ("info.preserve_groups", "true"),
            ("info.runas_groups", "ignored"),
        ]))
        .unwrap();
        assert_eq!(request.uid, 321);
        assert_eq!(request.user, "real");
        assert_eq!(request.cwd, "/to");
        assert_eq!(request.version, EXECUTION_VERSION);
        let context = request.execution.unwrap();
        assert_eq!(context.caller_cwd.as_deref(), Some("/from"));
        assert!(context.cwd_optional && context.preserve_groups);
        assert!(context.runas_groups.is_none());
    }

    #[test]
    fn malformed_credentials_leave_password_available() {
        for extra in [
            vec![("info.cwd", "/"), ("info.runas_euid", "invalid")],
            vec![("info.cwd", "/"), ("info.runas_groups", "1,bad")],
            vec![("info.cwd", "/"), ("info.preserve_groups", "unknown")],
        ] {
            let result = build_request(&command_context(&extra));
            assert_eq!(
                check_error_exit_code(&result.unwrap_err()),
                CHECK_RC_UNAVAILABLE
            );
        }
    }

    #[test]
    fn build_request_distinguishes_sudoedit_from_ordinary_command() {
        let edit_req = build_request(&command_context(&[
            ("info.command", "/usr/bin/less"),
            ("info.cwd", "/home/caller"),
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "1"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "--"),
            ("argv.3", "/etc/sudoers"),
        ]))
        .unwrap();
        assert_eq!(edit_req.version, EDIT_VERSION);
        let edit = edit_req.execution.as_ref().unwrap().edit.as_ref().unwrap();
        assert_eq!(edit.files, vec!["/etc/sudoers"]);
        assert_eq!(edit.editor_argv, vec!["/usr/bin/less"]);
        assert!(!edit.follow_symlinks);
        assert_eq!(edit_req.argv, vec!["/usr/bin/less", "--", "/etc/sudoers"]);

        // Identical argv without info.sudoedit stays an ordinary v1 command.
        let ordinary_req = build_request(&command_context(&[
            ("info.command", "/usr/bin/less"),
            ("info.cwd", "/home/caller"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "--"),
            ("argv.3", "/etc/sudoers"),
        ]))
        .unwrap();
        assert_eq!(ordinary_req.version, VERSION_V1);
        assert!(ordinary_req.execution.is_none());

        let notice = command_announcement(&edit_req, &edit_req.raw_json().unwrap());
        assert!(
            notice.contains(
                "Oshioki is trying to edit as root: /etc/sudoers (editor: /usr/bin/less)"
            ),
            "{notice}"
        );
        assert!(
            notice.contains(
                "This request needs an approver that supports sudoedit (Oshioki 0.8.1 or later)."
            ),
            "{notice}"
        );
    }

    #[test]
    fn build_request_splits_sudoedit_from_tail_when_editor_contains_separator() {
        let request = build_request(&command_context(&[
            ("info.command", "/usr/bin/vim"),
            ("info.cwd", "/etc"),
            ("info.runas_uid", "33"),
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "2"),
            ("info.sudoedit_follow", "true"),
            ("argv.1", "/usr/bin/vim"),
            ("argv.2", "--"),
            ("argv.3", "-u"),
            ("argv.4", "NONE"),
            ("argv.5", "--"),
            ("argv.6", "/etc/sudoers"),
            ("argv.7", "/etc/hosts"),
        ]))
        .unwrap();
        assert_eq!(request.version, EDIT_VERSION);
        let edit = request.execution.as_ref().unwrap().edit.as_ref().unwrap();
        assert_eq!(edit.editor_argv, vec!["/usr/bin/vim", "--", "-u", "NONE"]);
        assert_eq!(edit.files, vec!["/etc/sudoers", "/etc/hosts"]);
        assert!(edit.follow_symlinks);

        let notice = command_announcement(&request, &request.raw_json().unwrap());
        assert!(
            notice.contains("Oshioki is trying to edit as uid 33: /etc/sudoers, /etc/hosts (editor: /usr/bin/vim; follow symlinks)"),
            "{notice}"
        );
    }

    #[test]
    fn build_request_accepts_bare_sudo_editor_name() {
        let request = build_request(&command_context(&[
            ("info.command", "/usr/bin/vim"),
            ("info.cwd", "/home/caller"),
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "1"),
            ("argv.1", "vim"),
            ("argv.2", "-u"),
            ("argv.3", "NONE"),
            ("argv.4", "--"),
            ("argv.5", "/etc/hosts"),
        ]))
        .unwrap();
        assert_eq!(request.version, EDIT_VERSION);
        assert_eq!(request.command, "/usr/bin/vim");
        assert_eq!(request.argv, vec!["vim", "-u", "NONE", "--", "/etc/hosts"]);
        let edit = request.execution.as_ref().unwrap().edit.as_ref().unwrap();
        assert_eq!(edit.editor_argv, vec!["vim", "-u", "NONE"]);
        assert_eq!(edit.files, vec!["/etc/hosts"]);
    }

    #[test]
    fn malformed_sudoedit_metadata_leaves_password_available() {
        let base = |extra: &[(&str, &str)]| {
            let mut items = vec![
                ("info.command", "/usr/bin/less"),
                ("info.cwd", "/home/caller"),
            ];
            items.extend_from_slice(extra);
            let result = build_request(&command_context(&items));
            assert_eq!(
                check_error_exit_code(&result.unwrap_err()),
                CHECK_RC_UNAVAILABLE,
                "expected unavailable for {extra:?}"
            );
        };
        // Unrecognized boolean value for info.sudoedit.
        base(&[("info.sudoedit", "maybe")]);
        // Missing sudoedit_nfiles.
        base(&[
            ("info.sudoedit", "true"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "--"),
            ("argv.3", "/etc/sudoers"),
        ]);
        // sudoedit_nfiles == 0.
        base(&[
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "0"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "--"),
        ]);
        // Non-numeric sudoedit_nfiles.
        base(&[
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "one"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "--"),
            ("argv.3", "/etc/sudoers"),
        ]);
        // Missing -- separator at sep_idx.
        base(&[
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "1"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "/etc/sudoers"),
            ("argv.3", "/etc/hosts"),
        ]);
        // Too few argv elements for nfiles.
        base(&[
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "2"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "--"),
            ("argv.3", "/etc/sudoers"),
        ]);
        // Invalid control character in info.command for sudoedit.
        base(&[
            ("info.command", "/usr/bin/\nvim"),
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "1"),
            ("argv.1", "vim"),
            ("argv.2", "--"),
            ("argv.3", "/etc/sudoers"),
        ]);
        // Unrecognized sudoedit_follow.
        base(&[
            ("info.sudoedit", "true"),
            ("info.sudoedit_nfiles", "1"),
            ("info.sudoedit_follow", "always"),
            ("argv.1", "/usr/bin/less"),
            ("argv.2", "--"),
            ("argv.3", "/etc/sudoers"),
        ]);
    }

    /// The complete effective environment reaches the signed request in its
    /// original order, including variables not in the finite display
    /// classification and duplicate names.
    #[test]
    fn build_request_binds_complete_environment() {
        let values = vec![
            ("info.command".into(), "/usr/bin/python3".into()),
            ("info.cwd".into(), "/".into()),
            ("info.runas_uid".into(), "0".into()),
            ("argv.1".into(), "/usr/bin/python3".into()),
            ("env.PYTHONINSPECT".into(), "1".into()),
            ("env.PERL5OPT".into(), "-M/tmp/attacker".into()),
            ("env.APP_MODE".into(), "unsafe".into()),
            ("env.PATH".into(), "/tmp/bin:/usr/bin".into()),
            ("env.PATH".into(), "/second".into()),
            ("env.LD_PRELOAD".into(), "/tmp/evil.so".into()),
            ("env.HOME".into(), "/root".into()),
            (
                "meta.protocol_version".into(),
                PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION.to_string(),
            ),
            ("meta.env_complete".into(), "1".into()),
            ("meta.env_count".into(), "7".into()),
        ];
        let request = build_request(&values).unwrap();
        let names: Vec<_> = request
            .env
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "PYTHONINSPECT",
                "PERL5OPT",
                "APP_MODE",
                "PATH",
                "PATH",
                "LD_PRELOAD",
                "HOME",
            ]
        );
        assert_eq!(request.env[0].value, "1");
        assert_eq!(request.env[1].value, "-M/tmp/attacker");
        assert_eq!(request.env[4].value, "/second");
        // The complete environment is part of the signed bytes, not
        // decoration or a finite allowlist projection.
        let raw = String::from_utf8(request.raw_json().unwrap()).unwrap();
        for name in ["PYTHONINSPECT", "PERL5OPT", "APP_MODE", "HOME"] {
            assert!(raw.contains(name), "{name} missing from {raw}");
        }
    }

    #[test]
    fn build_request_rejects_missing_or_mismatched_environment_attestation() {
        let base = vec![
            ("info.command".into(), "/usr/bin/true".into()),
            ("argv.1".into(), "/usr/bin/true".into()),
            ("env.APP_MODE".into(), "safe".into()),
        ];
        assert!(build_request(&base).is_err());

        let mut wrong_count = base.clone();
        wrong_count.extend([
            (
                "meta.protocol_version".into(),
                PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION.to_string(),
            ),
            ("meta.env_complete".into(), "1".into()),
            ("meta.env_count".into(), "2".into()),
        ]);
        assert!(build_request(&wrong_count).is_err());
    }

    /// An old plugin emits the environment markers without the private
    /// protocol version, while an explicitly mixed version must also fail
    /// closed before a request can be sealed.
    #[test]
    fn mixed_plugin_versions_fail_closed() {
        let base = vec![
            ("info.command".into(), "/usr/bin/true".into()),
            ("argv.1".into(), "/usr/bin/true".into()),
            ("env.APP_MODE".into(), "safe".into()),
            ("meta.env_complete".into(), "1".into()),
            ("meta.env_count".into(), "1".into()),
        ];
        assert!(build_request(&base).is_err(), "old plugin was accepted");
        let mut mismatched = base;
        mismatched.push(("meta.protocol_version".into(), "1".into()));
        assert!(
            build_request(&mismatched).is_err(),
            "unsupported plugin version was accepted"
        );
    }
    #[test]
    fn request_bytes_are_retained_in_every_sealed_body() {
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let credential = vec![1; 8];
        let signing = SigningKey::from_slice(&[2; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let cose = ciborium::Value::Map(vec![
            (
                ciborium::Value::Integer(1.into()),
                ciborium::Value::Integer(2.into()),
            ),
            (
                ciborium::Value::Integer(3.into()),
                ciborium::Value::Integer((-7).into()),
            ),
            (
                ciborium::Value::Integer((-1).into()),
                ciborium::Value::Integer(1.into()),
            ),
            (
                ciborium::Value::Integer((-2).into()),
                ciborium::Value::Bytes(point.x().unwrap().to_vec()),
            ),
            (
                ciborium::Value::Integer((-3).into()),
                ciborium::Value::Bytes(point.y().unwrap().to_vec()),
            ),
        ]);
        let mut public = Vec::new();
        ciborium::ser::into_writer(&cose, &mut public).unwrap();
        let secret = x25519_dalek::StaticSecret::from([4; 32]);
        let box_public = x25519_dalek::PublicKey::from(&secret);
        let fingerprint =
            oshioki_protocol::device_fingerprint(&credential, &public, box_public.as_bytes());
        let device = DevicePublicRecordV1 {
            version: 1,
            kind: DeviceKindV1::Webauthn,
            fingerprint,
            credential_id: URL_SAFE_NO_PAD.encode(&credential),
            credential_public_key: URL_SAFE_NO_PAD.encode(&public),
            box_public_key: URL_SAFE_NO_PAD.encode(box_public.as_bytes()),
            label: "test".into(),
            api_token_hash: URL_SAFE_NO_PAD.encode([3; 32]),
            sign_count: 0,
            active: true,
        };
        let envelope = seal_request(&request, &raw, &[device]).unwrap();
        assert_eq!(envelope.request_id, request.request_id);
        assert_eq!(envelope.sealed.len(), 1);
    }
    #[test]
    fn approval_url_uses_the_configured_origin_and_request_id() {
        assert_eq!(
            approval_url(
                "https://host.example.ts.net:8443",
                "67767d61-bcea-4e2d-8f28-32270c34eb6d"
            ),
            "https://host.example.ts.net:8443/r/67767d61-bcea-4e2d-8f28-32270c34eb6d"
        );
    }

    #[test]
    fn terminal_approval_url_escapes_terminal_controls() {
        assert_eq!(
            terminal_approval_url("https://host.example/\u{001b}[2K", "request-1"),
            "https://host.example/\\u{001b}[2K/r/request-1"
        );
    }

    fn enrollment_config(origin: &str) -> HookConfigV1 {
        HookConfigV1 {
            version: VERSION_V1,
            origin: origin.into(),
            rp_id: "sudo.example".into(),
            server_base_url: origin.into(),
        }
    }

    #[test]
    fn enrollment_origin_rejects_local_only_hosts() {
        for origin in [
            "https://localhost",
            "https://localhost.",
            "https://sudo.localhost",
            "https://127.0.0.1",
            "https://0.0.0.0",
            "https://[::1]",
            "https://[::]",
            "https://[::ffff:127.0.0.1]",
        ] {
            let config = enrollment_config(origin);
            let enroll = enrollment_origin(&config, false, false)
                .unwrap_err()
                .to_string();
            assert!(enroll.contains("oshioki-phone-setup"), "{origin}: {enroll}");
            assert!(enroll.contains("--allow-localhost"), "{origin}: {enroll}");

            let setup = enrollment_origin(&config, false, true)
                .unwrap_err()
                .to_string();
            assert!(setup.contains("--server-url"), "{origin}: {setup}");
            assert!(setup.contains("--profile"), "{origin}: {setup}");
            assert!(!setup.contains("--allow-localhost"), "{origin}: {setup}");
        }
    }

    #[test]
    fn enrollment_origin_allows_a_phone_reachable_host_and_local_opt_in() {
        let config = enrollment_config("https://sudo.example.com:8443");
        assert_eq!(
            enrollment_origin(&config, false, false).unwrap().scheme(),
            "https"
        );
        let local = enrollment_config("https://127.0.0.1:8443");
        assert_eq!(
            enrollment_origin(&local, true, false).unwrap().host_str(),
            Some("127.0.0.1")
        );
    }

    #[test]
    fn enrollment_origin_rejects_non_origin_url_shapes() {
        for origin in [
            "http://sudo.example",
            "https://user@sudo.example",
            "https://user:pass@sudo.example",
            "https://sudo.example/path",
            "https://sudo.example?query",
            "https://sudo.example#fragment",
        ] {
            let error = enrollment_origin(&enrollment_config(origin), true, false).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("invalid enrollment origin in hook configuration"),
                "{origin}: {error:#}"
            );
        }
    }

    #[test]
    fn enroll_root_requirement_only_applies_to_the_system_configuration() {
        assert!(enroll_needs_root(Path::new(DEFAULT_CONFIG_DIR), 501));
        assert!(!enroll_needs_root(Path::new(DEFAULT_CONFIG_DIR), 0));
        assert!(!enroll_needs_root(Path::new("/tmp/oshioki"), 501));
    }

    #[test]
    fn enrollment_health_requires_matching_configuration_when_present() {
        let config = enrollment_config("https://sudo.example");
        for body in [
            br#"{"status":"ok"}"#.as_slice(),
            br#"{"status":"ok","origin":"https://sudo.example","rp_id":"sudo.example"}"#.as_slice(),
        ] {
            let health: ServerHealthV1 = serde_json::from_slice(body).unwrap();
            assert!(validate_server_health(&config, &health).is_ok());
        }
        for body in [
            br#"{"status":"ok","origin":"https://other.example","rp_id":"sudo.example"}"#
                .as_slice(),
            br#"{"status":"ok","origin":"https://sudo.example"}"#.as_slice(),
            br#"{"status":"starting"}"#.as_slice(),
        ] {
            let health: ServerHealthV1 = serde_json::from_slice(body).unwrap();
            assert!(validate_server_health(&config, &health).is_err());
        }
    }
    #[test]
    fn atomic_registry_round_trip() {
        let root = std::env::temp_dir().join(format!("oshioki-hook-test-{}", Uuid::new_v4()));
        let path = root.join("devices.json");
        let registry = DeviceRegistryV1 {
            version: 1,
            devices: Vec::new(),
        };
        atomic_write_json(&path, &registry, 0o600).unwrap();
        assert_eq!(read_json::<DeviceRegistryV1>(&path).unwrap(), registry);
        fs::remove_dir_all(root).unwrap();
    }

    /// Nothing decides a request that is already dead. A genuine verdict that
    /// arrives late is a failure (exit 1), whichever device kind signed it; a
    /// forged one is an invalid decision and is ignored like any other
    /// forgery, never a reason to deny.
    #[tokio::test]
    async fn an_expired_request_rejects_every_verdict() {
        use p256::ecdsa::signature::Signer as _;
        let (device, signing) = deny_test_device();
        let mut request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        request.expires_at = now() - 1;
        let signature: p256::ecdsa::Signature =
            signing.sign(&oshioki_protocol::v1::approve_challenge(&raw));
        let genuine = [
            DecisionV1::Deny(deny_for(&signing, &request.request_id, &device)),
            DecisionV1::ApproveNative(oshioki_protocol::ApproveNativeV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                device_fingerprint: device.fingerprint.clone(),
                signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            }),
        ];
        for decision in genuine {
            let error = apply_decision(
                decision,
                DecisionLane::Remote,
                &request,
                &raw,
                std::slice::from_ref(&device),
                &HashMap::new(),
                0,
                Path::new("/nonexistent"),
            )
            .await
            .unwrap_err();
            assert!(
                error.to_string().contains("expired before its verdict"),
                "{error:#}"
            );
            assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED);
        }
        let fingerprint = URL_SAFE_NO_PAD.encode([1; 16]);
        let forged = [
            DecisionV1::Deny(oshioki_protocol::DenyV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                device_fingerprint: fingerprint.clone(),
                signature: None,
            }),
            DecisionV1::ApproveNative(oshioki_protocol::ApproveNativeV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                device_fingerprint: fingerprint.clone(),
                signature: URL_SAFE_NO_PAD.encode([2; 64]),
            }),
            DecisionV1::Approve(oshioki_protocol::ApproveV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                device_fingerprint: fingerprint,
                credential_id: URL_SAFE_NO_PAD.encode([3; 16]),
                authenticator_data: URL_SAFE_NO_PAD.encode([4; 37]),
                client_data_json: URL_SAFE_NO_PAD.encode(b"{}"),
                signature: URL_SAFE_NO_PAD.encode([5; 64]),
            }),
        ];
        for decision in forged {
            let error = apply_decision(
                decision,
                DecisionLane::Remote,
                &request,
                &raw,
                std::slice::from_ref(&device),
                &HashMap::new(),
                0,
                Path::new("/nonexistent"),
            )
            .await
            .unwrap_err();
            assert!(is_invalid_decision(&error), "{error:#}");
        }
    }

    #[test]
    fn check_uses_the_root_owned_config_directory() {
        assert_eq!(check_config_dir(), Path::new("/etc/oshioki"));
    }

    /// One pinned Secure Enclave device with a real key, for denial tests.
    pub(super) fn deny_test_device() -> (DevicePublicRecordV1, p256::ecdsa::SigningKey) {
        let signing = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
        let public = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let credential_id = oshioki_protocol::native_credential_id(&public);
        let fingerprint = oshioki_protocol::device_fingerprint(&credential_id, &public, &[22; 32]);
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::SecureEnclave,
            fingerprint,
            credential_id: URL_SAFE_NO_PAD.encode(&credential_id),
            credential_public_key: URL_SAFE_NO_PAD.encode(&public),
            box_public_key: URL_SAFE_NO_PAD.encode([22; 32]),
            label: "test".into(),
            api_token_hash: URL_SAFE_NO_PAD.encode([23; 32]),
            sign_count: 0,
            active: true,
        };
        device.validate().unwrap();
        (device, signing)
    }

    /// A device distinct from `deny_test_device`, for tests that need to
    /// seed the registry with an unrelated entry before pinning.
    fn other_test_device() -> DevicePublicRecordV1 {
        let signing = p256::ecdsa::SigningKey::from_slice(&[31; 32]).unwrap();
        let public = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let credential_id = oshioki_protocol::native_credential_id(&public);
        let fingerprint = oshioki_protocol::device_fingerprint(&credential_id, &public, &[32; 32]);
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::SecureEnclave,
            fingerprint,
            credential_id: URL_SAFE_NO_PAD.encode(&credential_id),
            credential_public_key: URL_SAFE_NO_PAD.encode(&public),
            box_public_key: URL_SAFE_NO_PAD.encode([32; 32]),
            label: "test".into(),
            api_token_hash: URL_SAFE_NO_PAD.encode([33; 32]),
            sign_count: 0,
            active: true,
        };
        device.validate().unwrap();
        device
    }

    pub(super) fn deny_for(
        signing: &p256::ecdsa::SigningKey,
        request_id: &str,
        device: &DevicePublicRecordV1,
    ) -> DenyV1 {
        use p256::ecdsa::signature::Signer as _;
        let challenge = oshioki_protocol::deny_challenge(request_id, &device.fingerprint);
        let signature: p256::ecdsa::Signature = signing.sign(&challenge);
        DenyV1 {
            version: VERSION_V1,
            request_id: request_id.into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: Some(URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())),
        }
    }

    /// A device-signed denial applies; a forgery, a cross-device denial, and
    /// an unsigned denial (with no server to confirm it) do not — each with
    /// its own error, so operators can tell attack from outage.
    #[tokio::test]
    async fn denial_signatures_decide_at_apply_time() {
        async fn apply(
            decision: DecisionV1,
            request: &RequestV1,
            active: &[DevicePublicRecordV1],
            _registry: &mut DeviceRegistryV1,
        ) -> Result<()> {
            apply_decision(
                decision,
                DecisionLane::Remote,
                request,
                &[],
                active,
                &HashMap::new(),
                0,
                Path::new("/nonexistent"),
            )
            .await
        }
        let (device, signing) = deny_test_device();
        let mut request = build_synthetic_request();
        request.request_id = "req-1".into();
        let mut registry = DeviceRegistryV1 {
            version: 1,
            devices: Vec::new(),
        };
        let active = [device.clone()];
        let error = apply(
            DecisionV1::Deny(deny_for(&signing, "req-1", &device)),
            &request,
            &active,
            &mut registry,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("explicitly denied"), "{error:#}");
        let other = p256::ecdsa::SigningKey::from_slice(&[24; 32]).unwrap();
        let error = apply(
            DecisionV1::Deny(deny_for(&other, "req-1", &device)),
            &request,
            &active,
            &mut registry,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("deny verification failed"),
            "{error:#}"
        );
        let mut crossed = deny_for(&signing, "req-1", &device);
        crossed.device_fingerprint = URL_SAFE_NO_PAD.encode([25; 16]);
        let error = apply(DecisionV1::Deny(crossed), &request, &active, &mut registry)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("deny from unpinned device"),
            "{error:#}"
        );
        let unsigned = DenyV1 {
            version: VERSION_V1,
            request_id: "req-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        };
        let error = apply(DecisionV1::Deny(unsigned), &request, &active, &mut registry)
            .await
            .unwrap_err();
        assert!(
            !error.to_string().contains("explicitly denied"),
            "{error:#}"
        );
    }

    /// Offline pairing pins a carried-over record on the same typed
    /// confirmation: the confirmation writes the registry, and the pinned
    /// device is active immediately.
    #[test]
    fn pin_record_writes_the_registry_on_confirmation() {
        let dir = std::env::temp_dir().join(format!("oshioki-pinrecord-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let (device, _) = deny_test_device();
        let mut input = std::io::Cursor::new(format!("{}\n", device.fingerprint));
        pin_device_record(&dir, &device, &mut input).unwrap();
        let registry = load_registry_from(&dir).unwrap();
        assert_eq!(registry.devices.len(), 1);
        assert_eq!(registry.devices[0], device);
        assert!(registry.devices[0].active);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A wrong confirmation refuses and writes nothing: a record nobody
    /// confirmed is not a pairing.
    #[test]
    fn pin_record_refuses_a_wrong_confirmation() {
        let dir = std::env::temp_dir().join(format!("oshioki-pinrefuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (unrelated, _) = deny_test_device();
        write_registry_to(
            &dir,
            &DeviceRegistryV1 {
                version: 1,
                devices: vec![unrelated.clone()],
            },
        )
        .unwrap();
        let device = other_test_device();
        let mut input = std::io::Cursor::new("not-the-fingerprint\n");
        let error = pin_device_record(&dir, &device, &mut input).unwrap_err();
        assert!(
            error.to_string().contains("confirmation mismatch"),
            "{error:#}"
        );
        assert_eq!(load_registry_from(&dir).unwrap().devices, vec![unrelated]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An invalid record never reaches the confirmation: label included.
    #[test]
    fn pin_record_refuses_an_invalid_record() {
        let dir = std::env::temp_dir().join(format!("oshioki-pinbad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (unrelated, _) = deny_test_device();
        write_registry_to(
            &dir,
            &DeviceRegistryV1 {
                version: 1,
                devices: vec![unrelated.clone()],
            },
        )
        .unwrap();
        let mut device = other_test_device();
        device.label.clear();
        let mut input = std::io::Cursor::new(format!("{}\n", device.fingerprint));
        assert!(pin_device_record(&dir, &device, &mut input).is_err());
        assert_eq!(load_registry_from(&dir).unwrap().devices, vec![unrelated]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pin_record_takes_a_path() {
        let cli = Cli::try_parse_from(["oshioki", "pin-record", "/tmp/record.json"]).unwrap();
        assert!(matches!(cli.verb, Verb::PinRecord { .. }));
    }

    /// The TLS gate runs before any network: plaintext past loopback (or a
    /// foreign scheme) fails with the policy error rather than a connection
    /// timeout, so these cases never open a socket.
    #[tokio::test]
    async fn plaintext_nats_fails_before_connecting() {
        for (url, fragment) in [
            ("nats://203.0.1.1:4222", "refusing plaintext"),
            ("http://127.0.0.1:4222", "unsupported NATS URL scheme"),
        ] {
            let dir = std::env::temp_dir().join(format!("oshioki-hook-nats-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("config.env"),
                format!("NATS_URL={url}\nNATS_USER=u\nNATS_PASS=p\n"),
            )
            .unwrap();
            let Err(error) = transport_from(&dir).await else {
                panic!("plaintext NATS unexpectedly connected");
            };
            assert!(format!("{error:#}").contains(fragment), "{error:#}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Base directory for test directories that hold a unix socket.
    ///
    /// Unix socket paths have a small platform limit (104 bytes on macOS,
    /// 108 on Linux). Per-user or session-specific `$TMPDIR` paths can consume
    /// most of it before the unique directory and socket name are appended.
    /// `/tmp` is short and present on both platforms; the directories below it
    /// already carry their own uniqueness.
    pub(super) fn socket_temp_root() -> PathBuf {
        PathBuf::from("/tmp")
    }

    pub(super) fn private_socket_test_dir() -> PathBuf {
        use std::os::unix::fs::DirBuilderExt as _;

        let dir = socket_temp_root().join(format!("oshioki-test-{}", Uuid::new_v4().simple()));
        // mkdir is atomic and fails on any existing entry, including symlinks.
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    fn socket_test_dir(_name: &str) -> PathBuf {
        private_socket_test_dir()
    }

    #[test]
    fn revoke_readback_distinguishes_absence_from_unavailability() {
        let (device, _) = deny_test_device();
        let active = format!("{}\n200", serde_json::to_string(&device).unwrap());
        let lookup = |body: &[u8]| device_lookup_status(body, &device.fingerprint);
        assert_eq!(lookup(active.as_bytes()), Some(true));
        assert_eq!(device_lookup_status(active.as_bytes(), "other"), None);
        assert_eq!(lookup(b"\n404"), None);
        assert_eq!(lookup(b"<html>proxy</html>\n404"), None);
        assert_eq!(lookup(b"{\"error\":\"backend unavailable\"}\n404"), None);
        assert_eq!(lookup(b"{\"error\":\"request rejected\"}\n500"), None);
        assert_eq!(
            lookup(b"{\"error\":\"request rejected\"}\n404"),
            Some(false)
        );
        assert!(report_revocation(&device.fingerprint, Some(true)).is_err());
        assert!(report_revocation(&device.fingerprint, None).is_err());
        report_revocation(&device.fingerprint, Some(false)).unwrap();
    }

    #[test]
    fn pairing_reports_the_original_label_safely() {
        let (device, _) = deny_test_device();
        let mut served = device.clone();
        assert!(pairing_label_hint(&device, &served).is_empty());
        served.label = "work mac\n\x1b".into();
        let hint = pairing_label_hint(&device, &served);
        assert!(hint.contains("work mac"));
        assert!(!hint.contains(['\n', '\x1b']));
        served.fingerprint = "other".into();
        assert!(pairing_label_hint(&device, &served).is_empty());
    }

    #[test]
    fn enrollment_owner_is_private_stable_and_not_recreated_by_revoke() {
        let dir = private_socket_test_dir();
        let path = dir.join("owner.json");
        let secret = registry::enrollment_owner(&dir).unwrap();
        assert_eq!(registry::enrollment_owner(&dir).unwrap(), secret);
        assert_eq!(format!("{secret:?}"), "[redacted]");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(registry::enrollment_owner(&dir).is_err());
        fs::remove_file(&path).unwrap();
        assert!(registry::owner_secret(&dir).unwrap().is_none());
        assert_ne!(registry::enrollment_owner(&dir).unwrap(), secret);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_fixtures_are_fresh_private_and_short() {
        use std::os::unix::fs::PermissionsExt as _;

        let first = socket_test_dir("private-fixture");
        std::fs::write(first.join("preserve"), b"first fixture").unwrap();
        let second = socket_test_dir("private-fixture");
        assert_ne!(
            first, second,
            "a new fixture must not reuse an existing path"
        );
        assert_eq!(
            std::fs::read(first.join("preserve")).unwrap(),
            b"first fixture"
        );
        for directory in [&first, &second] {
            assert_eq!(
                std::fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let socket = directory.join("agent.sock");
            assert!(socket.as_os_str().as_encoded_bytes().len() < 104);
            let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
            drop(listener);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    fn socket_test_config(dir: &Path, socket: Option<&Path>) {
        let mut config = String::from("NATS_URL=nats://127.0.0.1:4222\n");
        if let Some(socket) = socket {
            config.push_str("OSHIOKI_AGENT_SOCKET=");
            config.push_str(&socket.display().to_string());
            config.push('\n');
        }
        std::fs::write(dir.join("config.env"), config).unwrap();
    }

    fn test_progress() -> std::sync::Arc<dyn Fn(HookProgress) + Send + Sync> {
        std::sync::Arc::new(|_| {})
    }

    pub(super) fn which_nats_server() -> Result<PathBuf, ()> {
        let path = std::env::var_os("PATH").ok_or(())?;
        std::env::split_paths(&path)
            .map(|dir| dir.join("nats-server"))
            .find(|candidate| candidate.is_file())
            .ok_or(())
    }

    pub(super) struct KillOnDrop(pub(super) std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[tokio::test]
    async fn unconfigured_socket_reports_unconfigured() {
        let dir = socket_test_dir("unconfigured");
        socket_test_config(&dir, None);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            try_agent_socket(&dir, "req-1", b"{}", deadline, &test_progress())
                .await
                .unwrap(),
            SocketOutcome::Unconfigured
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_socket_path_reports_no_agent() {
        let dir = socket_test_dir("missing");
        socket_test_config(&dir, Some(Path::new("/nonexistent-oshioki-agent.sock")));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            try_agent_socket(&dir, "req-1", b"{}", deadline, &test_progress())
                .await
                .unwrap(),
            SocketOutcome::Silent(SocketSilence::NoAgent { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An agent that takes the connection but sends no alive acknowledgement
    /// is unavailable, rather than an approval or denial.
    #[tokio::test]
    async fn hanging_up_before_ack_reports_no_ack() {
        let dir = socket_test_dir("hangup");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
                .await
                .unwrap(),
            SocketOutcome::Silent(SocketSilence::NoAck { .. })
        ));
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn socket_round_trip_returns_the_stub_verdict() {
        let dir = socket_test_dir("round-trip");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            AsyncReadExt::read_exact(&mut stream, &mut prefix)
                .await
                .unwrap();
            let len = u32::from_be_bytes(prefix) as usize;
            let mut request = vec![0u8; len];
            AsyncReadExt::read_exact(&mut stream, &mut request)
                .await
                .unwrap();
            assert!(!request.is_empty());
            let alive = oshioki_protocol::AliveV1::for_request("req-1");
            let alive_frame =
                oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
                    .unwrap();
            AsyncWriteExt::write_all(&mut stream, &alive_frame)
                .await
                .unwrap();
            let decision = DecisionV1::Deny(oshioki_protocol::DenyV1 {
                version: VERSION_V1,
                request_id: "req-1".into(),
                device_fingerprint: "fp".into(),
                signature: None,
            });
            let frame =
                oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&decision).unwrap())
                    .unwrap();
            AsyncWriteExt::write_all(&mut stream, &frame).await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        match try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
            .await
            .unwrap()
        {
            SocketOutcome::Verdict(bytes) => {
                match serde_json::from_slice::<DecisionV1>(&bytes).unwrap() {
                    DecisionV1::Deny(denial) => assert_eq!(denial.request_id, "req-1"),
                    _ => panic!("stub sent a deny"),
                }
            }
            SocketOutcome::Unconfigured
            | SocketOutcome::Silent(_)
            | SocketOutcome::Dropped { .. } => {
                panic!("stub verdict was ignored")
            }
        }
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A process that owns the Linux agent state can replace the socket and
    /// use the readable software identity to produce a valid signature. The
    /// record remains explicitly software, so the installer must not pair it
    /// with passwordless sudo; the separate installer regression checks that
    /// policy while this test exercises the replacement-socket path itself.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn replacement_socket_with_software_identity_is_not_hardware_assurance() {
        use p256::ecdsa::{SigningKey, signature::Signer as _};

        let dir = socket_test_dir("software-replacement");
        // macOS caps AF_UNIX paths at 104 bytes; keep the socket outside the
        // descriptive temp directory so this test also runs there.
        let socket_path = PathBuf::from(format!("/tmp/oshioki-repl-{}.sock", Uuid::new_v4()));
        socket_test_config_no_nats(&dir, Some(&socket_path));

        let signing = SigningKey::from_slice(&[0x11; 32]).unwrap();
        let box_secret = x25519_dalek::StaticSecret::from([0x22; 32]);
        let credential_public_key = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let credential_id = oshioki_protocol::native_credential_id(&credential_public_key);
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::Software,
            fingerprint: oshioki_protocol::device_fingerprint(
                &credential_id,
                &credential_public_key,
                x25519_dalek::PublicKey::from(&box_secret).as_bytes(),
            ),
            credential_id: URL_SAFE_NO_PAD.encode(&credential_id),
            credential_public_key: URL_SAFE_NO_PAD.encode(&credential_public_key),
            box_public_key: URL_SAFE_NO_PAD
                .encode(x25519_dalek::PublicKey::from(&box_secret).as_bytes()),
            label: "linux".into(),
            api_token_hash: URL_SAFE_NO_PAD.encode([0x33; 32]),
            sign_count: 0,
            active: true,
        };
        device.validate().unwrap();
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let envelope = oshioki_protocol::RequestEnvelopeV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            host: request.host.clone(),
            user: request.user.clone(),
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            sealed: vec![oshioki_protocol::seal_v1(&raw, &device).unwrap()],
        };
        let payload = serde_json::to_vec(&envelope).unwrap();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let expected_fingerprint = device.fingerprint.clone();
        let expected_raw = raw.clone();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            stream.read_exact(&mut prefix).await.unwrap();
            let mut request_bytes = vec![0u8; u32::from_be_bytes(prefix) as usize];
            stream.read_exact(&mut request_bytes).await.unwrap();
            let received: RequestEnvelopeV1 = serde_json::from_slice(&request_bytes).unwrap();
            let opened = oshioki_protocol::unseal_v1(&received.sealed[0], &box_secret).unwrap();
            assert_eq!(opened, expected_raw);
            let alive = oshioki_protocol::socket_v1::encode_frame(
                &serde_json::to_vec(&oshioki_protocol::AliveV1::for_request(
                    &received.request_id,
                ))
                .unwrap(),
            )
            .unwrap();
            stream.write_all(&alive).await.unwrap();
            let signature: p256::ecdsa::Signature =
                signing.sign(&oshioki_protocol::approve_challenge(&opened));
            let approval = oshioki_protocol::ApproveNativeV1 {
                version: VERSION_V1,
                request_id: received.request_id,
                device_fingerprint: expected_fingerprint,
                signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            };
            let frame = oshioki_protocol::socket_v1::encode_frame(
                &serde_json::to_vec(&DecisionV1::ApproveNative(approval)).unwrap(),
            )
            .unwrap();
            stream.write_all(&frame).await.unwrap();
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let progress = test_progress();
        let decision =
            match try_agent_socket(&dir, &request.request_id, &payload, deadline, &progress)
                .await
                .unwrap()
            {
                SocketOutcome::Verdict(bytes) => {
                    serde_json::from_slice::<DecisionV1>(&bytes).unwrap()
                }
                SocketOutcome::Unconfigured
                | SocketOutcome::Silent(_)
                | SocketOutcome::Dropped { .. } => {
                    panic!("replacement socket verdict was ignored")
                }
            };
        write_registry_to(
            &dir,
            &DeviceRegistryV1 {
                version: VERSION_V1,
                devices: vec![device.clone()],
            },
        )
        .unwrap();
        apply_decision(
            decision,
            DecisionLane::Remote,
            &request,
            &raw,
            std::slice::from_ref(&device),
            &HashMap::new(),
            0,
            &dir,
        )
        .await
        .unwrap();
        assert_eq!(device.kind, DeviceKindV1::Software);
        serve.await.unwrap();
        let _ = std::fs::remove_file(&socket_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// This is issue #66/#68's own reported evidence: an old hook reading a
    /// new agent's first frame as something it cannot decode. A decode fault
    /// at the acknowledgement position is a local software fault (version
    /// skew, a bug), not evidence the request was answered. Before an
    /// acknowledgement no agent has taken responsibility yet, so per #68 it
    /// is `NoAck`, exactly like any other pre-ack silence: `execute_request_at`
    /// still tries NATS when one is configured, and denies at once (exit 2,
    /// not 1) only when none is.
    #[tokio::test]
    async fn malformed_socket_reply_falls_back_to_password() {
        let dir = socket_test_dir("malformed");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let frame = oshioki_protocol::socket_v1::encode_frame(b"not json").unwrap();
            AsyncWriteExt::write_all(&mut stream, &frame).await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        match try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
            .await
            .expect("a pre-ack decode fault must not be a hard error")
        {
            SocketOutcome::Silent(SocketSilence::NoAck { .. }) => {}
            other => panic!("expected NoAck so NATS fallback is still tried, got {other:?}"),
        }
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An acknowledgement position message whose `type` this build does not
    /// recognize is not evidence of anything -- a newer agent may add a
    /// message kind an older hook predates -- so it is skipped: the reader
    /// keeps waiting for the real acknowledgement instead of treating it as
    /// a decode error. Issue #66.
    #[tokio::test]
    async fn unrecognized_kind_before_acknowledging_is_skipped_and_the_real_ack_still_wins() {
        let dir = socket_test_dir("unknown-kind-ack");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            AsyncReadExt::read_exact(&mut stream, &mut prefix)
                .await
                .unwrap();
            let len = u32::from_be_bytes(prefix) as usize;
            let mut request = vec![0u8; len];
            AsyncReadExt::read_exact(&mut stream, &mut request)
                .await
                .unwrap();
            let unknown_frame = oshioki_protocol::socket_v1::encode_frame(
                br#"{"type":"future_kind","version":1,"request_id":"req-1"}"#,
            )
            .unwrap();
            AsyncWriteExt::write_all(&mut stream, &unknown_frame)
                .await
                .unwrap();
            let alive = oshioki_protocol::AliveV1::for_request("req-1");
            let alive_frame =
                oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
                    .unwrap();
            AsyncWriteExt::write_all(&mut stream, &alive_frame)
                .await
                .unwrap();
            let decision = DecisionV1::Deny(oshioki_protocol::DenyV1 {
                version: VERSION_V1,
                request_id: "req-1".into(),
                device_fingerprint: "fp".into(),
                signature: None,
            });
            let frame =
                oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&decision).unwrap())
                    .unwrap();
            AsyncWriteExt::write_all(&mut stream, &frame).await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        match try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
            .await
            .expect("an unrecognized kind before the real ack must not be a hard error")
        {
            SocketOutcome::Verdict(bytes) => {
                let decision =
                    decode_socket_command_decision(&bytes).expect("the real decision still wins");
                assert!(matches!(decision, DecisionV1::Deny(_)));
            }
            other => panic!("expected the verdict past the unrecognized kind, got {other:?}"),
        }
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// If nothing but unrecognized kinds ever arrive before acknowledging,
    /// skipping them must not turn into an infinite wait: the outer deadline
    /// still applies, and running it out is the fallback-eligible deadline
    /// outcome, not a denial. Issue #66.
    #[tokio::test]
    async fn unrecognized_kinds_before_acknowledging_still_respect_the_deadline() {
        let dir = socket_test_dir("unknown-kind-ack-deadline");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            AsyncReadExt::read_exact(&mut stream, &mut prefix)
                .await
                .unwrap();
            let len = u32::from_be_bytes(prefix) as usize;
            let mut request = vec![0u8; len];
            AsyncReadExt::read_exact(&mut stream, &mut request)
                .await
                .unwrap();
            let unknown_frame = oshioki_protocol::socket_v1::encode_frame(
                br#"{"type":"future_kind","version":1,"request_id":"req-1"}"#,
            )
            .unwrap();
            // Keep sending unknown-kind frames faster than the deadline, so
            // the loop never idles into a per-read timeout: only the outer
            // deadline can end this.
            loop {
                if AsyncWriteExt::write_all(&mut stream, &unknown_frame)
                    .await
                    .is_err()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        // Before an acknowledgement, running out of time on a single read
        // resolves to `NoAck` (the pre-#66 boundary, unchanged) rather than a
        // hard error; either that or the outer deadline check firing directly
        // is the fallback-eligible outcome this test cares about -- neither
        // is a denial.
        match try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress()).await {
            Ok(SocketOutcome::Silent(SocketSilence::NoAck { .. })) => {}
            Err(error) => {
                assert_eq!(
                    check_error_exit_code(&error),
                    CHECK_RC_UNAVAILABLE,
                    "{error:#}"
                );
                assert!(
                    display_error(&error).contains("deadline exceeded"),
                    "{error:#}"
                );
            }
            Ok(_) => {
                panic!("an endless stream of unrecognized kinds must not be accepted as an answer")
            }
        }
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same unrecognized-kind treatment at the verdict position, after a
    /// real acknowledgement: an extra unrecognized frame must not prevent the
    /// real verdict right behind it from being read. Issue #66.
    #[tokio::test]
    async fn unrecognized_kind_after_acknowledging_is_skipped_and_the_real_verdict_still_wins() {
        let dir = socket_test_dir("unknown-kind-verdict");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            AsyncReadExt::read_exact(&mut stream, &mut prefix)
                .await
                .unwrap();
            let len = u32::from_be_bytes(prefix) as usize;
            let mut request = vec![0u8; len];
            AsyncReadExt::read_exact(&mut stream, &mut request)
                .await
                .unwrap();
            let alive = oshioki_protocol::AliveV1::for_request("req-1");
            let alive_frame =
                oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
                    .unwrap();
            AsyncWriteExt::write_all(&mut stream, &alive_frame)
                .await
                .unwrap();
            let unknown_frame = oshioki_protocol::socket_v1::encode_frame(
                br#"{"type":"future_kind","version":1,"request_id":"req-1"}"#,
            )
            .unwrap();
            AsyncWriteExt::write_all(&mut stream, &unknown_frame)
                .await
                .unwrap();
            let decision = DecisionV1::Deny(oshioki_protocol::DenyV1 {
                version: VERSION_V1,
                request_id: "req-1".into(),
                device_fingerprint: "fp".into(),
                signature: None,
            });
            let frame =
                oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&decision).unwrap())
                    .unwrap();
            AsyncWriteExt::write_all(&mut stream, &frame).await.unwrap();
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        match try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
            .await
            .expect("an unrecognized kind at the verdict position must not be a hard error")
        {
            SocketOutcome::Verdict(bytes) => {
                let decision =
                    decode_socket_command_decision(&bytes).expect("the real verdict still wins");
                assert!(matches!(decision, DecisionV1::Deny(_)));
            }
            other => panic!("expected the verdict past the unrecognized kind, got {other:?}"),
        }
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// If nothing but unrecognized kinds ever arrive at the verdict position,
    /// the outer deadline still ends the wait as unavailable, not a denial.
    /// Issue #66.
    #[tokio::test]
    async fn unrecognized_kinds_after_acknowledging_still_respect_the_deadline() {
        let dir = socket_test_dir("unknown-kind-verdict-deadline");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            AsyncReadExt::read_exact(&mut stream, &mut prefix)
                .await
                .unwrap();
            let len = u32::from_be_bytes(prefix) as usize;
            let mut request = vec![0u8; len];
            AsyncReadExt::read_exact(&mut stream, &mut request)
                .await
                .unwrap();
            let alive = oshioki_protocol::AliveV1::for_request("req-1");
            let alive_frame =
                oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
                    .unwrap();
            AsyncWriteExt::write_all(&mut stream, &alive_frame)
                .await
                .unwrap();
            let unknown_frame = oshioki_protocol::socket_v1::encode_frame(
                br#"{"type":"future_kind","version":1,"request_id":"req-1"}"#,
            )
            .unwrap();
            loop {
                if AsyncWriteExt::write_all(&mut stream, &unknown_frame)
                    .await
                    .is_err()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        let error = try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
            .await
            .expect_err("an endless stream of unrecognized kinds must still end at the deadline");
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert!(
            display_error(&error).contains("deadline exceeded"),
            "{error:#}"
        );
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Once an agent has acknowledged, a malformed verdict frame is a local
    /// software fault per #66/#68 -- not evidence that the request was
    /// answered -- so it leaves password fallback eligible instead of
    /// failing closed. An oversized claimed length is framing corruption
    /// (`decode_frame_len` refuses it before a payload is even read), so it
    /// is `Dropped` exactly like a hangup or a truncated frame -- the caller
    /// (`execute_request_at`) is the one that turns that into
    /// `CHECK_RC_UNAVAILABLE`. An empty payload is a well-formed frame whose
    /// content does not decode as anything, so it fails directly out of
    /// `try_agent_socket`. Routed through `execute_request_at` end to end,
    /// not reconstructed from the outcome, so this exercises the real
    /// `Dropped`/decode-fault arms rather than asserting a value this test
    /// built itself.
    #[tokio::test]
    async fn malformed_socket_verdict_after_ack_falls_back_to_password() {
        for (name, after_ack) in [
            (
                "oversized",
                u32::try_from(oshioki_protocol::socket_v1::MAX_FRAME_BYTES + 1)
                    .unwrap()
                    .to_be_bytes()
                    .to_vec(),
            ),
            ("empty", 0u32.to_be_bytes().to_vec()),
        ] {
            let (dir, request) = decided_test_dir(name);
            let socket_path = dir.join("agent.sock");
            socket_test_config_no_nats(&dir, Some(&socket_path));
            let listener = hangup_listener(&socket_path);
            let serve = tokio::spawn(acknowledged_then_stub(listener, after_ack));
            let error = execute_request_at(request, Duration::from_secs(30), &dir, false)
                .await
                .unwrap_err();
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "{name}: {error:#}"
            );
            serve.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The asymmetry this test guards against: a socket squatter must not be
    /// able to trade a clean hangup for a more favorable outcome by sending
    /// garbage instead. A post-ack `Frame::Eof` and a post-ack
    /// `Frame::Truncated` both carry zero evidence about the request, so
    /// `try_agent_socket` must produce the identical `SocketOutcome::Dropped`
    /// classification for both, and every caller's exit code for `Dropped`
    /// must therefore be identical too. Routed through `execute_request_at`
    /// end to end (not reconstructed from the outcome by the test) so this
    /// exercises the real `Dropped` arm rather than asserting a value this
    /// test built itself. Issues #66 and #68.
    #[tokio::test]
    async fn eof_and_truncated_after_ack_produce_the_same_outcome() {
        async fn dropped_exit_code(after_ack: Vec<u8>, name: &str) -> (i32, anyhow::Error) {
            let (dir, request) = decided_test_dir(name);
            let socket_path = dir.join("agent.sock");
            socket_test_config_no_nats(&dir, Some(&socket_path));
            let listener = hangup_listener(&socket_path);
            let serve = tokio::spawn(acknowledged_then_stub(listener, after_ack));
            let error = execute_request_at(request, Duration::from_secs(30), &dir, false)
                .await
                .unwrap_err();
            serve.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            let code = check_error_exit_code(&error);
            (code, error)
        }

        let (eof_code, eof_error) = dropped_exit_code(Vec::new(), "eof-drop").await;
        // A truncated frame: a length prefix claiming 32 bytes with none of
        // the payload sent.
        let (truncated_code, truncated_error) =
            dropped_exit_code(vec![0u8, 0u8, 0u8, 32u8], "truncated-drop").await;

        assert_eq!(
            eof_code, truncated_code,
            "eof: {eof_error:#}\ntruncated: {truncated_error:#}"
        );
        assert_eq!(eof_code, CHECK_RC_UNAVAILABLE, "{eof_error:#}");
    }

    #[tokio::test]
    async fn silent_agent_fails_closed_without_fallback() {
        let dir = socket_test_dir("silent");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        assert!(matches!(
            try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
                .await
                .unwrap(),
            SocketOutcome::Silent(SocketSilence::NoAck { .. })
        ));
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A connected socket that never acknowledges is bounded by the short
    /// daemon liveness timeout, even when the approval deadline is long.
    #[tokio::test]
    async fn no_ack_socket_does_not_consume_the_approval_deadline() {
        let dir = socket_test_dir("no-ack-timeout");
        let socket_path = dir.join("agent.sock");
        socket_test_config(&dir, Some(&socket_path));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let started = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let outcome = try_agent_socket(&dir, "req-1", b"ping", deadline, &test_progress())
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(6));
        assert!(matches!(
            outcome,
            SocketOutcome::Silent(SocketSilence::NoAck { .. })
        ));
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A missing config.env names the file, not just the OS error: this
    /// read opens every hook invocation on a half-installed host.
    #[test]
    fn missing_config_env_names_the_file() {
        let dir = socket_test_dir("missing-env");
        let error = transports_from(&dir).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("config.env"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn transports_direct_requires_a_valid_origin_and_exclusive_remote_config() {
        let dir = socket_test_dir("direct-transport");
        let config = dir.join("config.env");
        std::fs::write(
            &config,
            "OSHIOKI_TRANSPORT=tailscale\nOSHIOKI_AGENT_SOCKET=/tmp/local.sock\n",
        )
        .unwrap();
        assert!(transports_from(&dir).is_err());
        let origin = "https://approvals.example.ts.net:18444";
        let mut hook = enrollment_config(origin);
        hook.rp_id = "approvals.example.ts.net".to_owned();
        std::fs::write(dir.join("hook.json"), serde_json::to_vec(&hook).unwrap()).unwrap();
        let transports = transports_from(&dir).unwrap();
        assert!(transports.socket.is_some());
        assert_eq!(
            transports.remote,
            Some(RemoteTarget::Tailscale(origin.into()))
        );
        assert!(
            transport_from(&dir).await.is_err(),
            "a missing owner must fail closed"
        );
        registry::enrollment_owner(&dir).unwrap();
        transport_from(&dir).await.unwrap();
        std::fs::write(
            &config,
            "OSHIOKI_TRANSPORT=tailscale\nNATS_URL=nats://127.0.0.1:4222\n",
        )
        .unwrap();
        assert!(transports_from(&dir).is_err());
        assert!(transport_from(&dir).await.is_err());
        std::fs::write(
            &config,
            "OSHIOKI_TRANSPORT=unknown\nNATS_URL=nats://127.0.0.1:4222\n",
        )
        .unwrap();
        assert!(transports_from(&dir).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A config naming neither transport fails before any request is built,
    /// not at the first sudo afterwards.
    #[test]
    fn transports_rejects_an_empty_transport_set() {
        let dir = socket_test_dir("no-transports");
        std::fs::write(dir.join("config.env"), "OSHIOKI_ALLOW_PLAINTEXT_NATS=1\n").unwrap();
        let error = transports_from(&dir).unwrap_err();
        assert!(
            format!("{error:#}").contains("no approval transports configured"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each transport alone is a complete set: socket-only names no NATS,
    /// NATS-only names no socket.
    #[test]
    fn transports_accepts_each_transport_alone() {
        let dir = socket_test_dir("socket-only");
        socket_test_config_no_nats(&dir, Some(Path::new("/tmp/agent.sock")));
        let transports = transports_from(&dir).unwrap();
        assert!(transports.socket.is_some());
        assert!(transports.remote.is_none());
        let _ = std::fs::remove_dir_all(&dir);

        let dir = socket_test_dir("nats-only");
        socket_test_config(&dir, None);
        let transports = transports_from(&dir).unwrap();
        assert!(transports.socket.is_none());
        assert_eq!(
            transports.remote,
            Some(RemoteTarget::Nats("nats://127.0.0.1:4222".into()))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Error text names the server without the secret.
    #[test]
    fn nats_display_url_redacts_credentials() {
        assert_eq!(
            nats_display_url("nats://oshioki:s3cret@127.0.0.1:4222"),
            "nats://127.0.0.1:4222"
        );
        assert_eq!(
            nats_display_url("tls://nats.example.com:4222"),
            "tls://nats.example.com:4222"
        );
        assert_eq!(nats_display_url("nats://[::1]:4222"), "nats://[::1]:4222");
        assert_eq!(
            nats_display_url("oshioki:s3cret@nats.example.com:4222"),
            "<invalid NATS URL>"
        );
        let noisy = sanitize_terminal_text(&format!(
            "tls://oshioki:s3cret@nats.example.com:4222\u{001b}[2K{}",
            "x".repeat(MAX_TERMINAL_ERROR_BYTES)
        ));
        assert!(!noisy.contains("s3cret"));
        assert!(!noisy.contains('\u{001b}'));
        assert!(noisy.ends_with("..."));
        assert!(noisy.len() <= MAX_TERMINAL_ERROR_BYTES);
        assert_eq!(
            sanitize_terminal_text("connect to oshioki:s3cret@nats.example.com:4222 failed"),
            "connect to <redacted>@nats.example.com:4222 failed"
        );
        assert_eq!(
            sanitize_terminal_text("connect to sometoken@nats.example.com:4222 failed"),
            "connect to <redacted>@nats.example.com:4222 failed"
        );

        // Truncation caps UTF-8 byte length on a char boundary, not char count.
        for sample in ["漢".repeat(4096), "🔥".repeat(4096)] {
            let truncated = sanitize_terminal_text(&sample);
            assert!(
                truncated.len() <= MAX_TERMINAL_ERROR_BYTES,
                "len {} exceeded byte cap {}",
                truncated.len(),
                MAX_TERMINAL_ERROR_BYTES
            );
            assert!(truncated.ends_with("..."));
        }
    }

    /// Credentials are both-or-neither: one without the other is a config
    /// error, while neither reaches the URL policy check untouched.
    #[tokio::test]
    async fn nats_creds_are_both_or_neither() {
        let dir = socket_test_dir("half-creds");
        std::fs::write(
            dir.join("config.env"),
            "NATS_URL=nats://127.0.0.1:4222\nNATS_USER=u\n",
        )
        .unwrap();
        let Err(error) = transport_from(&dir).await else {
            panic!("half-credentials unexpectedly connected")
        };
        assert!(
            format!("{error:#}").contains("both or neither"),
            "{error:#}"
        );
        std::fs::write(dir.join("config.env"), "NATS_URL=nats://203.0.1.1:4222\n").unwrap();
        let Err(error) = transport_from(&dir).await else {
            panic!("plaintext NATS unexpectedly connected")
        };
        assert!(
            format!("{error:#}").contains("refusing plaintext"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A directory with one pinned device and a request to decide, for the
    /// request-level transport tests below.
    fn decided_test_dir(name: &str) -> (PathBuf, RequestV1) {
        let dir = socket_test_dir(name);
        let (device, _) = deny_test_device();
        write_registry_to(
            &dir,
            &DeviceRegistryV1 {
                version: VERSION_V1,
                devices: vec![device],
            },
        )
        .unwrap();
        (dir, build_synthetic_request())
    }

    /// A stub agent that takes the connection, reads the request, and hangs
    /// up without an acknowledgement. Reading first matters: the hook always
    /// writes before reading, and a peer that vanishes before the write lands
    /// reads as no agent rather than an unavailable daemon.
    /// Takes an already-bound listener so the bind cannot race the hook's
    /// connect. Returns when the hook's side is done.
    async fn hangup_stub(listener: tokio::net::UnixListener) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut drain = Vec::new();
        let _ = AsyncReadExt::read_to_end(&mut stream, &mut drain).await;
        drop(stream);
    }

    /// A peer that acknowledges and then disconnects has taken responsibility
    /// for the request. The hook treats that unexpected post-ack EOF as a
    /// denial instead of falling back to another approval path.
    async fn acknowledged_hangup_stub(listener: tokio::net::UnixListener) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
        stream.read_exact(&mut prefix).await.unwrap();
        let length = oshioki_protocol::socket_v1::decode_frame_len(prefix).unwrap();
        let mut request = vec![0u8; length];
        stream.read_exact(&mut request).await.unwrap();
        let request: oshioki_protocol::RequestEnvelopeV1 =
            serde_json::from_slice(&request).unwrap();
        let alive = oshioki_protocol::AliveV1::for_request(&request.request_id);
        let frame = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
            .unwrap();
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
    }

    /// Binds a stub socket synchronously, before the hook can connect, and
    /// returns the listener for [`hangup_stub`].
    fn hangup_listener(socket_path: &Path) -> tokio::net::UnixListener {
        tokio::net::UnixListener::bind(socket_path).unwrap()
    }

    /// A stub agent that acknowledges the real request (reading it off the
    /// wire so the acknowledgement's `request_id` actually matches) and then
    /// writes `after_ack` before disconnecting. Empty `after_ack` is a clean
    /// post-ack hangup (`Frame::Eof`); a partial length prefix is a
    /// truncated frame; an oversized claimed length is framing corruption
    /// `decode_frame_len` refuses; a valid zero-length frame is a
    /// well-formed frame whose content does not decode as anything. Every
    /// one of these is a host-local fault per issues #66 and #68.
    async fn acknowledged_then_stub(listener: tokio::net::UnixListener, after_ack: Vec<u8>) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
        stream.read_exact(&mut prefix).await.unwrap();
        let length = oshioki_protocol::socket_v1::decode_frame_len(prefix).unwrap();
        let mut request = vec![0u8; length];
        stream.read_exact(&mut request).await.unwrap();
        let request: oshioki_protocol::RequestEnvelopeV1 =
            serde_json::from_slice(&request).unwrap();
        let alive = oshioki_protocol::AliveV1::for_request(&request.request_id);
        let frame = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
            .unwrap();
        stream.write_all(&frame).await.unwrap();
        if !after_ack.is_empty() {
            stream.write_all(&after_ack).await.unwrap();
        }
        stream.flush().await.unwrap();
    }

    /// Socket-only hangup denies at once with no NATS attempt: nothing else
    /// could answer, so waiting out the deadline would only stall the sudo.
    #[tokio::test]
    async fn socket_only_hangup_denies_without_touching_nats() {
        let (dir, request) = decided_test_dir("hangup-deny");
        let socket_path = dir.join("agent.sock");
        socket_test_config_no_nats(&dir, Some(&socket_path));
        let serve = tokio::spawn(hangup_stub(hangup_listener(&socket_path)));
        let started = std::time::Instant::now();
        let error = execute_request_at(request, Duration::from_secs(30), &dir, false)
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(6));
        assert!(
            format!("{error:#}").contains("no NATS fallback configured"),
            "{error:#}"
        );
        assert!(
            format!("{error:#}").contains("daemon not responding"),
            "{error:#}"
        );
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A post-ack hangup on the command-approval lane now agrees with the
    /// authentication lane (`an_acknowledged_socket_that_drops_is_unavailable`):
    /// an agent that acknowledged and then produced no confirmed verdict is a
    /// host-local fault, not a denial. Making the command lane keep denying
    /// this while a truncated frame after the same acknowledgement fell back
    /// would let a socket squatter trade an honest hangup for a more
    /// favorable outcome by sending garbage instead. Issues #66 and #68.
    #[tokio::test]
    async fn post_ack_socket_hangup_falls_back_to_password() {
        let (dir, request) = decided_test_dir("post-ack-hangup-deny");
        let socket_path = dir.join("agent.sock");
        socket_test_config_no_nats(&dir, Some(&socket_path));
        let serve = tokio::spawn(acknowledged_hangup_stub(hangup_listener(&socket_path)));
        let started = std::time::Instant::now();
        let error = execute_request_at(request, Duration::from_secs(30), &dir, false)
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(6));
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            format!("{error:#}").contains("closed after acknowledging"),
            "{error:#}"
        );
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Socket-only with nothing on the socket names the path it tried.
    #[tokio::test]
    async fn socket_only_missing_agent_names_the_socket() {
        let (dir, request) = decided_test_dir("no-agent-deny");
        let socket_path = dir.join("agent.sock");
        socket_test_config_no_nats(&dir, Some(&socket_path));
        let error = execute_request_at(request, Duration::from_secs(30), &dir, false)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("no agent on"), "{error:#}");
        assert!(
            format!("{error:#}").contains("no NATS fallback configured"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With NATS configured but unreachable, the fallback failure names the
    /// server and the failed step instead of leaking a library error.
    #[tokio::test]
    async fn nats_fallback_connect_failure_names_the_server() {
        let (dir, request) = decided_test_dir("nats-down");
        let socket_path = dir.join("agent.sock");
        let port = closed_loopback_port();
        std::fs::write(
            dir.join("config.env"),
            format!(
                "NATS_URL=nats://127.0.0.1:{port}\nNATS_USER=u\nNATS_PASS=p\nOSHIOKI_AGENT_SOCKET={}\n",
                socket_path.display()
            ),
        )
        .unwrap();
        let serve = tokio::spawn(hangup_stub(hangup_listener(&socket_path)));
        let started = std::time::Instant::now();
        let error = execute_request_at(request, Duration::from_secs(30), &dir, false)
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(6));
        let text = format!("{error:#}");
        assert!(
            text.contains(&format!("NATS fallback to nats://127.0.0.1:{port} failed")),
            "{text}"
        );
        assert!(!text.contains("NATS_PASS"), "{text}");
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A peer that only ever sends unknown-kind frames before acknowledging
    /// must not be able to hold the socket for the whole approval deadline
    /// by drip-feeding them faster than a per-iteration timeout: the ack
    /// phase is one fixed `DAEMON_ACK_TIMEOUT` window from the first read,
    /// so running it out is `NoAck`, and (unlike the old `Err` this used to
    /// return) `execute_request_at` still tries NATS afterwards. Issue #66.
    #[tokio::test]
    async fn unrecognized_kinds_past_the_ack_timeout_still_try_nats() {
        let (dir, request) = decided_test_dir("unknown-kind-ack-timeout");
        let socket_path = dir.join("agent.sock");
        let port = closed_loopback_port();
        std::fs::write(
            dir.join("config.env"),
            format!(
                "NATS_URL=nats://127.0.0.1:{port}\nOSHIOKI_AGENT_SOCKET={}\n",
                socket_path.display()
            ),
        )
        .unwrap();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let serve = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            AsyncReadExt::read_exact(&mut stream, &mut prefix)
                .await
                .unwrap();
            let len = u32::from_be_bytes(prefix) as usize;
            let mut request = vec![0u8; len];
            AsyncReadExt::read_exact(&mut stream, &mut request)
                .await
                .unwrap();
            let unknown_frame = oshioki_protocol::socket_v1::encode_frame(
                br#"{"type":"future_kind","version":1,"request_id":"req-1"}"#,
            )
            .unwrap();
            // Every 300ms is faster than any single read's own timeout would
            // be if it were still capped per iteration, so this only ends at
            // DAEMON_ACK_TIMEOUT if the ack budget is a fixed window rather
            // than reset on every frame.
            for _ in 0..12 {
                if AsyncWriteExt::write_all(&mut stream, &unknown_frame)
                    .await
                    .is_err()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
        let started = std::time::Instant::now();
        let error = execute_request_at(request, Duration::from_secs(30), &dir, false)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed >= DAEMON_ACK_TIMEOUT,
            "ack timeout fired early: {elapsed:?}"
        );
        assert!(
            elapsed < DAEMON_ACK_TIMEOUT + Duration::from_secs(3),
            "ack timeout should fire close to DAEMON_ACK_TIMEOUT, not wait out all 12 frames: {elapsed:?}"
        );
        let text = format!("{error:#}");
        assert!(
            text.contains(&format!("NATS fallback to nats://127.0.0.1:{port} failed")),
            "NoAck must still try NATS: {text}"
        );
        serve.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Native-only NATS approvals do not need the browser hook configuration.
    /// Keeping this path independent matters because a native installation can
    /// be configured before its browser origin exists.
    #[tokio::test]
    async fn native_nats_fallback_does_not_require_browser_config() {
        let Ok(server_bin) = which_nats_server() else {
            eprintln!("nats-server not on PATH; skipping");
            return;
        };
        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let url = format!("nats://127.0.0.1:{port}");
        let child = std::process::Command::new(&server_bin)
            .args(["-a", "127.0.0.1", "-p", &port.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn nats-server");
        let _server = KillOnDrop(child);
        let started = std::time::Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "nats-server never became ready"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let dir = socket_test_dir("native-no-browser-config");
        std::fs::write(dir.join("config.env"), format!("NATS_URL={url}\n")).unwrap();
        let request = build_synthetic_request();
        let error = remote_fallback(
            &dir,
            &request,
            b"{}".to_vec(),
            tokio::time::Instant::now() + Duration::from_secs(5),
            &RemoteTarget::Nats(url.clone()),
            RemoteFallbackOptions {
                announce_url: true,
                has_browser_recipient: false,
            },
            test_progress(),
        )
        .await
        .err()
        .expect("the fallback must fail");
        let text = format!("{error:#}");
        assert!(!text.contains("hook.json"), "{text}");
        assert!(text.contains("daemon acknowledgement timeout"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A browser-capable request still fails promptly when its relay is down:
    /// the browser delivery receipt is an extension of native liveness only
    /// after a real server response, never a reason to wait ninety seconds
    /// for a server that cannot be reached.
    #[tokio::test]
    async fn browser_fallback_without_a_server_fails_fast() {
        let dir = socket_test_dir("browser-nats-down");
        let port = closed_loopback_port();
        std::fs::write(
            dir.join("config.env"),
            format!("NATS_URL=nats://127.0.0.1:{port}\nNATS_USER=u\nNATS_PASS=p\n"),
        )
        .unwrap();
        let request = build_synthetic_request();
        let started = std::time::Instant::now();
        let error = remote_fallback(
            &dir,
            &request,
            b"{}".to_vec(),
            tokio::time::Instant::now() + Duration::from_secs(90),
            &RemoteTarget::Nats(format!("nats://127.0.0.1:{port}")),
            RemoteFallbackOptions {
                announce_url: false,
                has_browser_recipient: true,
            },
            test_progress(),
        )
        .await
        .err()
        .expect("the fallback must fail");
        assert!(started.elapsed() < Duration::from_secs(6));
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(format!("{error:#}").contains("NATS fallback"), "{error:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A loopback TCP port nothing listens on: binding then dropping leaves
    /// a port the fallback connect refuses fast.
    fn closed_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        listener.local_addr().expect("read the bound port").port()
    }

    fn socket_test_config_no_nats(dir: &Path, socket: Option<&Path>) {
        let mut config = String::new();
        if let Some(socket) = socket {
            config.push_str("OSHIOKI_AGENT_SOCKET=");
            config.push_str(&socket.display().to_string());
            config.push('\n');
        }
        std::fs::write(dir.join("config.env"), config).unwrap();
    }
    /// A DENY carried by the mock transport fails the request, exactly the
    /// observable contract the hook must honor: the mock proves the seam
    /// carries the verdict through without the wire.
    #[tokio::test]
    async fn mock_transport_carries_a_deny() {
        let (device, signing) = deny_test_device();
        let mut request = build_synthetic_request();
        request.request_id = "req-1".into();
        let transport = oshioki_transport::MockTransport::new();
        transport.push_verdict(DecisionV1::Deny(deny_for(&signing, "req-1", &device)));
        let decision = transport
            .request_decision(
                "nas",
                "req-1",
                b"{}".to_vec(),
                Duration::from_secs(1),
                false,
                test_progress(),
            )
            .await
            .unwrap()
            .next()
            .await
            .unwrap()
            .unwrap();
        let error = apply_decision(
            decision,
            DecisionLane::Remote,
            &request,
            &[],
            &[device],
            &HashMap::new(),
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("explicitly denied"), "{error:#}");
    }

    #[tokio::test]
    async fn filter_deny_verifies_ecdh_mac_and_rejects_forgeries() {
        let box_secret = x25519_dalek::StaticSecret::from([42; 32]);
        let box_public = x25519_dalek::PublicKey::from(&box_secret).to_bytes();
        let (mut device, _) = deny_test_device();
        device.box_public_key = URL_SAFE_NO_PAD.encode(box_public);
        device.fingerprint = oshioki_protocol::device_fingerprint(
            &oshioki_protocol::decode_base64url(&device.credential_id).unwrap(),
            &oshioki_protocol::decode_base64url(&device.credential_public_key).unwrap(),
            &box_public,
        );

        let request = build_synthetic_request();
        assert!(request.supports_filter_deny);
        let raw = request.raw_json().unwrap();
        let (envelope, filter_keys) =
            seal_request_with_filter_keys(&request, &raw, std::slice::from_ref(&device)).unwrap();
        let (opened_raw, agent_key) =
            oshioki_protocol::unseal_v1_with_filter_key(&envelope.sealed[0], &box_secret).unwrap();
        let denial = oshioki_protocol::build_filter_deny_v1(
            &agent_key,
            &opened_raw,
            &request.request_id,
            &device.fingerprint,
            "jev",
            "Refused: destructive path.",
        )
        .unwrap();

        let error = apply_decision(
            DecisionV1::FilterDeny(denial.clone()),
            DecisionLane::Remote,
            &request,
            &raw,
            std::slice::from_ref(&device),
            &filter_keys,
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED);
        assert!(
            error
                .to_string()
                .contains("denied by safety filter (jev): Refused: destructive path."),
            "{error:#}"
        );

        // Tampered feedback must be treated as InvalidDecision (never a hard denial).
        let mut forged = denial;
        forged.feedback.push('!');
        let forged_err = apply_decision(
            DecisionV1::FilterDeny(forged),
            DecisionLane::Remote,
            &request,
            &raw,
            std::slice::from_ref(&device),
            &filter_keys,
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&forged_err), "{forged_err:#}");
    }

    #[test]
    fn build_request_extracts_reason_and_origin_from_session_prefix() {
        let values = vec![
            ("meta.env_complete".into(), "1".into()),
            (
                "meta.protocol_version".into(),
                PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION.to_string(),
            ),
            ("meta.env_count".into(), "1".into()),
            ("info.command".into(), "/usr/bin/systemctl".into()),
            ("info.cwd".into(), "/etc/caddy".into()),
            ("info.runas_uid".into(), "0".into()),
            ("caller.user".into(), "codex".into()),
            ("caller.uid".into(), "501".into()),
            ("argv.1".into(), "/usr/bin/systemctl".into()),
            ("argv.2".into(), "reload".into()),
            ("argv.3".into(), "caddy".into()),
            ("env.PATH".into(), "/usr/bin:/bin".into()),
            (
                "session.OSHIOKI_REASON".into(),
                "Reload caddy after TLS update".into(),
            ),
            ("session.OSHIOKI_ORIGIN_KIND".into(), "rex".into()),
            (
                "session.OSHIOKI_ORIGIN_TARGET".into(),
                "block:01a2ba93-8f93-77e0-8247-54575521644e".into(),
            ),
        ];
        let request = build_request(&values).unwrap();
        assert_eq!(
            request.reason.as_deref(),
            Some("Reload caddy after TLS update")
        );
        assert_eq!(
            request.origin,
            Some(OriginRefV1 {
                kind: "rex".into(),
                target: "block:01a2ba93-8f93-77e0-8247-54575521644e".into(),
            })
        );
        assert!(request.supports_filter_deny);
    }

    /// A device-signed native approval carried by the mock transport
    /// approves against the pinned record: the seam carries the verdict and
    /// the hook's cryptographic check admits it.
    #[tokio::test]
    async fn mock_transport_carries_a_signed_approval() {
        use p256::ecdsa::signature::Signer as _;
        let (device, signing) = deny_test_device();
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let challenge = oshioki_protocol::v1::approve_challenge(&raw);
        let signature: p256::ecdsa::Signature = signing.sign(&challenge);
        let directory = std::env::temp_dir().join(format!("oshioki-signed-{}", Uuid::new_v4()));
        write_registry_to(
            &directory,
            &DeviceRegistryV1 {
                version: VERSION_V1,
                devices: vec![device.clone()],
            },
        )
        .unwrap();
        let approval = DecisionV1::ApproveNative(oshioki_protocol::ApproveNativeV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        });
        let transport = oshioki_transport::MockTransport::new();
        transport.push_verdict(approval);
        let decision = transport
            .request_decision(
                "nas",
                &request.request_id,
                raw.clone(),
                Duration::from_secs(1),
                false,
                test_progress(),
            )
            .await
            .unwrap()
            .next()
            .await
            .unwrap()
            .unwrap();
        apply_decision(
            decision,
            DecisionLane::Remote,
            &request,
            &raw,
            std::slice::from_ref(&device),
            &HashMap::new(),
            0,
            &directory,
        )
        .await
        .expect("signed approval must approve");
        fs::remove_dir_all(directory).unwrap();
    }

    /// The one supported mechanism: a `session.OSHIOKI_SESSION` bound value
    /// (the plugin's prefix for a label pulled from the caller's
    /// pre-`env_reset` environment) becomes the resolved session label.
    #[test]
    fn session_label_reads_bound_session_prefix() {
        let values = vec![("session.OSHIOKI_SESSION".into(), "explicit-session".into())];
        assert_eq!(session_label(&values), Some("explicit-session".into()));
    }

    /// `env.OSHIOKI_SESSION` — the post-`env_reset` environment the command
    /// actually executes with — is never read as a session label; only the
    /// `session.` prefix the plugin binds from `submit_envp` counts. A
    /// stray `env.OSHIOKI_SESSION` (e.g. from `env_keep` or a command that
    /// sets it explicitly) must not be mistaken for the caller's label.
    #[test]
    fn session_label_ignores_env_prefixed_oshioki_session() {
        let values = vec![("env.OSHIOKI_SESSION".into(), "not-a-label".into())];
        assert_eq!(session_label(&values), None);
    }

    /// An empty `session.OSHIOKI_SESSION` value does not win; the resolver
    /// falls through to nothing (the agent's own fallbacks then apply).
    #[test]
    fn session_label_treats_empty_value_as_absent() {
        let values = vec![("session.OSHIOKI_SESSION".into(), String::new())];
        assert_eq!(session_label(&values), None);
    }

    /// No `session.OSHIOKI_SESSION` entry at all yields no label.
    #[test]
    fn session_label_absent_yields_none() {
        let values: Vec<(String, String)> = vec![];
        assert_eq!(session_label(&values), None);
    }

    /// When `session.OSHIOKI_SESSION` is bound more than once, the last
    /// value wins, matching every other bound-value lookup in the hook.
    #[test]
    fn session_label_last_value_wins_on_duplicate() {
        let values = vec![
            ("session.OSHIOKI_SESSION".into(), "first".into()),
            ("session.OSHIOKI_SESSION".into(), "second".into()),
        ];
        assert_eq!(session_label(&values), Some("second".into()));
    }

    /// `normalize_session_label` trims whitespace, rejects control
    /// characters, and caps length at 64 characters.
    #[test]
    fn normalize_session_label_bounds_and_trims() {
        assert_eq!(normalize_session_label("  claude  "), Some("claude".into()));
        assert_eq!(normalize_session_label(""), None);
        assert_eq!(normalize_session_label("   "), None);
        assert_eq!(
            normalize_session_label(&"x".repeat(64)),
            Some("x".repeat(64))
        );
        assert_eq!(normalize_session_label(&"x".repeat(65)), None);
        assert_eq!(normalize_session_label("bad\u{0007}name"), None);
    }
}

/// Tests for the private PAM `authenticate` verb. They pin the three things
/// `pam/README.md` makes load-bearing: what this helper accepts on stdin,
/// what it puts in a signed request, and the exit class of every way it can
/// stop short of a verified hardware assertion.
#[cfg(test)]
mod auth_tests {
    include!("revocation_tests.rs");

    use super::*;
    use oshioki_protocol::auth_v1::{AuthApproveNativeV1, auth_challenge};
    use p256::ecdsa::{SigningKey, signature::Signer as _};

    fn pam_json(overrides: &str) -> String {
        format!(
            concat!(
                r#"{{"pam_protocol_version":2,"principal":{{"name":"root"}},"#,
                r#""invoking":{{"name":"alice"}},"service":"sudo","tty":"/dev/pts/3","#,
                r#""process_pid":4242,{}}}"#
            ),
            overrides
        )
    }

    fn argv_json(available: bool, truncated: bool, values: &str) -> String {
        pam_json(&format!(
            r#""submitted_argv":{{"available":{available},"truncated":{truncated},"values":[{values}]}}"#
        ))
    }

    fn identities() -> ResolvedIdentitiesV1 {
        ResolvedIdentitiesV1 {
            pam_uid: 0,
            invoking_uid: 1000,
            invoking_user: Some("alice".into()),
        }
    }

    /// A pinned Secure Enclave device and its private key, so a test can
    /// produce the one signature `apply_auth_decision` will accept.
    fn auth_test_device() -> (DevicePublicRecordV1, SigningKey) {
        let signing = SigningKey::from_slice(&[41; 32]).unwrap();
        let public = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let credential_id = oshioki_protocol::native_credential_id(&public);
        let fingerprint = oshioki_protocol::device_fingerprint(&credential_id, &public, &[42; 32]);
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::SecureEnclave,
            fingerprint,
            credential_id: URL_SAFE_NO_PAD.encode(&credential_id),
            credential_public_key: URL_SAFE_NO_PAD.encode(&public),
            box_public_key: URL_SAFE_NO_PAD.encode([42; 32]),
            label: "auth-test".into(),
            api_token_hash: URL_SAFE_NO_PAD.encode([43; 32]),
            sign_count: 0,
            active: true,
        };
        device.validate().unwrap();
        (device, signing)
    }

    /// A pinned `WebAuthn` device and its private key, built the same way
    /// `protocol/src/auth_v1.rs`'s own tests build one: a COSE P-256 public
    /// key as the credential key, so `cose_p256_verifying_key` accepts it.
    fn webauthn_test_device() -> (DevicePublicRecordV1, SigningKey) {
        let signing = SigningKey::from_slice(&[61; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let cose = vec![
            (
                ciborium::Value::Integer(1.into()),
                ciborium::Value::Integer(2.into()),
            ),
            (
                ciborium::Value::Integer(3.into()),
                ciborium::Value::Integer((-7).into()),
            ),
            (
                ciborium::Value::Integer((-1).into()),
                ciborium::Value::Integer(1.into()),
            ),
            (
                ciborium::Value::Integer((-2).into()),
                ciborium::Value::Bytes(point.x().unwrap().to_vec()),
            ),
            (
                ciborium::Value::Integer((-3).into()),
                ciborium::Value::Bytes(point.y().unwrap().to_vec()),
            ),
        ];
        let mut cose_bytes = Vec::new();
        ciborium::ser::into_writer(&ciborium::Value::Map(cose), &mut cose_bytes).unwrap();
        let credential_id = vec![62; 32];
        let box_public = [63; 32];
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::Webauthn,
            fingerprint: oshioki_protocol::device_fingerprint(
                &credential_id,
                &cose_bytes,
                &box_public,
            ),
            credential_id: URL_SAFE_NO_PAD.encode(&credential_id),
            credential_public_key: URL_SAFE_NO_PAD.encode(&cose_bytes),
            box_public_key: URL_SAFE_NO_PAD.encode(box_public),
            label: "webauthn-test".into(),
            api_token_hash: URL_SAFE_NO_PAD.encode([64; 32]),
            sign_count: 0,
            active: true,
        };
        device.validate().unwrap();
        (device, signing)
    }

    const TEST_RP_ID: &str = "sudo.example";
    const TEST_ORIGIN: &str = "https://sudo.example";

    /// Writes the `hook.json` `verify_webauthn_authentication_v1` reads for
    /// the expected origin and RP id.
    fn seed_hook_config(directory: &Path) {
        let config = HookConfigV1 {
            version: VERSION_V1,
            origin: TEST_ORIGIN.into(),
            rp_id: TEST_RP_ID.into(),
            server_base_url: TEST_ORIGIN.into(),
        };
        atomic_write_json(&directory.join("hook.json"), &config, 0o600).unwrap();
    }

    /// One assertion as a browser would produce it: authenticator data over
    /// the RP id with the given flags and counter, plus client data binding
    /// the domain-separated auth challenge over the exact sealed bytes.
    fn webauthn_decision(
        signing: &SigningKey,
        device: &DevicePublicRecordV1,
        request_id: &str,
        raw: &[u8],
        sign_count: u32,
    ) -> AuthDecisionV1 {
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{TEST_ORIGIN}","crossOrigin":false}}"#,
            URL_SAFE_NO_PAD.encode(auth_challenge(raw)),
        );
        let mut authenticator_data = Sha256::digest(TEST_RP_ID.as_bytes()).to_vec();
        // User present and user verified, the two flags the verifier requires.
        authenticator_data.push(0x05);
        authenticator_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let signature: p256::ecdsa::Signature = signing.sign(&signed);
        AuthDecisionV1::AuthenticateWebauthn(oshioki_protocol::auth_v1::AuthApproveWebauthnV1 {
            version: AUTH_WIRE_VERSION,
            request_id: request_id.to_owned(),
            device_fingerprint: device.fingerprint.clone(),
            credential_id: device.credential_id.clone(),
            authenticator_data: URL_SAFE_NO_PAD.encode(&authenticator_data),
            client_data_json: URL_SAFE_NO_PAD.encode(client.as_bytes()),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der()),
        })
    }

    fn software_device() -> DevicePublicRecordV1 {
        let (mut device, _) = auth_test_device();
        device.kind = DeviceKindV1::Software;
        device
    }

    fn auth_request() -> AuthRequestV1 {
        let pam = parse_pam_request(argv_json(false, false, "").as_bytes()).unwrap();
        build_auth_request(&pam, &identities()).unwrap()
    }

    // --- stdin bounds -----------------------------------------------------

    /// A request exactly at the bound is read; one byte more is refused, and
    /// refused as unavailable rather than as a denial.
    #[test]
    fn stdin_is_bounded_at_the_pam_request_cap() {
        let mut at_bound = vec![b' '; MAX_PAM_REQUEST_BYTES];
        at_bound[0] = b'x';
        assert_eq!(
            read_pam_request_bytes(&mut at_bound.as_slice())
                .unwrap()
                .len(),
            MAX_PAM_REQUEST_BYTES
        );

        let over_bound = vec![b'x'; MAX_PAM_REQUEST_BYTES + 1];
        let error = read_pam_request_bytes(&mut over_bound.as_slice()).unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(display_error(&error).contains("exceeds"), "{error:#}");
    }

    /// An empty stdin is a module that never framed a request, not a denial.
    #[test]
    fn empty_stdin_is_unavailable() {
        let error = read_pam_request_bytes(&mut [].as_slice()).unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
    }

    /// Malformed JSON never becomes an authentication answer either way.
    #[test]
    fn malformed_json_is_unavailable() {
        let error = parse_pam_request(b"{\"pam_protocol_version\":").unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
    }

    /// Identity or service text the module could not supply is unavailable,
    /// never a success.
    #[test]
    fn empty_identity_text_is_unavailable() {
        for overrides in [
            r#""principal":{"name":""}"#,
            r#""invoking":{"name":""}"#,
            r#""service":"""#,
        ] {
            let raw = format!(
                r#"{{"pam_protocol_version":2,"principal":{{"name":"root"}},"invoking":{{"name":"alice"}},"service":"sudo","process_pid":1,{overrides}}}"#
            );
            let error = parse_pam_request(raw.as_bytes()).unwrap_err();
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "{overrides}"
            );
        }
    }

    // --- protocol version -------------------------------------------------

    /// Every version but 2 is refused as unavailable, on the argument and in
    /// the request body. A version this helper cannot speak is not evidence
    /// about the operator, so it must never be a denial and never a success.
    #[tokio::test]
    async fn only_protocol_version_two_is_accepted() {
        for version in [0_u8, 1, 3, 255] {
            let error = cmd_authenticate(version, None).await.unwrap_err();
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "argv version {version}"
            );
            assert!(
                display_error(&error).contains("unsupported PAM helper protocol version"),
                "{error:#}"
            );

            let raw = format!(
                r#"{{"pam_protocol_version":{version},"principal":{{"name":"root"}},"invoking":{{"name":"alice"}},"service":"sudo","process_pid":1}}"#
            );
            let error = parse_pam_request(raw.as_bytes()).unwrap_err();
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "body version {version}"
            );
        }
    }

    /// The verb parses the private argument list `pam/README.md` fixes, and
    /// the liveness descriptor stays optional.
    #[test]
    fn the_authenticate_verb_parses_the_private_argument_list() {
        let cli = Cli::try_parse_from([
            "oshioki",
            "authenticate",
            "--pam-protocol-version",
            "2",
            "--pam-liveness-fd",
            "7",
        ])
        .unwrap();
        let Verb::Authenticate {
            pam_protocol_version,
            pam_liveness_fd,
        } = cli.verb
        else {
            panic!("unexpected verb")
        };
        assert_eq!(pam_protocol_version, 2);
        assert_eq!(pam_liveness_fd, Some(7));

        let cli = Cli::try_parse_from(["oshioki", "authenticate", "--pam-protocol-version", "2"])
            .unwrap();
        let Verb::Authenticate {
            pam_liveness_fd, ..
        } = cli.verb
        else {
            panic!("unexpected verb")
        };
        assert_eq!(pam_liveness_fd, None);
    }

    // --- request mapping --------------------------------------------------

    /// The trusted half carries exactly what PAM and this root helper know:
    /// the host, the service, both identities, and the tty. Nothing about the
    /// final sudo execution is claimed there.
    #[test]
    fn the_trusted_context_mirrors_the_pam_request() {
        let request = auth_request();
        request.validate().unwrap();
        assert_eq!(request.message_type, AUTH_REQUEST_TYPE);
        assert_eq!(request.version, AUTH_WIRE_VERSION);
        assert_eq!(request.trusted.host, hostname());
        assert_eq!(request.trusted.service, "sudo");
        assert_eq!(request.trusted.pam_user, "root");
        assert_eq!(request.trusted.pam_uid, 0);
        assert_eq!(request.trusted.invoking_uid, 1000);
        assert_eq!(request.trusted.invoking_user.as_deref(), Some("alice"));
        assert_eq!(request.trusted.tty.as_deref(), Some("/dev/pts/3"));
        assert!(request.expires_at > request.issued_at);
        // Neither is derivable from PAM, so neither is invented.
        assert_eq!(request.submitted.session, None);
        assert_eq!(request.submitted.agent_label, None);
    }

    /// An empty tty is absent context, not an empty string on the wire.
    #[test]
    fn an_empty_tty_is_absent() {
        let raw = r#"{"pam_protocol_version":2,"principal":{"name":"root"},"invoking":{"name":"alice"},"service":"sudo","tty":"","process_pid":1}"#;
        let pam = parse_pam_request(raw.as_bytes()).unwrap();
        let request = build_auth_request(&pam, &identities()).unwrap();
        assert_eq!(request.trusted.tty, None);
    }

    /// An unreadable argument vector maps to `Unavailable`: the module saw
    /// nothing, so the request claims nothing.
    #[test]
    fn an_unreadable_argv_is_unavailable_context() {
        let pam = parse_pam_request(argv_json(false, false, "").as_bytes()).unwrap();
        let request = build_auth_request(&pam, &identities()).unwrap();
        assert_eq!(request.submitted.invocation, AuthInvocationV1::Unavailable);

        // A module that reports values alongside `available: false` still
        // gets `Unavailable`: the flag is the claim, not the array.
        let pam = parse_pam_request(argv_json(false, false, r#""sudo","ls""#).as_bytes()).unwrap();
        let request = build_auth_request(&pam, &identities()).unwrap();
        assert_eq!(request.submitted.invocation, AuthInvocationV1::Unavailable);
    }

    /// A readable argument vector maps to `Truncated`, never `Available`.
    /// `Available` promises a command and a working directory, and PAM gives
    /// this helper neither; the observed arguments are carried as-is with the
    /// missing fields left empty.
    #[test]
    fn a_readable_argv_is_truncated_context() {
        for truncated in [false, true] {
            let pam =
                parse_pam_request(argv_json(true, truncated, r#""sudo","-i""#).as_bytes()).unwrap();
            let request = build_auth_request(&pam, &identities()).unwrap();
            let AuthInvocationV1::Truncated {
                command,
                argv,
                cwd,
                omitted_args,
            } = request.submitted.invocation
            else {
                panic!("readable argv must be truncated context, not {truncated}")
            };
            assert_eq!(command, None);
            assert_eq!(cwd, None);
            assert_eq!(omitted_args, None);
            assert_eq!(argv, ["sudo", "-i"]);
        }
    }

    /// A fully trimmed argument vector (`available: true, values: []`) is
    /// still readable context and must still validate.
    #[test]
    fn a_fully_trimmed_argv_still_builds_a_valid_request() {
        let pam = parse_pam_request(argv_json(true, true, "").as_bytes()).unwrap();
        let request = build_auth_request(&pam, &identities()).unwrap();
        request.validate().unwrap();
        assert!(matches!(
            request.submitted.invocation,
            AuthInvocationV1::Truncated { .. }
        ));
    }

    /// A missing `submitted_argv` object is unavailable context rather than a
    /// parse failure, so an older module inside protocol 2 still works.
    #[test]
    fn a_missing_argv_object_is_unavailable_context() {
        let raw = r#"{"pam_protocol_version":2,"principal":{"name":"root"},"invoking":{"name":"alice"},"service":"sudo","process_pid":1}"#;
        let pam = parse_pam_request(raw.as_bytes()).unwrap();
        let request = build_auth_request(&pam, &identities()).unwrap();
        assert_eq!(request.submitted.invocation, AuthInvocationV1::Unavailable);
    }

    // --- recipient selection ---------------------------------------------

    /// Software native devices are never authentication recipients: they can
    /// approve a command, but they are not the possession factor a password
    /// is being replaced with. Inactive hardware is excluded too.
    #[test]
    fn only_active_hardware_devices_are_recipients() {
        let (hardware, _) = auth_test_device();
        let mut inactive = software_device();
        inactive.kind = DeviceKindV1::SecureEnclave;
        inactive.fingerprint = "inactive-fingerprint".into();
        inactive.active = false;
        let registry = DeviceRegistryV1 {
            version: VERSION_V1,
            devices: vec![software_device(), inactive, hardware.clone()],
        };
        let recipients = auth_recipients(&registry);
        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].fingerprint, hardware.fingerprint);
    }

    /// With no hardware recipient the helper publishes nothing at all and
    /// exits unavailable, so the PAM stack keeps its password path.
    #[tokio::test]
    async fn no_hardware_recipient_is_unavailable_and_sends_nothing() {
        let directory = std::env::temp_dir().join(format!("oshioki-auth-none-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        // A socket path that does not exist: reaching a transport at all
        // would be the failure this test is asserting cannot happen.
        std::fs::write(
            directory.join("config.env"),
            format!(
                "OSHIOKI_AGENT_SOCKET={}\n",
                directory.join("absent.sock").display()
            ),
        )
        .unwrap();
        let registry = DeviceRegistryV1 {
            version: VERSION_V1,
            devices: vec![software_device()],
        };
        atomic_write_json(&directory.join("devices.json"), &registry, 0o600).unwrap();

        let error =
            execute_auth_request_at(auth_request(), Duration::from_secs(5), &directory, None)
                .await
                .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("no active hardware authentication device"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The sealed envelope addresses exactly the recipients it was given and
    /// carries the authentication type tags, not the command ones.
    #[test]
    fn the_envelope_is_sealed_to_its_recipients() {
        let (device, _) = auth_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let envelope = seal_auth_request(&request, &raw, std::slice::from_ref(&device)).unwrap();
        assert_eq!(envelope.message_type, AUTH_ENVELOPE_TYPE);
        assert_eq!(envelope.version, AUTH_WIRE_VERSION);
        assert_eq!(envelope.request_id, request.request_id);
        assert_eq!(envelope.host, request.trusted.host);
        assert_eq!(envelope.sealed.len(), 1);
        assert_eq!(envelope.sealed[0].device_fingerprint, device.fingerprint);
    }

    // --- decision verification -------------------------------------------

    fn native_decision(
        signing: &SigningKey,
        device: &DevicePublicRecordV1,
        request_id: &str,
        raw: &[u8],
    ) -> AuthDecisionV1 {
        let signature: p256::ecdsa::Signature = signing.sign(&auth_challenge(raw));
        AuthDecisionV1::AuthenticateNative(AuthApproveNativeV1 {
            version: AUTH_WIRE_VERSION,
            request_id: request_id.to_owned(),
            device_fingerprint: device.fingerprint.clone(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der()),
        })
    }

    /// The one path to exit 0: a signature over the exact bytes that were
    /// sealed, from a pinned active hardware device.
    #[tokio::test]
    async fn a_verified_native_assertion_authenticates() {
        let (device, signing) = auth_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let decision = native_decision(&signing, &device, &request.request_id, &raw);
        let directory = auth_config_dir("native-ok");
        seed_registry(&directory, vec![device.clone()]);
        apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            &directory,
        )
        .await
        .unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    /// A signature over different bytes never succeeds. It is an invalid
    /// decision: the NATS wait discards it and keeps reading, so a forged
    /// assertion can neither authenticate nor become `PAM_AUTH_ERR` (which a
    /// Linux `default=die` stack turns into a lockout).
    #[tokio::test]
    async fn a_signature_over_other_bytes_fails() {
        let (device, signing) = auth_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let other = auth_request().raw_json().unwrap();
        let decision = native_decision(&signing, &device, &request.request_id, &other);
        let error = apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");
    }

    /// A correct signature from a key that is not among this request's
    /// recipients is a failure.
    #[tokio::test]
    async fn an_unpinned_device_fails() {
        let (device, _) = auth_test_device();
        let impostor = SigningKey::from_slice(&[51; 32]).unwrap();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let decision = native_decision(&impostor, &device, &request.request_id, &raw);
        let error =
            apply_auth_decision(&decision, &request, &raw, &[], 0, Path::new("/nonexistent"))
                .await
                .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");
        assert!(
            display_error(&error).contains("does not name one pinned Secure Enclave device"),
            "{error:#}"
        );

        // Present but with the wrong key: the record is pinned, the
        // signature is not the record's.
        let error = apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");
    }

    /// A decision naming another request never authenticates this one.
    #[tokio::test]
    async fn a_request_id_mismatch_fails() {
        let (device, signing) = auth_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let decision = native_decision(&signing, &device, &Uuid::new_v4().to_string(), &raw);
        let error = apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");
        assert!(
            display_error(&error).contains("request id mismatch"),
            "{error:#}"
        );
    }

    // --- the WebAuthn arm -------------------------------------------------

    /// The happy path: a browser assertion over the exact sealed bytes, from
    /// the one pinned credential, with user presence and verification set.
    #[tokio::test]
    async fn a_verified_webauthn_assertion_authenticates() {
        let directory = auth_config_dir("webauthn-ok");
        seed_hook_config(&directory);
        let (device, signing) = webauthn_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let decision = webauthn_decision(&signing, &device, &request.request_id, &raw, 1);
        seed_registry(&directory, vec![device.clone()]);
        apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            &directory,
        )
        .await
        .unwrap();
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The credential id is pinned, not just the fingerprint. An assertion
    /// naming a different credential on the same device record is a failure:
    /// the key that signed is not the key that was enrolled.
    #[tokio::test]
    async fn a_webauthn_credential_id_mismatch_fails() {
        let directory = auth_config_dir("webauthn-credid");
        seed_hook_config(&directory);
        let (device, signing) = webauthn_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let AuthDecisionV1::AuthenticateWebauthn(mut approval) =
            webauthn_decision(&signing, &device, &request.request_id, &raw, 1)
        else {
            panic!("expected a WebAuthn decision")
        };
        approval.credential_id = URL_SAFE_NO_PAD.encode([99; 32]);
        let error = apply_auth_decision(
            &AuthDecisionV1::AuthenticateWebauthn(approval),
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            &directory,
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");
        assert!(
            display_error(&error).contains("does not name one exact pinned credential"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A `WebAuthn` decision can never be satisfied by a Secure Enclave record,
    /// and a native decision can never be satisfied by a `WebAuthn` one. The
    /// two device kinds are separate assurance claims, so the arms must not
    /// cross over even when the fingerprint matches.
    #[tokio::test]
    async fn the_two_decision_arms_do_not_cross_device_kinds() {
        let directory = auth_config_dir("webauthn-kind");
        seed_hook_config(&directory);
        let (webauthn, webauthn_key) = webauthn_test_device();
        let (native, native_key) = auth_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();

        // A WebAuthn assertion offered against the Secure Enclave record.
        let mut impostor = native.clone();
        impostor.fingerprint = webauthn.fingerprint.clone();
        impostor.credential_id = webauthn.credential_id.clone();
        let decision = webauthn_decision(&webauthn_key, &webauthn, &request.request_id, &raw, 1);
        let error = apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&impostor),
            0,
            &directory,
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");

        // A native assertion offered against the WebAuthn record.
        let mut impostor = webauthn.clone();
        impostor.fingerprint = native.fingerprint.clone();
        let decision = native_decision(&native_key, &native, &request.request_id, &raw);
        let error = apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&impostor),
            0,
            &directory,
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A counter that advanced is written back to the registry on disk, so
    /// the next request compares against what this authenticator last
    /// reported rather than against the enrolment value forever.
    #[tokio::test]
    async fn an_advanced_sign_count_is_persisted() {
        let directory = auth_config_dir("webauthn-counter");
        seed_hook_config(&directory);
        let (device, signing) = webauthn_test_device();
        seed_registry(&directory, vec![device.clone()]);
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let decision = webauthn_decision(&signing, &device, &request.request_id, &raw, 17);
        apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            &directory,
        )
        .await
        .unwrap();
        assert_eq!(
            load_registry_from(&directory).unwrap().devices[0].sign_count,
            17
        );
        let reloaded = load_registry_from(&directory).unwrap();
        assert_eq!(reloaded.devices[0].sign_count, 17);
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A regressed counter is warned about, not rejected, and the stored
    /// value is left alone. This matches the command approval lane; see the
    /// decision comment on `apply_auth_decision`.
    #[tokio::test]
    async fn a_regressed_sign_count_is_warned_about_not_rejected() {
        let directory = auth_config_dir("webauthn-regress");
        seed_hook_config(&directory);
        let (mut device, signing) = webauthn_test_device();
        device.sign_count = 40;
        seed_registry(&directory, vec![device.clone()]);
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let decision = webauthn_decision(&signing, &device, &request.request_id, &raw, 9);
        let registry = load_registry_from(&directory).unwrap();
        apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            &directory,
        )
        .await
        .unwrap();
        assert_eq!(
            registry.devices[0].sign_count, 40,
            "a regressed counter must not lower the stored value"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A browser assertion bound to a different origin does not authenticate.
    #[tokio::test]
    async fn a_webauthn_assertion_for_another_origin_fails() {
        let directory = auth_config_dir("webauthn-origin");
        let config = HookConfigV1 {
            version: VERSION_V1,
            origin: "https://other.example".into(),
            rp_id: "other.example".into(),
            server_base_url: "https://other.example".into(),
        };
        atomic_write_json(&directory.join("hook.json"), &config, 0o644).unwrap();
        let (device, signing) = webauthn_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let decision = webauthn_decision(&signing, &device, &request.request_id, &raw, 1);
        let error = apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            &directory,
        )
        .await
        .unwrap_err();
        assert!(is_invalid_decision(&error), "{error:#}");
        let _ = std::fs::remove_dir_all(&directory);
    }

    // --- lane separation --------------------------------------------------

    /// A legacy command-approval decision delivered on the authentication
    /// lane must not authenticate. `DecisionV1` tags its variants with
    /// `action`; `AuthDecisionV1` tags with `type`, so the legacy JSON simply
    /// does not decode — and a decode failure is exit 1, never exit 0.
    #[test]
    fn a_legacy_command_decision_does_not_authenticate() {
        let (device, signing) = auth_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let challenge = oshioki_protocol::approve_challenge(&raw);
        let signature: p256::ecdsa::Signature = signing.sign(&challenge);
        let legacy = DecisionV1::ApproveNative(oshioki_protocol::ApproveNativeV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der()),
        });
        let bytes = serde_json::to_vec(&legacy).unwrap();
        assert!(
            String::from_utf8_lossy(&bytes).contains(r#""action":"approve_native""#),
            "the legacy encoding must keep its own tag"
        );
        let error = serde_json::from_slice::<AuthDecisionV1>(&bytes)
            .context("decode socket authentication decision")
            .expect_err("a command approval must not decode as an authentication");
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED);
    }

    /// A verdict that arrives after the request expired is a failure. A
    /// verdict that never arrives is a timeout, which is unavailable; the two
    /// must not be confused.
    #[tokio::test]
    async fn an_expired_request_is_not_authenticated_late() {
        let (device, signing) = auth_test_device();
        let mut request = auth_request();
        // A real lifetime, already over: verification must still check the
        // signature over these bytes before the expiry failure is reported.
        request.issued_at = now() - 120;
        request.expires_at = request.issued_at
            + i64::try_from((AUTH_TIMEOUT + AUTH_EXPIRY_HEADROOM).as_secs()).unwrap();
        let raw = serde_json::to_vec(&request).unwrap();
        let decision = native_decision(&signing, &device, &request.request_id, &raw);
        let error = apply_auth_decision(
            &decision,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED);
        assert!(display_error(&error).contains("expired"), "{error:#}");
    }

    /// After expiry, authenticity is still decided first. A forged assertion
    /// stays an invalid decision (ignored on NATS, unavailable on the socket),
    /// so it can never become `PAM_AUTH_ERR` however late it arrives; only a
    /// genuine late assertion is the expiry failure.
    #[tokio::test]
    async fn after_expiry_a_forged_assertion_is_invalid_and_a_genuine_one_fails() {
        let (device, signing) = auth_test_device();
        let impostor = SigningKey::from_slice(&[81; 32]).unwrap();
        let mut request = auth_request();
        request.issued_at = now() - 120;
        request.expires_at = request.issued_at
            + i64::try_from((AUTH_TIMEOUT + AUTH_EXPIRY_HEADROOM).as_secs()).unwrap();
        let raw = serde_json::to_vec(&request).unwrap();
        for forged in [
            native_decision(&impostor, &device, &request.request_id, &raw),
            native_decision(&signing, &device, &Uuid::new_v4().to_string(), &raw),
        ] {
            let error = apply_auth_decision(
                &forged,
                &request,
                &raw,
                std::slice::from_ref(&device),
                0,
                Path::new("/nonexistent"),
            )
            .await
            .unwrap_err();
            assert!(is_invalid_decision(&error), "{error:#}");
            assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        }
        let genuine = native_decision(&signing, &device, &request.request_id, &raw);
        let error = apply_auth_decision(
            &genuine,
            &request,
            &raw,
            std::slice::from_ref(&device),
            0,
            Path::new("/nonexistent"),
        )
        .await
        .unwrap_err();
        assert!(!is_invalid_decision(&error), "{error:#}");
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED);
        assert!(display_error(&error).contains("expired"), "{error:#}");
    }

    // --- a dropped socket after an acknowledgement ------------------------

    /// A config directory whose only transport is the given socket. No NATS,
    /// so nothing can rescue the socket result and the classification of the
    /// socket event is what the test observes.
    fn auth_socket_dir(_name: &str) -> PathBuf {
        let directory = super::tests::private_socket_test_dir();
        std::fs::write(
            directory.join("config.env"),
            format!(
                "OSHIOKI_AGENT_SOCKET={}\n",
                directory.join("agent.sock").display()
            ),
        )
        .unwrap();
        let (device, _) = auth_test_device();
        seed_registry(&directory, vec![device]);
        directory
    }

    /// Acknowledges the authentication request, then optionally writes some
    /// trailing bytes, then hangs up. With `after_ack` empty this is the
    /// "acked and dropped the connection" fault; with bytes it is a peer that
    /// actually said something before leaving.
    async fn auth_ack_then(listener: tokio::net::UnixListener, after_ack: Vec<u8>) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
        stream.read_exact(&mut prefix).await.unwrap();
        let length = oshioki_protocol::socket_v1::decode_frame_len(prefix).unwrap();
        let mut request = vec![0u8; length];
        stream.read_exact(&mut request).await.unwrap();
        let envelope: oshioki_protocol::AuthEnvelopeV1 = serde_json::from_slice(&request).unwrap();
        let alive = oshioki_protocol::AliveV1::for_request(&envelope.request_id);
        let frame = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
            .unwrap();
        stream.write_all(&frame).await.unwrap();
        if !after_ack.is_empty() {
            stream.write_all(&after_ack).await.unwrap();
        }
        stream.flush().await.unwrap();
        drop(stream);
    }

    /// The defect this covers: an agent that acknowledges and then drops the
    /// connection used to be exit 1, which under a `default=die` PAM stack
    /// denies sudo with no password prompt at all. A connection that goes away
    /// is a transport fault — no decision bytes were ever produced — so it is
    /// unavailable and the stack falls back to a password.
    #[tokio::test]
    async fn an_acknowledged_socket_that_drops_is_unavailable() {
        let directory = auth_socket_dir("ack-drop");
        let listener = tokio::net::UnixListener::bind(directory.join("agent.sock")).unwrap();
        let serve = tokio::spawn(auth_ack_then(listener, Vec::new()));
        let started = std::time::Instant::now();
        let error =
            execute_auth_request_at(auth_request(), Duration::from_secs(30), &directory, None)
                .await
                .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "the drop must not wait out the deadline"
        );
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("closed after acknowledging"),
            "{error:#}"
        );
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The #66/#68 boundary, on the other side of the same event: bytes that
    /// arrive and do not decode as any recognized control message are a
    /// local software fault (version skew, a bug), not evidence of a denial,
    /// so they leave password fallback eligible even though the same
    /// connection is dropped immediately afterwards.
    #[tokio::test]
    async fn garbage_after_an_acknowledgement_falls_back_to_password() {
        let directory = auth_socket_dir("ack-garbage");
        let listener = tokio::net::UnixListener::bind(directory.join("agent.sock")).unwrap();
        let garbage = oshioki_protocol::socket_v1::encode_frame(b"{not a decision").unwrap();
        let serve = tokio::spawn(auth_ack_then(listener, garbage));
        let error =
            execute_auth_request_at(auth_request(), Duration::from_secs(30), &directory, None)
                .await
                .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("undecodable decision frame"),
            "{error:#}"
        );
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A frame that starts and does not finish is malformed input, not a
    /// dropped connection: bytes arrived and did not form a decision. Per
    /// #68 that is a local fault like a dropped socket, not a denial, so it
    /// leaves password fallback eligible even though the connection also
    /// goes away immediately afterwards.
    #[tokio::test]
    async fn a_truncated_frame_after_an_acknowledgement_falls_back_to_password() {
        for (name, trailing) in [
            ("partial-prefix", vec![0u8, 0u8]),
            ("missing-payload", vec![0u8, 0u8, 0u8, 32u8]),
            ("short-payload", vec![0u8, 0u8, 0u8, 32u8, b'{', b'}']),
        ] {
            let directory = auth_socket_dir(&format!("ack-truncated-{name}"));
            let listener = tokio::net::UnixListener::bind(directory.join("agent.sock")).unwrap();
            let serve = tokio::spawn(auth_ack_then(listener, trailing));
            let error =
                execute_auth_request_at(auth_request(), Duration::from_secs(30), &directory, None)
                    .await
                    .unwrap_err();
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "{name}"
            );
            assert!(
                display_error(&error).contains("truncated decision frame"),
                "{name}: {error:#}"
            );
            serve.await.unwrap();
            let _ = std::fs::remove_dir_all(&directory);
        }
    }

    /// A legacy command-approval decision delivered over the authentication
    /// socket is a cross-lane message: it never authenticates. Whoever holds
    /// the socket path can send one, so it is unavailable rather than
    /// `PAM_AUTH_ERR` and the password path stays open.
    #[tokio::test]
    async fn a_legacy_decision_after_an_acknowledgement_is_unavailable() {
        let directory = auth_socket_dir("ack-legacy");
        let (device, signing) = auth_test_device();
        let request = auth_request();
        let raw = request.raw_json().unwrap();
        let challenge = oshioki_protocol::approve_challenge(&raw);
        let signature: p256::ecdsa::Signature = signing.sign(&challenge);
        let legacy = DecisionV1::ApproveNative(oshioki_protocol::ApproveNativeV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der()),
        });
        let frame =
            oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&legacy).unwrap())
                .unwrap();
        let listener = tokio::net::UnixListener::bind(directory.join("agent.sock")).unwrap();
        let serve = tokio::spawn(auth_ack_then(listener, frame));
        let error = execute_auth_request_at(request, Duration::from_secs(30), &directory, None)
            .await
            .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("different control message"),
            "{error:#}"
        );
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&directory);
    }

    // --- liveness ---------------------------------------------------------

    /// EOF on the liveness descriptor abandons the wait promptly and reports
    /// unavailable: the PAM call that would have consumed a success is gone.
    #[tokio::test]
    async fn liveness_eof_abandons_the_wait_as_unavailable() {
        let (read_end, write_end) = nix::unistd::pipe().unwrap();
        let watch = watch_liveness(std::os::fd::AsRawFd::as_raw_fd(&read_end)).unwrap();
        // The PAM call goes away.
        drop(write_end);
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            with_liveness(Some(watch), async {
                // Far longer than any real deadline: only the liveness
                // channel can end this wait.
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(())
            }),
        )
        .await
        .expect("liveness EOF must end the wait promptly")
        .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("liveness descriptor"),
            "{error:#}"
        );
        drop(read_end);
    }

    /// A live descriptor does not disturb a wait that completes normally.
    #[tokio::test]
    async fn a_live_descriptor_does_not_interrupt_the_wait() {
        let (read_end, write_end) = nix::unistd::pipe().unwrap();
        let watch = watch_liveness(std::os::fd::AsRawFd::as_raw_fd(&read_end)).unwrap();
        let value = with_liveness(Some(watch), async { Ok(7_u8) })
            .await
            .unwrap();
        assert_eq!(value, 7);
        drop(write_end);
        drop(read_end);
    }

    /// With no descriptor the wait is simply the work itself.
    #[tokio::test]
    async fn an_absent_descriptor_leaves_the_wait_alone() {
        assert_eq!(with_liveness(None, async { Ok(3_u8) }).await.unwrap(), 3);
    }

    /// A descriptor that cannot be the module's pipe is refused before any
    /// read happens, and refused as unavailable. The standard three are named
    /// explicitly: reading stdin here would race the request read.
    #[test]
    fn an_implausible_liveness_descriptor_is_unavailable() {
        for fd in [-1, 0, 1, 2] {
            let error = watch_liveness(fd).unwrap_err();
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "fd {fd}"
            );
        }
    }

    /// A descriptor number that is not open is a module that did not set the
    /// pipe up, not a reason to read whatever lands on that number later.
    ///
    /// The number is deliberately far above any descriptor this process could
    /// hold rather than a just-closed one: a recycled number would make this
    /// race the other tests in this binary.
    #[test]
    fn an_unopened_liveness_descriptor_is_unavailable() {
        let error = watch_liveness(RawFd::MAX - 1).unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(display_error(&error).contains("not open"), "{error:#}");
    }

    // --- name resolution --------------------------------------------------

    /// A name service that cannot answer inside the budget is unavailable,
    /// never a denial. The resolver is deliberately slower than the budget
    /// rather than the budget being zero, so this asserts the deadline and
    /// not a scheduling race.
    #[test]
    fn a_name_lookup_timeout_is_unavailable() {
        let error = resolve_names_with(vec!["root".into()], Duration::from_millis(50), |_| {
            std::thread::sleep(Duration::from_secs(30));
            Ok(NameLookupV1::Uid(0))
        })
        .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(display_error(&error).contains("budget"), "{error:#}");
    }

    /// A name service that answers with an error is unavailable too: a
    /// directory that is down is not evidence about the operator.
    #[test]
    fn a_name_service_error_is_unavailable() {
        let error = resolve_names_with(vec!["root".into()], Duration::from_secs(5), |_| {
            Err("connection refused".into())
        })
        .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
    }

    /// A name the service answers for but does not know is a failure: the
    /// request names an account this host cannot authenticate. It must never
    /// be a success, and it is not a transport problem.
    #[test]
    fn an_unknown_user_name_fails() {
        let raw = format!(
            r#"{{"pam_protocol_version":2,"principal":{{"name":"{}"}},"invoking":{{"name":"{}"}},"service":"sudo","process_pid":1}}"#,
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let pam = parse_pam_request(raw.as_bytes()).unwrap();
        let error = resolve_identities(&pam, Duration::from_secs(5)).unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED);
        assert!(
            display_error(&error).contains("cannot resolve"),
            "{error:#}"
        );
    }

    // --- host-local faults are never denials ------------------------------

    /// Builds a config directory with an unreachable socket transport, so a
    /// test that must not reach a transport still has a valid config.
    fn auth_config_dir(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("oshioki-auth-{name}-{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("config.env"),
            format!(
                "OSHIOKI_AGENT_SOCKET={}\n",
                directory.join("absent.sock").display()
            ),
        )
        .unwrap();
        directory
    }

    fn seed_registry(directory: &Path, devices: Vec<DevicePublicRecordV1>) {
        let registry = DeviceRegistryV1 {
            version: VERSION_V1,
            devices,
        };
        atomic_write_json(&directory.join("devices.json"), &registry, 0o600).unwrap();
    }

    /// A missing `config.env` is a host that is not configured, not a person
    /// who should be refused. Answering `PAM_AUTH_ERR` here would lock
    /// everyone out of sudo over a missing file.
    #[tokio::test]
    async fn a_missing_transport_config_is_unavailable() {
        let directory =
            std::env::temp_dir().join(format!("oshioki-auth-noconf-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let (device, _) = auth_test_device();
        seed_registry(&directory, vec![device]);

        let error =
            execute_auth_request_at(auth_request(), Duration::from_secs(5), &directory, None)
                .await
                .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("read the transport configuration"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A corrupt device registry is a host-local fault with the same rule.
    #[tokio::test]
    async fn a_corrupt_registry_is_unavailable() {
        let directory = auth_config_dir("badregistry");
        std::fs::write(directory.join("devices.json"), b"{not json").unwrap();

        let error =
            execute_auth_request_at(auth_request(), Duration::from_secs(5), &directory, None)
                .await
                .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("read the device registry"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A registry that parses but does not validate is unavailable too.
    #[tokio::test]
    async fn an_invalid_registry_is_unavailable() {
        let directory = auth_config_dir("invalidregistry");
        std::fs::write(
            directory.join("devices.json"),
            br#"{"version":1,"devices":[{"version":1,"kind":"secure_enclave","fingerprint":"","credential_id":"","credential_public_key":"","box_public_key":"","label":"","api_token_hash":"","sign_count":0,"active":true}]}"#,
        )
        .unwrap();

        let error =
            execute_auth_request_at(auth_request(), Duration::from_secs(5), &directory, None)
                .await
                .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A missing `hook.json` must not be able to fail an authentication. It
    /// only ever fed the approval link, which this lane does not print yet,
    /// so the request still reaches the transport and fails there — as a
    /// transport failure, which is unavailable, not a denial.
    #[tokio::test]
    async fn a_missing_hook_config_still_reaches_the_transport() {
        let directory = auth_config_dir("nohookconfig");
        assert!(!directory.join("hook.json").exists());
        let (browser, _) = webauthn_test_device();
        seed_registry(&directory, vec![browser]);

        let error =
            execute_auth_request_at(auth_request(), Duration::from_secs(2), &directory, None)
                .await
                .unwrap_err();
        // The socket does not exist and no NATS URL is configured, so the
        // wait ends at the transport rather than at a config read.
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        let detail = display_error(&error);
        assert!(detail.contains("no agent on"), "{detail}");
        assert!(!detail.contains("hook.json"), "{detail}");
        let _ = std::fs::remove_dir_all(&directory);
    }

    // --- PAM text that cannot be carried ----------------------------------

    /// A tty carrying control bytes or exceeding the protocol bound is
    /// display context this helper drops. It must not become exit 1: the
    /// terminal name says nothing about whether to authenticate.
    #[test]
    fn an_unusable_tty_is_dropped_rather_than_refused() {
        for tty in ["/dev/pts/\u{0007}evil", &"x".repeat(MAX_AUTH_TTY_BYTES + 1)] {
            let raw = serde_json::json!({
                "pam_protocol_version": 2,
                "principal": {"name": "root"},
                "invoking": {"name": "alice"},
                "service": "sudo",
                "tty": tty,
                "process_pid": 1,
            });
            let pam = parse_pam_request(raw.to_string().as_bytes()).unwrap();
            let request = build_auth_request(&pam, &identities()).unwrap();
            request.validate().unwrap();
            assert_eq!(request.trusted.tty, None, "{tty:?}");
        }
    }

    /// Identity text the protocol cannot carry is a module this helper
    /// cannot work with, so it is unavailable. It is never a success, and it
    /// is not a denial either: nobody made that decision.
    #[test]
    fn identity_text_the_protocol_rejects_is_unavailable() {
        let raw = serde_json::json!({
            "pam_protocol_version": 2,
            "principal": {"name": "ro\u{0007}ot"},
            "invoking": {"name": "alice"},
            "service": "sudo",
            "process_pid": 1,
        });
        let pam = parse_pam_request(raw.to_string().as_bytes()).unwrap();
        let error = build_auth_request(&pam, &identities()).unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("build the authentication request"),
            "{error:#}"
        );
    }

    /// The module is documented to send only these two services. Re-checking
    /// here means a caller that skipped that check cannot widen the boundary.
    #[test]
    fn only_the_sudo_services_are_answered() {
        for service in ["sudo", "sudo-i"] {
            let raw = format!(
                r#"{{"pam_protocol_version":2,"principal":{{"name":"root"}},"invoking":{{"name":"alice"}},"service":"{service}","process_pid":1}}"#
            );
            assert_eq!(parse_pam_request(raw.as_bytes()).unwrap().service, service);
        }
        for service in ["su", "login", "sshd", "sudo ", "SUDO", ""] {
            let raw = serde_json::json!({
                "pam_protocol_version": 2,
                "principal": {"name": "root"},
                "invoking": {"name": "alice"},
                "service": service,
                "process_pid": 1,
            });
            let error = parse_pam_request(raw.to_string().as_bytes()).unwrap_err();
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "{service:?}"
            );
        }
    }

    /// The request outlives the transport deadline by the configured
    /// headroom, so a decision signed in the last millisecond of the wait is
    /// still verifiable when it gets back rather than being called expired.
    #[test]
    fn the_request_expiry_has_headroom_over_the_transport_deadline() {
        let request = auth_request();
        let lifetime = request.expires_at - request.issued_at;
        assert_eq!(
            lifetime,
            i64::try_from((AUTH_TIMEOUT + AUTH_EXPIRY_HEADROOM).as_secs()).unwrap()
        );
        assert!(lifetime > i64::try_from(AUTH_TIMEOUT.as_secs()).unwrap());
    }

    /// A name every host has resolves, and the resolved ids are what reach
    /// the trusted context.
    #[test]
    fn a_known_user_name_resolves_to_its_uid() {
        let raw = r#"{"pam_protocol_version":2,"principal":{"name":"root"},"invoking":{"name":"root"},"service":"sudo","process_pid":1}"#;
        let pam = parse_pam_request(raw.as_bytes()).unwrap();
        let identities = resolve_identities(&pam, Duration::from_secs(5)).unwrap();
        assert_eq!(identities.pam_uid, 0);
        assert_eq!(identities.invoking_uid, 0);
        assert_eq!(identities.invoking_user.as_deref(), Some("root"));
    }

    // --- invalid decisions keep waiting; host faults are unavailable -------
    //
    // Anyone who can publish on a request's verdict subject, or hold the
    // agent socket path, can send a decision that does not verify. None of
    // these may end a request as denied: that would take the password lane
    // away (the plugin cancels it on exit 1, a Linux `default=die` PAM stack
    // on `PAM_AUTH_ERR`). Only a verified denial still beats a password.

    /// A throwaway core-NATS broker; `None` (the test skips) without one.
    async fn h2_broker() -> Option<(super::tests::KillOnDrop, String)> {
        let Ok(binary) = super::tests::which_nats_server() else {
            eprintln!("nats-server not on PATH; skipping");
            return None;
        };
        // Another test can take the free port before the broker does, so accept
        // only a broker's greeting and otherwise try the next port.
        for _ in 0..5 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let child = std::process::Command::new(&binary)
                .args(["-a", "127.0.0.1", "-p", &port.to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn nats-server");
            let mut broker = super::tests::KillOnDrop(child);
            let started = std::time::Instant::now();
            while broker.0.try_wait().unwrap().is_none() && started.elapsed().as_secs() < 5 {
                if nats_greets(port) {
                    return Some((broker, format!("nats://127.0.0.1:{port}")));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        panic!("nats-server never became ready");
    }

    fn nats_greets(port: u16) -> bool {
        use std::io::Read as _;
        let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
            return false;
        };
        let mut greeting = [0; 5];
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .is_ok()
            && stream.read_exact(&mut greeting).is_ok()
            && &greeting == b"INFO "
    }

    /// An owner-only config directory with `config` as its `config.env` and
    /// `devices` pinned.
    fn h2_dir(_name: &str, config: &str, devices: Vec<DevicePublicRecordV1>) -> PathBuf {
        let directory = super::tests::private_socket_test_dir();
        fs::write(directory.join("config.env"), config).unwrap();
        seed_registry(&directory, devices);
        directory
    }

    /// Plays the agent, and an attacker sharing its NATS subjects, for one
    /// request: once the hook publishes on `request_subject`, it acknowledges
    /// and publishes `verdicts` in order on the verdict subject.
    async fn h2_nats_peer(
        url: &str,
        request_subject: String,
        request_id: String,
        verdicts: Vec<Vec<u8>>,
    ) -> tokio::task::JoinHandle<()> {
        use oshioki_transport::ServerTransport as _;
        let scratch = super::tests::private_socket_test_dir();
        fs::write(scratch.join("config.env"), format!("NATS_URL={url}\n")).unwrap();
        let peer = NatsTransport::from_config_dir(&scratch).await.unwrap();
        let _ = fs::remove_dir_all(&scratch);
        let mut requests = peer.subscribe(&request_subject).await.unwrap();
        // Publishing flushes the connection, so the subscription is live
        // before the hook can publish.
        peer.publish("oshioki.test.ready".into(), Vec::new())
            .await
            .unwrap();
        tokio::spawn(async move {
            requests
                .next()
                .await
                .expect("the hook publishes its request");
            let alive = serde_json::to_vec(&oshioki_protocol::AliveV1::for_request(&request_id));
            peer.publish(format!("oshioki.ack.{request_id}"), alive.unwrap())
                .await
                .unwrap();
            for verdict in verdicts {
                peer.publish(format!("oshioki.verdict.{request_id}"), verdict)
                    .await
                    .unwrap();
            }
        })
    }

    /// A stand-in for the server's verdict lookup that counts connections and
    /// drops each at once, so a confirmation attempt fails fast and is seen.
    fn h2_counting_server() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stream.is_ok() {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });
        (origin, count)
    }

    fn h2_server_config(directory: &Path, origin: &str) {
        let config = HookConfigV1 {
            version: VERSION_V1,
            origin: origin.into(),
            rp_id: "127.0.0.1".into(),
            server_base_url: origin.into(),
        };
        atomic_write_json(&directory.join("hook.json"), &config, 0o600).unwrap();
    }

    fn h2_json(decision: &DecisionV1) -> Vec<u8> {
        serde_json::to_vec(decision).unwrap()
    }

    fn h2_native_approval(
        signing: &SigningKey,
        device: &DevicePublicRecordV1,
        request: &RequestV1,
    ) -> DecisionV1 {
        let raw = request.raw_json().unwrap();
        let signature: p256::ecdsa::Signature =
            signing.sign(&oshioki_protocol::v1::approve_challenge(&raw));
        DecisionV1::ApproveNative(oshioki_protocol::ApproveNativeV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der()),
        })
    }

    #[tokio::test]
    async fn last_hardware_revocation_preserves_a_working_sudo_path() {
        let (hardware, _) = webauthn_test_device();
        let (other, _) = super::tests::deny_test_device();
        for keep_software in [false, true] {
            let dir = revocation_directory("last-hardware");
            let mut devices = vec![hardware.clone(), other.clone()];
            if keep_software {
                devices.push(software_device());
            }
            seed_registry(&dir, devices);
            fs::create_dir(dir.join("sudoers.d")).unwrap();
            let rule = dir.join("sudoers.d/oshioki");
            let plugin = dir.join("sudo.conf");
            fs::write(&rule, "").unwrap();
            fs::write(
                &plugin,
                "Plugin approval_exec /usr/local/libexec/sudo/oshioki.dylib\n",
            )
            .unwrap();
            revocation_success(&dir, &other.fingerprint).await;
            let before = registry::snapshot(&dir).unwrap();
            assert_eq!(
                command_recipients(&dir, &before.registry),
                vec![hardware.clone()]
            );
            if cfg!(target_os = "macos") {
                let error = revoke_with(
                    &dir,
                    &hardware.fingerprint,
                    || async { panic!("contacted server before disable") },
                    |_, _| panic!("wrote registry before disable"),
                )
                .await
                .unwrap_err();
                let message = error.to_string();
                assert!(message.contains("sudo install-oshioki-hook --disable-prelaunch"));
                assert!(message.contains(&format!("sudo oshioki revoke {}", hardware.fingerprint)));
                let after = registry::snapshot(&dir).unwrap();
                assert_eq!(after.revocation_epoch, before.revocation_epoch);
                assert_eq!(after.registry.devices, before.registry.devices);
                fs::remove_file(&rule).unwrap();
                if !keep_software {
                    assert!(
                        revoke_with(
                            &dir,
                            &hardware.fingerprint,
                            || async { panic!("contacted server with plugin still enabled") },
                            |_, _| panic!("wrote registry before plugin removal")
                        )
                        .await
                        .is_err()
                    );
                }
                fs::write(&plugin, "# unrelated configuration\n").unwrap();
            }
            revocation_success(&dir, &hardware.fingerprint).await;
            let state = registry::snapshot(&dir).unwrap();
            assert_eq!(state.registry.devices.len(), usize::from(keep_software));
            assert_eq!(
                command_recipients(&dir, &state.registry).len(),
                usize::from(cfg!(target_os = "macos") && keep_software)
            );
            if cfg!(target_os = "linux") {
                fs::remove_file(&rule).unwrap();
            }
            for path in [
                plugin,
                dir.join("devices.json"),
                dir.join("hook.json"),
                dir.join(".devices.lock"),
                dir.join(".devices-lifecycle.lock"),
            ] {
                fs::remove_file(path).unwrap();
            }
            fs::remove_dir(dir.join("sudoers.d")).unwrap();
            fs::remove_dir(dir).unwrap();
        }
    }

    #[test]
    fn mixed_commands_use_only_hardware_when_the_rule_is_present_or_unknown() {
        let (hardware, _) = super::tests::deny_test_device();
        let (browser, _) = webauthn_test_device();
        let mut inactive = hardware.clone();
        inactive.active = false;
        let registry = DeviceRegistryV1 {
            version: VERSION_V1,
            devices: vec![
                software_device(),
                inactive,
                hardware.clone(),
                browser.clone(),
            ],
        };
        let directory = super::tests::private_socket_test_dir();
        assert_eq!(command_recipients(&directory, &registry).len(), 3);
        let parent = directory.join("sudoers.d");
        fs::write(&parent, "").unwrap(); // ENOTDIR, not a known absence
        let expected = vec![hardware, browser];
        assert_eq!(command_recipients(&directory, &registry), expected);
        fs::remove_file(&parent).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::write(parent.join("oshioki"), "").unwrap();
        assert_eq!(command_recipients(&directory, &registry), expected);
        fs::remove_file(parent.join("oshioki")).unwrap();
        fs::remove_dir(parent).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    fn remove_command_fixture(directory: &Path) {
        for file in [
            "sudoers.d/oshioki",
            "devices.json",
            "config.env",
            ".devices.lock",
        ] {
            fs::remove_file(directory.join(file)).unwrap();
        }
        fs::remove_dir(directory.join("sudoers.d")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[tokio::test]
    async fn managed_rule_requires_hardware_even_if_installed_during_a_request() {
        let (mut device, key) = auth_test_device();
        device.kind = DeviceKindV1::Software;
        let directory = h2_dir(
            "software",
            "OSHIOKI_AGENT_SOCKET=/missing.sock\n",
            vec![device.clone()],
        );
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let empty_keys = HashMap::new();
        let approve = || {
            apply_decision(
                h2_native_approval(&key, &device, &request),
                DecisionLane::Socket,
                &request,
                &raw,
                std::slice::from_ref(&device),
                &empty_keys,
                0,
                &directory,
            )
        };
        approve().await.unwrap();
        fs::create_dir(directory.join("sudoers.d")).unwrap();
        fs::write(
            directory.join("sudoers.d/oshioki"),
            "user ALL=(ALL) NOPASSWD: ALL",
        )
        .unwrap();
        assert_eq!(
            check_error_exit_code(&approve().await.unwrap_err()),
            CHECK_RC_UNAVAILABLE
        );
        remove_command_fixture(&directory);
    }

    #[tokio::test]
    async fn passwordless_software_only_registry_skips_delivery_and_keeps_password() {
        let directory = h2_dir(
            "software",
            "OSHIOKI_AGENT_SOCKET=/missing.sock\n",
            vec![software_device()],
        );
        fs::create_dir(directory.join("sudoers.d")).unwrap();
        fs::write(directory.join("sudoers.d/oshioki"), "").unwrap();
        let error = execute_request_at(
            build_synthetic_request(),
            Duration::from_secs(5),
            &directory,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_UNAVAILABLE);
        assert!(
            display_error(&error).contains("no active approval devices"),
            "{error:#}"
        );
        assert!(display_error(&error).contains("/etc/sudoers.d/oshioki"));
        assert!(display_error(&error).contains("cannot be checked"));
        remove_command_fixture(&directory);
    }

    /// Every way to send a decision that does not verify for this request,
    /// as an unprivileged NATS publisher could.
    fn h2_forgeries(request: &RequestV1, device: &DevicePublicRecordV1) -> Vec<Vec<u8>> {
        let impostor = SigningKey::from_slice(&[77; 32]).unwrap();
        let mut unpinned = super::tests::deny_for(&impostor, &request.request_id, device);
        unpinned.device_fingerprint = URL_SAFE_NO_PAD.encode([78; 16]);
        let mut wrong_request = h2_native_approval(&impostor, device, request);
        if let DecisionV1::ApproveNative(approval) = &mut wrong_request {
            approval.request_id = Uuid::new_v4().to_string();
        }
        vec![
            b"{not json".to_vec(),
            // Signed by a key that is not the pinned device's.
            h2_json(&DecisionV1::Deny(super::tests::deny_for(
                &impostor,
                &request.request_id,
                device,
            ))),
            h2_json(&h2_native_approval(&impostor, device, request)),
            // From a device that is not pinned.
            h2_json(&DecisionV1::Deny(unpinned)),
            // An unsigned denial naming a native device, which always signs.
            h2_json(&DecisionV1::Deny(DenyV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                device_fingerprint: device.fingerprint.clone(),
                signature: None,
            })),
            // A malformed one.
            h2_json(&DecisionV1::Deny(DenyV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                device_fingerprint: "not-a-fingerprint".into(),
                signature: None,
            })),
            h2_json(&wrong_request),
        ]
    }

    /// Forged and malformed decisions on the verdict subject are ignored and
    /// the genuine approval that follows them still approves. The unsigned
    /// native denial never reaches the server.
    #[tokio::test]
    async fn nats_invalid_decisions_do_not_end_the_request() {
        let Some((_broker, url)) = h2_broker().await else {
            return;
        };
        let (device, signing) = super::tests::deny_test_device();
        let directory = h2_dir(
            "nats-approve",
            &format!("NATS_URL={url}\n"),
            vec![device.clone()],
        );
        let (origin, contacted) = h2_counting_server();
        h2_server_config(&directory, &origin);
        let request = build_synthetic_request();
        let mut verdicts = h2_forgeries(&request, &device);
        verdicts.push(h2_json(&h2_native_approval(&signing, &device, &request)));
        let peer = h2_nats_peer(
            &url,
            format!("oshioki.request.{}", request.host),
            request.request_id.clone(),
            verdicts,
        )
        .await;
        execute_request_at(request, Duration::from_secs(20), &directory, false)
            .await
            .expect("the genuine approval after the forgeries must approve");
        peer.await.unwrap();
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&directory);
    }

    /// A verified denial after the forgeries still denies, and still beats a
    /// password (exit 1).
    #[tokio::test]
    async fn nats_verified_denial_after_invalid_decisions_still_denies() {
        let Some((_broker, url)) = h2_broker().await else {
            return;
        };
        let (device, signing) = super::tests::deny_test_device();
        let directory = h2_dir(
            "nats-deny",
            &format!("NATS_URL={url}\n"),
            vec![device.clone()],
        );
        let request = build_synthetic_request();
        let mut verdicts = h2_forgeries(&request, &device);
        verdicts.push(h2_json(&DecisionV1::Deny(super::tests::deny_for(
            &signing,
            &request.request_id,
            &device,
        ))));
        let peer = h2_nats_peer(
            &url,
            format!("oshioki.request.{}", request.host),
            request.request_id.clone(),
            verdicts,
        )
        .await;
        let error = execute_request_at(request, Duration::from_secs(20), &directory, false)
            .await
            .unwrap_err();
        peer.await.unwrap();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED, "{error:#}");
        assert!(
            display_error(&error).contains("explicitly denied"),
            "{error:#}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    /// A stand-in for the server's verdict lookup that accepts TCP connections
    /// and holds them open so any blocking `curl --max-time 15` lookup would
    /// stall and be counted.
    fn h2_stalling_server() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(stream);
            }
        });
        (origin, count)
    }

    /// Only forgeries: the request ignores them and ends unavailable at its
    /// deadline, never denied and without contacting the server.
    #[tokio::test]
    async fn nats_only_invalid_decisions_end_unavailable() {
        let Some((_broker, url)) = h2_broker().await else {
            return;
        };
        let (device, _) = super::tests::deny_test_device();
        let (browser, _) = webauthn_test_device();
        let directory = h2_dir(
            "nats-invalid",
            &format!("NATS_URL={url}\n"),
            vec![device.clone(), browser.clone()],
        );
        let (origin, contacted) = h2_counting_server();
        h2_server_config(&directory, &origin);
        let request = build_synthetic_request();
        let verdicts = h2_forgeries(&request, &device);
        let peer = h2_nats_peer(
            &url,
            format!("oshioki.request.{}", request.host),
            request.request_id.clone(),
            verdicts,
        )
        .await;
        let started = std::time::Instant::now();
        let error = execute_request_at(request, Duration::from_secs(5), &directory, false)
            .await
            .unwrap_err();
        peer.await.unwrap();
        assert!(started.elapsed() >= Duration::from_secs(4), "{error:#}");
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert!(display_error(&error).contains("were ignored"), "{error:#}");
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&directory);
    }

    /// An unsigned browser denial cannot be verified by the device, so it
    /// ends as unavailable (exit 2, keeping password fallback) immediately
    /// without contacting the server.
    #[tokio::test]
    async fn unsigned_browser_denial_ends_unavailable_without_server_lookup() {
        let (browser, _) = webauthn_test_device();
        let directory = h2_dir("unsigned-browser-deny", "", vec![browser.clone()]);
        let (origin, contacted) = h2_counting_server();
        h2_server_config(&directory, &origin);
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let denial = DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            device_fingerprint: browser.fingerprint.clone(),
            signature: None,
        });

        let started = std::time::Instant::now();
        let error = apply_decision(
            denial.clone(),
            DecisionLane::Remote,
            &request,
            &raw,
            std::slice::from_ref(&browser),
            &HashMap::new(),
            0,
            &directory,
        )
        .await
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{error:#}");
        assert!(
            !is_invalid_decision(&error),
            "unsigned browser denial must end the wait rather than be ignored: {error:#}"
        );
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Even past request expiry, an unsigned browser denial stays unavailable
        // and never escalates to exit 1.
        let mut expired = request;
        expired.expires_at = now() - 10;
        let error = apply_decision(
            denial,
            DecisionLane::Remote,
            &expired,
            &raw,
            std::slice::from_ref(&browser),
            &HashMap::new(),
            0,
            &directory,
        )
        .await
        .unwrap_err();
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&directory);
    }

    /// A validly signed native denial stays final (exit 1) even when preceded
    /// by invalid candidates.
    #[tokio::test]
    async fn signed_native_denial_remains_explicit_denial() {
        let (device, signing) = super::tests::deny_test_device();
        let impostor = SigningKey::from_slice(&[81; 32]).unwrap();
        let directory = h2_dir("signed-native-deny", "", vec![device.clone()]);
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let candidates = vec![
            Ok(DecisionV1::Deny(DenyV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                device_fingerprint: device.fingerprint.clone(),
                signature: None,
            })),
            Ok(DecisionV1::Deny(super::tests::deny_for(
                &impostor,
                &request.request_id,
                &device,
            ))),
            Ok(DecisionV1::Deny(super::tests::deny_for(
                &signing,
                &request.request_id,
                &device,
            ))),
        ];
        let stream: oshioki_transport::DecisionStream<DecisionV1> =
            Box::pin(futures::stream::iter(candidates));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let no_filter_keys = HashMap::new();
        let error = first_valid_decision(stream, deadline, |decision| {
            apply_decision(
                decision,
                DecisionLane::Remote,
                &request,
                &raw,
                std::slice::from_ref(&device),
                &no_filter_keys,
                0,
                &directory,
            )
        })
        .await
        .unwrap_err();
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED, "{error:#}");
        assert!(
            display_error(&error).contains("explicitly denied"),
            "{error:#}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    /// A flood of forged unsigned denials cannot stall the decision loop behind
    /// 15-second server confirmation lookups: browser-targeted ones end
    /// immediately as unavailable, and native/unpinned ones are skipped at once
    /// so a genuine signed approval still succeeds.
    #[tokio::test]
    async fn forged_unsigned_denial_flood_cannot_block_decision_loop() {
        let (device, signing) = super::tests::deny_test_device();
        let (browser, _) = webauthn_test_device();
        let directory = h2_dir(
            "unsigned-deny-flood",
            "",
            vec![device.clone(), browser.clone()],
        );
        let (origin, contacted) = h2_stalling_server();
        h2_server_config(&directory, &origin);
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let active = vec![device.clone(), browser.clone()];

        // Flood naming the pinned browser device ends promptly as unavailable
        // with zero server lookups.
        let browser_flood: Vec<Result<DecisionV1>> = (0..20)
            .map(|_| {
                Ok(DecisionV1::Deny(DenyV1 {
                    version: VERSION_V1,
                    request_id: request.request_id.clone(),
                    device_fingerprint: browser.fingerprint.clone(),
                    signature: None,
                }))
            })
            .collect();
        let no_filter_keys = HashMap::new();
        let started = std::time::Instant::now();
        let error = first_valid_decision(
            Box::pin(futures::stream::iter(browser_flood)),
            tokio::time::Instant::now() + Duration::from_secs(30),
            |decision| {
                apply_decision(
                    decision,
                    DecisionLane::Remote,
                    &request,
                    &raw,
                    &active,
                    &no_filter_keys,
                    0,
                    &directory,
                )
            },
        )
        .await
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "unsigned browser denial flood stalled for {:?}: {error:#}",
            started.elapsed()
        );
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Flood naming native or unpinned devices is skipped immediately and
        // does not starve a subsequent genuine signed approval.
        let mut native_flood: Vec<Result<DecisionV1>> = (0..20)
            .map(|i| {
                Ok(DecisionV1::Deny(DenyV1 {
                    version: VERSION_V1,
                    request_id: request.request_id.clone(),
                    device_fingerprint: if i % 2 == 0 {
                        device.fingerprint.clone()
                    } else {
                        URL_SAFE_NO_PAD.encode([82; 16])
                    },
                    signature: None,
                }))
            })
            .collect();
        native_flood.push(Ok(h2_native_approval(&signing, &device, &request)));
        let started = std::time::Instant::now();
        first_valid_decision(
            Box::pin(futures::stream::iter(native_flood)),
            tokio::time::Instant::now() + Duration::from_secs(30),
            |decision| {
                apply_decision(
                    decision,
                    DecisionLane::Remote,
                    &request,
                    &raw,
                    &active,
                    &no_filter_keys,
                    0,
                    &directory,
                )
            },
        )
        .await
        .expect("genuine signed approval after unsigned denial flood must succeed");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "unsigned native denial flood stalled for {:?}",
            started.elapsed()
        );
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&directory);
    }

    /// Over real NATS, a flood of unsigned denials naming a pinned browser
    /// device ends promptly as unavailable without contacting the server.
    #[tokio::test]
    async fn nats_unsigned_browser_denial_flood_ends_unavailable_without_blocking() {
        let Some((_broker, url)) = h2_broker().await else {
            return;
        };
        let (browser, _) = webauthn_test_device();
        let directory = h2_dir(
            "nats-browser-deny-flood",
            &format!("NATS_URL={url}\n"),
            vec![browser.clone()],
        );
        let (origin, contacted) = h2_stalling_server();
        h2_server_config(&directory, &origin);
        let request = build_synthetic_request();
        let verdicts: Vec<Vec<u8>> = (0..20)
            .map(|_| {
                h2_json(&DecisionV1::Deny(DenyV1 {
                    version: VERSION_V1,
                    request_id: request.request_id.clone(),
                    device_fingerprint: browser.fingerprint.clone(),
                    signature: None,
                }))
            })
            .collect();
        let peer = h2_nats_peer(
            &url,
            format!("oshioki.request.{}", request.host),
            request.request_id.clone(),
            verdicts,
        )
        .await;
        let started = std::time::Instant::now();
        let error = execute_request_at(request, Duration::from_secs(20), &directory, false)
            .await
            .unwrap_err();
        peer.await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "NATS unsigned browser denial flood stalled for {:?}: {error:#}",
            started.elapsed()
        );
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&directory);
    }

    /// The authentication lane on NATS: forged assertions are ignored and the
    /// genuine one authenticates. Before, each was `PAM_AUTH_ERR`.
    #[tokio::test]
    async fn nats_invalid_assertions_do_not_end_authentication() {
        let Some((_broker, url)) = h2_broker().await else {
            return;
        };
        let (device, signing) = auth_test_device();
        let impostor = SigningKey::from_slice(&[79; 32]).unwrap();
        for genuine in [true, false] {
            let directory = h2_dir(
                "nats-auth",
                &format!("NATS_URL={url}\n"),
                vec![device.clone()],
            );
            let request = auth_request();
            let raw = request.raw_json().unwrap();
            let mut verdicts = vec![
                serde_json::to_vec(&native_decision(
                    &impostor,
                    &device,
                    &request.request_id,
                    &raw,
                ))
                .unwrap(),
                serde_json::to_vec(&native_decision(
                    &signing,
                    &device,
                    &request.request_id,
                    &auth_request().raw_json().unwrap(),
                ))
                .unwrap(),
                b"[]".to_vec(),
            ];
            if genuine {
                verdicts.push(
                    serde_json::to_vec(&native_decision(
                        &signing,
                        &device,
                        &request.request_id,
                        &raw,
                    ))
                    .unwrap(),
                );
            }
            let peer = h2_nats_peer(
                &url,
                format!("oshioki.auth.{}", request.trusted.host),
                request.request_id.clone(),
                verdicts,
            )
            .await;
            let result =
                execute_auth_request_at(request, Duration::from_secs(4), &directory, None).await;
            peer.await.unwrap();
            if genuine {
                result.expect("the genuine assertion after the forgeries must authenticate");
            } else {
                let error = result.unwrap_err();
                assert_eq!(
                    check_error_exit_code(&error),
                    CHECK_RC_UNAVAILABLE,
                    "{error:#}"
                );
            }
            let _ = fs::remove_dir_all(&directory);
        }
    }

    /// A socket stub that acknowledges `request_id` (or `ack_id`, when given)
    /// and then sends `decision` as one frame.
    async fn h2_socket_stub(
        listener: tokio::net::UnixListener,
        ack_id: String,
        decision: Option<Vec<u8>>,
    ) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
        stream.read_exact(&mut prefix).await.unwrap();
        let length = oshioki_protocol::socket_v1::decode_frame_len(prefix).unwrap();
        let mut request = vec![0u8; length];
        stream.read_exact(&mut request).await.unwrap();
        let alive = oshioki_protocol::AliveV1::for_request(&ack_id);
        let frame = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&alive).unwrap())
            .unwrap();
        let _ = stream.write_all(&frame).await;
        if let Some(decision) = decision {
            let frame = oshioki_protocol::socket_v1::encode_frame(&decision).unwrap();
            let _ = stream.write_all(&frame).await;
        }
        let _ = stream.flush().await;
        let mut drain = Vec::new();
        let _ = stream.read_to_end(&mut drain).await;
    }

    async fn h2_socket_case(
        name: &str,
        devices: Vec<DevicePublicRecordV1>,
        server_origin: Option<&str>,
        decision: impl FnOnce(&RequestV1) -> Option<Vec<u8>>,
        ack_for_another_request: bool,
    ) -> anyhow::Error {
        let directory = h2_dir(name, "", devices);
        let socket = directory.join("agent.sock");
        fs::write(
            directory.join("config.env"),
            format!("OSHIOKI_AGENT_SOCKET={}\n", socket.display()),
        )
        .unwrap();
        if let Some(origin) = server_origin {
            h2_server_config(&directory, origin);
        }
        let request = build_synthetic_request();
        let ack_id = if ack_for_another_request {
            Uuid::new_v4().to_string()
        } else {
            request.request_id.clone()
        };
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let serve = tokio::spawn(h2_socket_stub(listener, ack_id, decision(&request)));
        let error = execute_request_at(request, Duration::from_secs(10), &directory, false)
            .await
            .unwrap_err();
        serve.abort();
        let _ = fs::remove_dir_all(&directory);
        error
    }

    /// An unsigned denial on the socket is not a decision: native agents
    /// always sign and the server never writes to the socket. It is
    /// unavailable and the server is never asked to confirm it, even for a
    /// pinned browser device.
    #[tokio::test]
    async fn socket_unsigned_denial_is_unavailable_without_asking_the_server() {
        let (browser, _) = webauthn_test_device();
        let (origin, contacted) = h2_counting_server();
        let fingerprint = browser.fingerprint.clone();
        let error = h2_socket_case(
            "socket-unsigned",
            vec![browser],
            Some(&origin),
            |request| {
                Some(h2_json(&DecisionV1::Deny(DenyV1 {
                    version: VERSION_V1,
                    request_id: request.request_id.clone(),
                    device_fingerprint: fingerprint,
                    signature: None,
                })))
            },
            false,
        )
        .await;
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert_eq!(contacted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// On the socket a forged signed denial or approval is unavailable; a
    /// verified denial still denies.
    #[tokio::test]
    async fn socket_forgeries_are_unavailable_and_a_verified_denial_denies() {
        let (device, signing) = super::tests::deny_test_device();
        let impostor = SigningKey::from_slice(&[80; 32]).unwrap();
        for (name, key, approve) in [
            ("socket-forged-deny", &impostor, false),
            ("socket-forged-approve", &impostor, true),
        ] {
            let error = h2_socket_case(
                name,
                vec![device.clone()],
                None,
                |request| {
                    Some(h2_json(&if approve {
                        h2_native_approval(key, &device, request)
                    } else {
                        DecisionV1::Deny(super::tests::deny_for(key, &request.request_id, &device))
                    }))
                },
                false,
            )
            .await;
            assert_eq!(
                check_error_exit_code(&error),
                CHECK_RC_UNAVAILABLE,
                "{name}: {error:#}"
            );
            assert!(
                display_error(&error).contains("cannot authenticate"),
                "{error:#}"
            );
        }
        let error = h2_socket_case(
            "socket-verified-deny",
            vec![device.clone()],
            None,
            |request| {
                Some(h2_json(&DecisionV1::Deny(super::tests::deny_for(
                    &signing,
                    &request.request_id,
                    &device,
                ))))
            },
            false,
        )
        .await;
        assert_eq!(check_error_exit_code(&error), CHECK_RC_DENIED, "{error:#}");
        assert!(
            display_error(&error).contains("explicitly denied"),
            "{error:#}"
        );
    }

    /// An acknowledgement for another request, or an authentication decision
    /// on the command socket, is not evidence about this request: with no
    /// NATS fallback both are unavailable.
    #[tokio::test]
    async fn socket_cross_request_and_cross_lane_messages_are_unavailable() {
        let (device, _) = super::tests::deny_test_device();
        let error = h2_socket_case(
            "socket-other-ack",
            vec![device.clone()],
            None,
            |_| None,
            true,
        )
        .await;
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert!(
            display_error(&error).contains("invalid socket daemon acknowledgement"),
            "{error:#}"
        );
        let (auth_device, auth_signing) = auth_test_device();
        let auth = auth_request();
        let cross_lane = serde_json::to_vec(&native_decision(
            &auth_signing,
            &auth_device,
            &auth.request_id,
            &auth.raw_json().unwrap(),
        ))
        .unwrap();
        let error = h2_socket_case(
            "socket-cross-lane",
            vec![device],
            None,
            |_| Some(cross_lane),
            false,
        )
        .await;
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
    }

    /// Host faults on the command lane are unavailable, as on the
    /// authentication lane: no config, a corrupt registry, no active device
    /// (revoking the last one), and a registry lock held past the budget.
    #[tokio::test]
    async fn command_lane_host_faults_are_unavailable() {
        let (device, _) = super::tests::deny_test_device();
        let socket_only = "OSHIOKI_AGENT_SOCKET=/nonexistent/oshioki-h2.sock\n";

        let directory = h2_dir("no-config", socket_only, vec![device.clone()]);
        fs::remove_file(directory.join("config.env")).unwrap();
        let error = execute_request_at(
            build_synthetic_request(),
            Duration::from_secs(5),
            &directory,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert!(
            display_error(&error).contains("read the transport configuration"),
            "{error:#}"
        );
        let _ = fs::remove_dir_all(&directory);

        let directory = h2_dir("corrupt-registry", socket_only, vec![device.clone()]);
        fs::write(directory.join("devices.json"), b"{not json").unwrap();
        let error = execute_request_at(
            build_synthetic_request(),
            Duration::from_secs(5),
            &directory,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert!(
            display_error(&error).contains("read the device registry"),
            "{error:#}"
        );
        let _ = fs::remove_dir_all(&directory);

        let mut revoked = device.clone();
        revoked.active = false;
        let directory = h2_dir("no-active", socket_only, vec![revoked]);
        let error = execute_request_at(
            build_synthetic_request(),
            Duration::from_secs(5),
            &directory,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        assert!(
            display_error(&error).contains("no active approval devices"),
            "{error:#}"
        );
        let _ = fs::remove_dir_all(&directory);

        let directory = h2_dir("lock-held", socket_only, vec![device]);
        let held = registry::Transaction::acquire(&directory).unwrap();
        let started = std::time::Instant::now();
        let error = execute_request_at(
            build_synthetic_request(),
            Duration::from_secs(5),
            &directory,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            started.elapsed() >= registry::DECISION_LOCK_BUDGET,
            "{error:#}"
        );
        assert_eq!(
            check_error_exit_code(&error),
            CHECK_RC_UNAVAILABLE,
            "{error:#}"
        );
        drop(held);
        let _ = fs::remove_dir_all(&directory);
    }

    /// A concurrent sudo holding the registry lock briefly is waited for, at
    /// the snapshot and at final authorization, instead of failing either.
    #[tokio::test]
    async fn a_briefly_held_registry_lock_is_waited_for() {
        let (device, _) = super::tests::deny_test_device();
        let directory = h2_dir("lock-brief", "", vec![device.clone()]);
        for phase in ["snapshot", "authorize"] {
            let (held, release) = std::sync::mpsc::channel();
            let holder_dir = directory.clone();
            let holder = std::thread::spawn(move || {
                let _lock = registry::Transaction::acquire(&holder_dir).unwrap();
                held.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
            });
            release.recv().unwrap();
            assert!(registry::Transaction::acquire(&directory).is_err());
            // The wait must yield: on this single-threaded runtime a task
            // that needs ~50 ms (a liveness watch, a deadline timer) only
            // runs if the lock wait is an await point, not a thread sleep.
            let ticked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let background_task = {
                let ticked = ticked.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    ticked.store(true, std::sync::atomic::Ordering::SeqCst);
                })
            };
            match phase {
                "snapshot" => {
                    registry::decision_snapshot(&directory).await.unwrap();
                }
                _ => {
                    final_authorization(&directory, &device, 0, now() + 60, None, false)
                        .await
                        .unwrap();
                }
            }
            assert!(
                ticked.load(std::sync::atomic::Ordering::SeqCst),
                "{phase}: the lock wait blocked the runtime"
            );
            background_task.await.unwrap();
            holder.join().unwrap();
        }
        let _ = fs::remove_dir_all(&directory);
    }
}
