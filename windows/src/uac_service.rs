//! Windows Desktop UAC approval verification, `SYSTEM`-only pipe framing, and
//! ephemeral administrator credential lease service.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::Path,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use futures::StreamExt as _;
use oshioki_protocol::{
    DeviceKindV1, DevicePublicRecordV1, HookConfigV1, UacDecisionV1, UacDenyKey, UacEnvelopeV1,
    UacRequestV1, is_uac_device, verify_native_uac_approval_v1, verify_uac_deny_v1,
    verify_webauthn_uac_approval_v1,
};
use oshioki_transport::{HookProgress, HookTransport};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroize;

use crate::approval::{APPROVAL_TIMEOUT, Registry, now};

/// Wire version for the local `SYSTEM`-only Credential Provider pipe.
pub const UAC_PIPE_PROTOCOL_VERSION: u8 = 1;

/// Maximum JSON frame size on the UAC pipe (64 KiB).
pub const MAX_UAC_PIPE_FRAME_BYTES: usize = 64 * 1024;

/// Per-SID cooldown enforced after an explicit `Denied` verdict to prevent
/// rapid back-to-back approver spam from a denied desktop session.
pub const UAC_DENY_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_DENY_COOLDOWN_ENTRIES: usize = 64;

/// Returns whether `requesting_sid` is present and authorized by `allowed_sids`.
pub fn is_uac_caller_allowed(requesting_sid: Option<&str>, allowed_sids: &[String]) -> bool {
    let Some(sid) = requesting_sid else {
        return false;
    };
    allowed_sids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(sid))
}

/// Bounded per-SID post-denial cooldown tracker.
pub struct UacDenyCooldown {
    entries: StdMutex<HashMap<String, Instant>>,
}

impl Default for UacDenyCooldown {
    fn default() -> Self {
        Self::new()
    }
}

impl UacDenyCooldown {
    pub fn new() -> Self {
        Self {
            entries: StdMutex::new(HashMap::new()),
        }
    }

    /// Returns the remaining cooldown duration if `sid` was recently denied.
    pub fn remaining(&self, sid: &str) -> Option<Duration> {
        self.remaining_at(sid, Instant::now())
    }

    fn remaining_at(&self, sid: &str, now: Instant) -> Option<Duration> {
        let key = sid.to_ascii_uppercase();
        let mut guard = self.entries.lock().ok()?;
        guard.retain(|_, &mut until| until > now);
        let until = *guard.get(&key)?;
        (until > now).then(|| until.saturating_duration_since(now))
    }

    /// Records a fresh `UAC_DENY_COOLDOWN` window for `sid`, bounding map size.
    pub fn record_denial(&self, sid: &str) {
        self.record_denial_at(sid, Instant::now());
    }

    fn record_denial_at(&self, sid: &str, now: Instant) {
        let key = sid.to_ascii_uppercase();
        if let Ok(mut guard) = self.entries.lock() {
            guard.retain(|_, &mut until| until > now);
            if !guard.contains_key(&key)
                && guard.len() >= MAX_DENY_COOLDOWN_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, until)| **until)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            guard.insert(key, now + UAC_DENY_COOLDOWN);
        }
    }
}

/// Request sent by `oshioki_uac_cp.dll` inside `consent.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacPipeRequest {
    pub version: u8,
    pub session_id: u32,
    pub secure_desktop: bool,
}

/// Decision or status update sent to `oshioki_uac_cp.dll` over the `SYSTEM` pipe.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UacPipeResponse {
    Status { message: String },
    Approved { username: String, password: String },
    Denied { message: String },
    Unavailable { message: String },
}

impl Drop for UacPipeResponse {
    fn drop(&mut self) {
        if let Self::Approved { username, password } = self {
            username.zeroize();
            password.zeroize();
        }
    }
}

impl std::fmt::Debug for UacPipeResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status { message } => formatter
                .debug_struct("Status")
                .field("message", message)
                .finish(),
            Self::Approved { username, .. } => formatter
                .debug_struct("Approved")
                .field("username", username)
                .field("password", &"[redacted]")
                .finish(),
            Self::Denied { message } => formatter
                .debug_struct("Denied")
                .field("message", message)
                .finish(),
            Self::Unavailable { message } => formatter
                .debug_struct("Unavailable")
                .field("message", message)
                .finish(),
        }
    }
}

/// Reads one 4-byte big-endian length-prefixed JSON frame asynchronously.
pub async fn read_uac_frame<T: for<'de> Deserialize<'de>>(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<T> {
    let len = reader.read_u32().await? as usize;
    if len == 0 || len > MAX_UAC_PIPE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid UAC pipe frame length",
        ));
    }
    let mut payload = vec![0_u8; len];
    if let Err(err) = reader.read_exact(&mut payload).await {
        payload.zeroize();
        return Err(err);
    }
    let parsed = serde_json::from_slice(&payload)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err));
    payload.zeroize();
    parsed
}

/// Writes one 4-byte big-endian length-prefixed JSON frame asynchronously.
pub async fn write_uac_frame<T: Serialize>(
    writer: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    let mut payload =
        serde_json::to_vec(value).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if payload.len() > MAX_UAC_PIPE_FRAME_BYTES {
        payload.zeroize();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UAC pipe frame exceeds limit",
        ));
    }
    let Ok(len) = u32::try_from(payload.len()) else {
        payload.zeroize();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length overflow",
        ));
    };
    let result = async {
        writer.write_u32(len).await?;
        writer.write_all(&payload).await?;
        writer.flush().await
    }
    .await;
    payload.zeroize();
    result
}

/// Verification outcome for one candidate `UacDecisionV1`.
#[derive(Debug, PartialEq, Eq)]
pub enum UacVerdict {
    Approved(DevicePublicRecordV1),
    Denied,
    Ignored(&'static str),
}

/// Verifies a candidate `UacDecisionV1` against pinned hardware devices
/// (`SecureEnclave` or `WebAuthn`), per-device `UacDenyKey`s, and optional
/// `WebAuthn` `HookConfigV1`.
pub fn judge_uac(
    decision: &UacDecisionV1,
    request: &UacRequestV1,
    raw_request: &[u8],
    approvers: &[DevicePublicRecordV1],
    deny_keys: &BTreeMap<String, UacDenyKey>,
    hook_config: Option<&HookConfigV1>,
    at: i64,
) -> UacVerdict {
    let find_pinned = |fingerprint: &str| {
        approvers.iter().find(|device| {
            device.active && is_uac_device(device) && device.fingerprint == fingerprint
        })
    };
    match decision {
        UacDecisionV1::ApproveNative(approval) => {
            if approval.request_id != request.request_id {
                return UacVerdict::Ignored("native UAC approval is for another request");
            }
            let Some(device) = find_pinned(&approval.device_fingerprint) else {
                return UacVerdict::Ignored("native UAC approval is not from a pinned device");
            };
            if device.kind != DeviceKindV1::SecureEnclave {
                return UacVerdict::Ignored("native UAC approval requires Secure Enclave device");
            }
            if verify_native_uac_approval_v1(approval, raw_request, device, at).is_err() {
                return UacVerdict::Ignored("native UAC approval signature does not verify");
            }
            UacVerdict::Approved(device.clone())
        }
        UacDecisionV1::ApproveWebauthn(approval) => {
            if approval.request_id != request.request_id {
                return UacVerdict::Ignored("WebAuthn UAC approval is for another request");
            }
            let Some(config) = hook_config else {
                return UacVerdict::Ignored("WebAuthn configuration unavailable");
            };
            let Some(device) = find_pinned(&approval.device_fingerprint) else {
                return UacVerdict::Ignored("WebAuthn UAC approval is not from a pinned device");
            };
            if device.kind != DeviceKindV1::Webauthn {
                return UacVerdict::Ignored("WebAuthn UAC approval requires WebAuthn device");
            }
            if verify_webauthn_uac_approval_v1(approval, raw_request, device, config, at).is_err() {
                return UacVerdict::Ignored("WebAuthn UAC approval signature does not verify");
            }
            UacVerdict::Approved(device.clone())
        }
        UacDecisionV1::Deny(denial) => {
            if denial.request_id != request.request_id {
                return UacVerdict::Ignored("UAC denial is for another request");
            }
            let Some(device) = find_pinned(&denial.device_fingerprint) else {
                return UacVerdict::Ignored("UAC denial is not from a pinned device");
            };
            let Some(deny_key) = deny_keys.get(&device.fingerprint) else {
                return UacVerdict::Ignored("no UAC deny key for device");
            };
            if verify_uac_deny_v1(denial, raw_request, &request.request_id, device, deny_key)
                .is_err()
            {
                return UacVerdict::Ignored("UAC denial MAC does not verify");
            }
            UacVerdict::Denied
        }
    }
}

/// Final authorization check immediately before enabling the ephemeral admin
/// account: verifies the request is unexpired and the approving device was not
/// revoked or replaced while waiting.
pub fn authorize_uac(
    before: &Registry,
    current: &Registry,
    device: &DevicePublicRecordV1,
    expires_at: i64,
    at: i64,
) -> Result<()> {
    if expires_at <= at {
        bail!("the UAC approval request expired");
    }
    if current.revocation_epoch != before.revocation_epoch
        || !current
            .uac_approvers()
            .iter()
            .any(|stored| stored == device)
    {
        bail!("the approving device was revoked or changed while waiting");
    }
    Ok(())
}

/// Verified UAC approval that must be rechecked under `execution_guard`
/// immediately before enabling the dedicated admin account.
pub struct UacApproval {
    registry: Registry,
    device: DevicePublicRecordV1,
    expires_at: i64,
}

impl UacApproval {
    pub fn recheck(&self, directory: &Path) -> Result<std::fs::File> {
        let guard = crate::enrollment::execution_guard(directory)?;
        authorize_uac(
            &self.registry,
            &Registry::load(directory)?,
            &self.device,
            self.expires_at,
            now(),
        )?;
        Ok(guard)
    }

    pub fn device(&self) -> &DevicePublicRecordV1 {
        &self.device
    }
}

/// Terminal non-approval outcome returned by `obtain_uac`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UacObtainError {
    Denied,
    Unavailable(String),
}

/// Seals `request` to all active `SecureEnclave | Webauthn` devices in
/// `directory`, publishes on the UAC transport lane, and returns the first
/// cryptographically verified approval or authenticated denial.
pub async fn obtain_uac(
    directory: &Path,
    transport: &dyn HookTransport,
    request: &UacRequestV1,
    hook_config: Option<&HookConfigV1>,
    status: Arc<dyn Fn(String) + Send + Sync>,
) -> std::result::Result<UacApproval, UacObtainError> {
    let registry = Registry::load(directory)
        .map_err(|_| UacObtainError::Unavailable("Cannot load Oshioki device registry".into()))?;
    let approvers = registry.uac_approvers();
    if approvers.is_empty() {
        return Err(UacObtainError::Unavailable(
            "No active Mac or phone is pinned for UAC".into(),
        ));
    }
    if request.validate_at(now()).is_err() {
        return Err(UacObtainError::Unavailable(
            "Invalid or expired UAC request".into(),
        ));
    }
    let sealed = UacEnvelopeV1::seal(request, &approvers)
        .map_err(|_| UacObtainError::Unavailable("Failed to seal UAC request".into()))?;
    let has_browser_recipient = approvers
        .iter()
        .any(|device| device.kind == DeviceKindV1::Webauthn);
    let payload = serde_json::to_vec(&sealed.envelope)
        .map_err(|_| UacObtainError::Unavailable("Failed to encode UAC envelope".into()))?;

    let progress_cb = Arc::clone(&status);
    let progress = Arc::new(move |event: HookProgress| {
        progress_cb(match event {
            HookProgress::TransportFailed(_) => "Cannot reach Oshioki approval bus".into(),
            HookProgress::DaemonNotResponding(_) => "Oshioki approver not responding".into(),
            HookProgress::RequestDelivered => "Waiting for approval on phone or Mac...".into(),
            HookProgress::WaitingForApproval => "Waiting for Oshioki approval...".into(),
            HookProgress::ProtocolFailed(_) => "Oshioki approval protocol error".into(),
        });
    });

    let mut decisions = transport
        .request_uac(
            &request.trusted.host,
            &request.request_id,
            payload,
            APPROVAL_TIMEOUT,
            has_browser_recipient,
            progress,
        )
        .await
        .map_err(|_| UacObtainError::Unavailable("Cannot reach Oshioki approval bus".into()))?;

    while let Some(decision) = decisions.next().await {
        let decision = decision.map_err(|_| {
            UacObtainError::Unavailable("Oshioki approval timed out — use local password".into())
        })?;
        match judge_uac(
            &decision,
            request,
            &sealed.raw_json,
            &approvers,
            &sealed.deny_keys,
            hook_config,
            now(),
        ) {
            UacVerdict::Approved(device) => {
                return Ok(UacApproval {
                    registry,
                    device,
                    expires_at: request.expires_at,
                });
            }
            UacVerdict::Denied => return Err(UacObtainError::Denied),
            UacVerdict::Ignored(_) => {}
        }
    }
    Err(UacObtainError::Unavailable(
        "No valid Oshioki approval arrived".into(),
    ))
}

#[cfg(windows)]
pub use imp::serve_uac;

#[cfg(windows)]
mod imp {
    use std::{
        io::Write as _,
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use anyhow::{Context as _, Result, bail};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWrite},
        net::windows::named_pipe::NamedPipeServer,
        sync::{Mutex, Semaphore, mpsc, oneshot},
        time::timeout,
    };

    use super::{
        UAC_PIPE_PROTOCOL_VERSION, UacDenyCooldown, UacObtainError, UacPipeRequest,
        UacPipeResponse, is_uac_caller_allowed, obtain_uac, read_uac_frame, write_uac_frame,
    };
    use crate::{
        approval,
        enrollment::{connect, read_hook_config, read_uac_admin},
        uac_admin::{enable_with_ephemeral_password, scramble_and_disable},
        uac_context::{
            build_uac_request, enrich_target, fallback_target_from_scan, resolve_requesting_user,
            verify_consent_peer, wait_process_exit,
        },
        uac_etw::UacEtwStore,
        win,
    };

    const PIPE_IO_TIMEOUT: Duration = Duration::from_secs(5);
    const ETW_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
    const ENRICH_TIMEOUT: Duration = Duration::from_secs(3);
    const MAX_ADMIN_LEASE: Duration = Duration::from_secs(10);
    const MAX_UAC_CLIENTS: usize = 8;
    const MAX_UAC_QUESTIONS: usize = 4;
    const MAX_ENRICH_CONCURRENCY: usize = 4;

    /// RAII guard that attempts to disable and scramble the dedicated UAC admin
    /// account on every exit path, logs to `service.log` if teardown fails, and
    /// marks the UAC lane unhealthy so no new UAC requests are served until an
    /// operator resolves the account issue.
    struct EphemeralAdminLease {
        account: String,
        directory: PathBuf,
        uac_enabled_healthy: Arc<AtomicBool>,
    }

    impl Drop for EphemeralAdminLease {
        fn drop(&mut self) {
            if scramble_and_disable(&self.account).is_err() {
                self.uac_enabled_healthy.store(false, Ordering::Release);
                log_uac(
                    &self.directory,
                    "uac admin teardown scramble/disable failed; UAC lane disabled",
                );
            }
        }
    }

    /// RAII guard ensuring the `consent.exe` exit watcher thread stops on every
    /// exit path.
    struct StopWatchGuard(Arc<AtomicBool>);

    impl Drop for StopWatchGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn log_uac(directory: &Path, event: &str) {
        let path = directory.join("service.log");
        if path
            .metadata()
            .is_ok_and(|metadata| metadata.len() >= 1_048_576)
        {
            let _ = std::fs::File::create(&path);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{} {event}", approval::now());
        }
    }

    fn host_name() -> Result<String> {
        let host = std::env::var("COMPUTERNAME")
            .context("COMPUTERNAME unset")?
            .to_ascii_lowercase();
        if host.is_empty()
            || !host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            bail!("computer name cannot be used as a UAC approval subject");
        }
        Ok(host)
    }

    async fn send_response(
        writer: &mut (impl AsyncWrite + Unpin),
        response: &UacPipeResponse,
    ) -> Result<()> {
        timeout(PIPE_IO_TIMEOUT, write_uac_frame(writer, response))
            .await
            .context("timed out writing UAC response")??;
        Ok(())
    }

    /// Accepts connections on the `SYSTEM`-only `\\.\pipe\oshioki-uac` pipe.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_uac(
        mut pipe: NamedPipeServer,
        directory: PathBuf,
        allowed_sids: Vec<String>,
        etw_store: Arc<UacEtwStore>,
        etw_consumer: Option<Arc<crate::uac_etw::UacEtwConsumer>>,
        uac_admin_lock: Arc<Mutex<()>>,
        uac_enabled_healthy: Arc<AtomicBool>,
    ) -> Result<()> {
        let clients = Arc::new(Semaphore::new(MAX_UAC_CLIENTS));
        let questions = Arc::new(Semaphore::new(MAX_UAC_QUESTIONS));
        let enrich_permits = Arc::new(Semaphore::new(MAX_ENRICH_CONCURRENCY));
        let deny_cooldown = Arc::new(UacDenyCooldown::new());
        loop {
            let slot = Arc::clone(&clients).acquire_owned().await?;
            pipe.connect().await.context("accept UAC provider client")?;
            let connected = std::mem::replace(&mut pipe, win::create_uac_pipe(false)?);
            let directory = directory.clone();
            let allowed_sids = allowed_sids.clone();
            let etw_store = Arc::clone(&etw_store);
            let etw_consumer = etw_consumer.clone();
            let uac_admin_lock = Arc::clone(&uac_admin_lock);
            let questions = Arc::clone(&questions);
            let enrich_permits = Arc::clone(&enrich_permits);
            let deny_cooldown = Arc::clone(&deny_cooldown);
            let uac_enabled_healthy = Arc::clone(&uac_enabled_healthy);
            tokio::spawn(async move {
                let _slot = slot;
                if handle_uac_client(
                    connected,
                    &directory,
                    &allowed_sids,
                    &etw_store,
                    etw_consumer.as_deref(),
                    &uac_admin_lock,
                    &questions,
                    &enrich_permits,
                    &deny_cooldown,
                    &uac_enabled_healthy,
                )
                .await
                .is_err()
                {
                    log_uac(&directory, "uac pipe client closed or rejected");
                }
            });
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn handle_uac_client(
        mut pipe: NamedPipeServer,
        directory: &Path,
        allowed_sids: &[String],
        etw_store: &UacEtwStore,
        etw_consumer: Option<&crate::uac_etw::UacEtwConsumer>,
        uac_admin_lock: &Mutex<()>,
        questions: &Semaphore,
        enrich_permits: &Arc<Semaphore>,
        deny_cooldown: &UacDenyCooldown,
        uac_enabled_healthy: &Arc<AtomicBool>,
    ) -> Result<()> {
        let req: UacPipeRequest = timeout(PIPE_IO_TIMEOUT, read_uac_frame(&mut pipe))
            .await
            .context("UAC provider sent no request")??;
        if req.version != UAC_PIPE_PROTOCOL_VERSION {
            let _ = send_response(
                &mut pipe,
                &UacPipeResponse::Unavailable {
                    message: "Unsupported Oshioki UAC protocol version".into(),
                },
            )
            .await;
            bail!("unsupported UAC pipe protocol version");
        }

        let consent_pid = win::pipe_client_pid(&pipe)?;
        let Ok(peer) = verify_consent_peer(consent_pid) else {
            log_uac(directory, "rejected non-consent UAC pipe peer");
            bail!("pipe client failed consent.exe + Appinfo verification");
        };
        let consent_handle = Arc::new(peer.process_handle);

        if !uac_enabled_healthy.load(Ordering::Acquire) {
            log_uac(
                directory,
                "uac request refused: UAC admin account unhealthy",
            );
            send_response(
                &mut pipe,
                &UacPipeResponse::Unavailable {
                    message: "Windows UAC approval unavailable — use local password".into(),
                },
            )
            .await?;
            return Ok(());
        }

        let Some(admin_account) = read_uac_admin(directory)? else {
            send_response(
                &mut pipe,
                &UacPipeResponse::Unavailable {
                    message: "Windows UAC approval is not configured — use local password".into(),
                },
            )
            .await?;
            return Ok(());
        };

        let Ok(_question_slot) = questions.try_acquire() else {
            send_response(
                &mut pipe,
                &UacPipeResponse::Unavailable {
                    message: "Too many pending UAC approvals — use local password".into(),
                },
            )
            .await?;
            return Ok(());
        };

        let scan = if let Some(event) =
            etw_store.take_for_pid(peer.consent_pid, peer.creation_time_100ns)
        {
            Some(event)
        } else {
            if let Some(consumer) = etw_consumer {
                consumer.flush();
            }
            if let Some(event) = etw_store
                .wait_for_pid(peer.consent_pid, peer.creation_time_100ns, ETW_WAIT_TIMEOUT)
                .await
            {
                Some(event)
            } else {
                if let Some(consumer) = etw_consumer {
                    consumer.flush();
                }
                etw_store
                    .wait_for_pid(peer.consent_pid, peer.creation_time_100ns, ETW_WAIT_TIMEOUT)
                    .await
            }
        };
        let requestor_pid = scan
            .as_ref()
            .and_then(|ev| (ev.requestor_pid != 0).then_some(ev.requestor_pid));
        let (requesting_user, requesting_sid) =
            resolve_requesting_user(requestor_pid, req.session_id);

        // Enforce `OSHIOKI_ALLOWED_SIDS` strictly on the UAC lane before
        // inspecting target files or publishing anything to NATS.
        if !is_uac_caller_allowed(requesting_sid.as_deref(), allowed_sids) {
            log_uac(directory, "uac caller SID not authorized");
            send_response(
                &mut pipe,
                &UacPipeResponse::Unavailable {
                    message: "Account not authorized for Oshioki UAC — use local password".into(),
                },
            )
            .await?;
            return Ok(());
        }
        let authorized_sid = requesting_sid.clone().unwrap_or_default();
        if deny_cooldown.remaining(&authorized_sid).is_some() {
            log_uac(directory, "uac request rate-limited after recent denial");
            send_response(
                &mut pipe,
                &UacPipeResponse::Unavailable {
                    message: "Recently denied — wait a few seconds or use local password".into(),
                },
            )
            .await?;
            return Ok(());
        }

        let host = host_name()?;
        let hook_config = read_hook_config(directory).ok();

        let (mut reader, mut writer) = tokio::io::split(pipe);

        // Start the `consent.exe` exit watcher BEFORE running `enrich_target`
        // so closing UAC cancels slow enrichment or in-flight NATS waits immediately.
        let stop_watch = Arc::new(AtomicBool::new(false));
        let stop_watch_guard = StopWatchGuard(Arc::clone(&stop_watch));
        let (exit_tx, mut exit_rx) = oneshot::channel::<()>();
        {
            let handle = Arc::clone(&consent_handle);
            let stop = Arc::clone(&stop_watch);
            tokio::task::spawn_blocking(move || {
                while !stop.load(Ordering::Acquire) {
                    if wait_process_exit(&handle, Some(Duration::from_millis(200))) {
                        let _ = exit_tx.send(());
                        return;
                    }
                }
            });
        }

        let mut pipe_eof_buf = [0_u8; 1];
        let scan_backup = scan.clone();
        let observed = if let Ok(enrich_permit) = Arc::clone(enrich_permits).try_acquire_owned() {
            let session_id = req.session_id;
            let enrich_task = timeout(
                ENRICH_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    let _permit = enrich_permit;
                    enrich_target(scan, session_id)
                }),
            );
            tokio::select! {
                biased;
                _ = reader.read(&mut pipe_eof_buf) => {
                    log_uac(directory, "uac prompt closed during target inspection");
                    return Ok(());
                }
                _ = &mut exit_rx => {
                    log_uac(directory, "consent.exe exited during target inspection");
                    return Ok(());
                }
                res = enrich_task => match res {
                    Ok(Ok(obs)) => obs,
                    Ok(Err(_)) => {
                        log_uac(directory, "uac target inspection failed; using ETW metadata");
                        fallback_target_from_scan(scan_backup)
                    }
                    Err(_) => {
                        log_uac(directory, "uac target inspection timed out; using ETW metadata");
                        fallback_target_from_scan(scan_backup)
                    }
                },
            }
        } else {
            log_uac(
                directory,
                "uac target inspection concurrency limit reached; using ETW metadata",
            );
            fallback_target_from_scan(scan_backup)
        };

        let approval_result = {
            let (status_tx, mut status_rx) = mpsc::unbounded_channel();
            let ask = async {
                let transport = connect(directory).await.map_err(|_| {
                    UacObtainError::Unavailable("Cannot connect to Oshioki approval bus".into())
                })?;
                let request = build_uac_request(
                    &host,
                    req.session_id,
                    requesting_user,
                    requesting_sid,
                    &admin_account,
                    req.secure_desktop,
                    observed,
                    approval::now(),
                )
                .map_err(|_| UacObtainError::Unavailable("Failed to build UAC request".into()))?;
                let report = status_tx.clone();
                let approval = obtain_uac(
                    directory,
                    &transport,
                    &request,
                    hook_config.as_ref(),
                    Arc::new(move |msg| {
                        let _ = report.send(msg);
                    }),
                )
                .await?;
                Ok::<_, UacObtainError>((request.request_id, approval))
            };
            tokio::pin!(ask);
            loop {
                tokio::select! {
                    biased;
                    _ = reader.read(&mut pipe_eof_buf) => {
                        log_uac(directory, "uac prompt closed while waiting");
                        return Ok(());
                    }
                    _ = &mut exit_rx => {
                        log_uac(directory, "consent.exe exited while waiting");
                        return Ok(());
                    }
                    Some(message) = status_rx.recv() => {
                        let _ = send_response(&mut writer, &UacPipeResponse::Status { message }).await;
                    }
                    result = &mut ask => {
                        break result;
                    }
                }
            }
        };
        drop(stop_watch_guard);

        let (request_id, approval) = match approval_result {
            Ok(pair) => pair,
            Err(UacObtainError::Denied) => {
                deny_cooldown.record_denial(&authorized_sid);
                log_uac(directory, "uac request denied");
                let _ = send_response(
                    &mut writer,
                    &UacPipeResponse::Denied {
                        message: "Denied on your Oshioki device".into(),
                    },
                )
                .await;
                return Ok(());
            }
            Err(UacObtainError::Unavailable(message)) => {
                log_uac(directory, "uac request unavailable");
                let _ = send_response(&mut writer, &UacPipeResponse::Unavailable { message }).await;
                return Ok(());
            }
        };

        deliver_ephemeral_lease(
            &mut writer,
            directory,
            allowed_sids,
            uac_admin_lock,
            uac_enabled_healthy,
            &admin_account,
            &request_id,
            &approval,
            consent_handle,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver_ephemeral_lease(
        writer: &mut (impl AsyncWrite + Unpin),
        directory: &Path,
        allowed_sids: &[String],
        uac_admin_lock: &Mutex<()>,
        uac_enabled_healthy: &Arc<AtomicBool>,
        admin_account: &str,
        request_id: &str,
        approval: &super::UacApproval,
        consent_handle: Arc<std::os::windows::io::OwnedHandle>,
    ) -> Result<()> {
        // Serialize access to the dedicated ephemeral local admin account.
        let _admin_mutex = uac_admin_lock.lock().await;
        if !uac_enabled_healthy.load(Ordering::Acquire) {
            log_uac(
                directory,
                "uac request refused before lease: UAC admin account unhealthy",
            );
            let _ = send_response(
                writer,
                &UacPipeResponse::Unavailable {
                    message: "Windows UAC approval unavailable — use local password".into(),
                },
            )
            .await;
            return Ok(());
        }
        let Ok(exec_guard) = approval.recheck(directory) else {
            log_uac(directory, "uac approval failed final pin recheck");
            let _ = send_response(
                writer,
                &UacPipeResponse::Unavailable {
                    message: "Approving device was revoked or expired".into(),
                },
            )
            .await;
            return Ok(());
        };

        let Ok(ephemeral_password) = enable_with_ephemeral_password(admin_account, allowed_sids)
        else {
            drop(exec_guard);
            log_uac(directory, "failed to enable ephemeral UAC admin");
            let _ = send_response(
                writer,
                &UacPipeResponse::Unavailable {
                    message: "Could not prepare Oshioki admin account".into(),
                },
            )
            .await;
            return Ok(());
        };
        // From this point onward, dropping `_lease` attempts to disable and
        // scramble the dedicated local admin account and marks the UAC lane
        // unhealthy if teardown fails.
        let _lease = EphemeralAdminLease {
            account: admin_account.to_owned(),
            directory: directory.to_path_buf(),
            uac_enabled_healthy: Arc::clone(uac_enabled_healthy),
        };
        drop(exec_guard);

        let approved_frame = UacPipeResponse::Approved {
            username: format!(r".\{admin_account}"),
            password: (*ephemeral_password).clone(),
        };
        drop(ephemeral_password);
        let sent = send_response(writer, &approved_frame).await;
        drop(approved_frame);

        if sent.is_ok() {
            log_uac(directory, &format!("uac approved request={request_id}"));
            let _ = tokio::task::spawn_blocking(move || {
                let _ = wait_process_exit(&consent_handle, Some(MAX_ADMIN_LEASE));
            })
            .await;
        }
        // `_lease` drops here and unconditionally calls `scramble_and_disable`.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uac_context::build_uac_request;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use oshioki_protocol::{
        ObservedUacTargetV1, UAC_WIRE_VERSION, UacApproveNativeV1, UacApproveWebauthnV1,
        UacRequestKindV1, UacTargetV1, UacTrustStateV1, VERSION_V1, build_uac_deny_v1,
        device_fingerprint, encode_base64url, native_credential_id, uac_approve_challenge,
    };
    use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
    use sha2::{Digest as _, Sha256};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn enclave_device(k: &SigningKey, box_seed: u8) -> DevicePublicRecordV1 {
        let point = k.verifying_key().to_sec1_point(false);
        let pub_bytes = point.as_bytes();
        let cred_id = native_credential_id(pub_bytes);
        let secret = x25519_dalek::StaticSecret::from([box_seed; 32]);
        let box_pub = x25519_dalek::PublicKey::from(&secret);
        DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::SecureEnclave,
            fingerprint: device_fingerprint(&cred_id, pub_bytes, box_pub.as_bytes()),
            credential_id: encode_base64url(&cred_id),
            credential_public_key: encode_base64url(pub_bytes),
            box_public_key: encode_base64url(box_pub.as_bytes()),
            label: "test-mac".into(),
            api_token_hash: encode_base64url(&[1; 32]),
            sign_count: 0,
            active: true,
        }
    }

    fn sample_uac_request() -> UacRequestV1 {
        build_uac_request(
            "win11-host",
            1,
            Some(r"WIN11-HOST\alice".into()),
            Some("S-1-5-21-1-2-3-1001".into()),
            "oshioki-admin",
            true,
            ObservedUacTargetV1::Available(UacTargetV1 {
                request_kind: UacRequestKindV1::Exe {
                    application_name: r"C:\Windows\System32\cmd.exe".into(),
                    command_line: Some("cmd.exe".into()),
                    dll_param: None,
                },
                trust_state: UacTrustStateV1::Trusted,
                binary: None,
                msi_package: None,
                caller_pid: Some(2048),
                caller_chain: Vec::new(),
                is_shell_or_interpreter: true,
            }),
            10_000,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn pipe_frames_round_trip_and_redact_password() {
        let req = UacPipeRequest {
            version: UAC_PIPE_PROTOCOL_VERSION,
            session_id: 1,
            secure_desktop: true,
        };
        let mut wire = Vec::new();
        write_uac_frame(&mut wire, &req).await.unwrap();
        let decoded: UacPipeRequest = read_uac_frame(&mut wire.as_slice()).await.unwrap();
        assert_eq!(decoded, req);

        let resp = UacPipeResponse::Approved {
            username: r".\oshioki-admin".into(),
            password: "ephemeral-secret-password".into(),
        };
        assert!(!format!("{resp:?}").contains("ephemeral-secret-password"));
        let mut rwire = Vec::new();
        write_uac_frame(&mut rwire, &resp).await.unwrap();
        let decoded_resp: UacPipeResponse = read_uac_frame(&mut rwire.as_slice()).await.unwrap();
        assert_eq!(decoded_resp, resp);
    }

    #[test]
    fn judge_uac_accepts_native_approval_and_authenticated_deny_only() {
        let signer = key(11);
        let device = enclave_device(&signer, 21);
        let request = sample_uac_request();
        let sealed = UacEnvelopeV1::seal(&request, std::slice::from_ref(&device)).unwrap();
        let approvers = [device.clone()];

        // Valid native approval.
        let sig: Signature = signer.sign(&uac_approve_challenge(&sealed.raw_json));
        let approve = UacDecisionV1::ApproveNative(UacApproveNativeV1 {
            version: UAC_WIRE_VERSION,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: encode_base64url(sig.to_der().as_bytes()),
        });
        assert_eq!(
            judge_uac(
                &approve,
                &request,
                &sealed.raw_json,
                &approvers,
                &sealed.deny_keys,
                None,
                10_010
            ),
            UacVerdict::Approved(device.clone())
        );

        // Forged native approval is ignored.
        let bad_sig: Signature = key(99).sign(&uac_approve_challenge(&sealed.raw_json));
        let forged = UacDecisionV1::ApproveNative(UacApproveNativeV1 {
            version: UAC_WIRE_VERSION,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: encode_base64url(bad_sig.to_der().as_bytes()),
        });
        assert!(matches!(
            judge_uac(
                &forged,
                &request,
                &sealed.raw_json,
                &approvers,
                &sealed.deny_keys,
                None,
                10_010
            ),
            UacVerdict::Ignored(_)
        ));

        // Authenticated denial with derived UacDenyKey succeeds.
        let deny_key = sealed.deny_keys.get(&device.fingerprint).unwrap();
        let denial = build_uac_deny_v1(
            deny_key,
            &sealed.raw_json,
            &request.request_id,
            &device.fingerprint,
        )
        .unwrap();
        assert_eq!(
            judge_uac(
                &UacDecisionV1::Deny(denial),
                &request,
                &sealed.raw_json,
                &approvers,
                &sealed.deny_keys,
                None,
                10_010
            ),
            UacVerdict::Denied
        );

        // Wrong-key denial is ignored.
        let wrong_key = UacDenyKey::derive_from_shared(&[0xAB; 32]);
        let bad_deny = build_uac_deny_v1(
            &wrong_key,
            &sealed.raw_json,
            &request.request_id,
            &device.fingerprint,
        )
        .unwrap();
        assert!(matches!(
            judge_uac(
                &UacDecisionV1::Deny(bad_deny),
                &request,
                &sealed.raw_json,
                &approvers,
                &sealed.deny_keys,
                None,
                10_010
            ),
            UacVerdict::Ignored(_)
        ));
    }

    #[test]
    fn judge_uac_verifies_webauthn_approval_with_hook_config() {
        let signer = key(33);
        let point = signer.verifying_key().to_sec1_point(false);
        let x = point.x().unwrap();
        let y = point.y().unwrap();
        // Minimal COSE EC2 P-256 public key map {1:2, 3:-7, -1:1, -2:x, -3:y}.
        let mut cose = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend_from_slice(x);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(y);

        let cred_id = vec![0x42; 32];
        let secret = x25519_dalek::StaticSecret::from([44; 32]);
        let box_pub = x25519_dalek::PublicKey::from(&secret);
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::Webauthn,
            fingerprint: device_fingerprint(&cred_id, &cose, box_pub.as_bytes()),
            credential_id: encode_base64url(&cred_id),
            credential_public_key: encode_base64url(&cose),
            box_public_key: encode_base64url(box_pub.as_bytes()),
            label: "phone".into(),
            api_token_hash: encode_base64url(&[2; 32]),
            sign_count: 1,
            active: true,
        };
        let config = HookConfigV1 {
            version: VERSION_V1,
            origin: "https://oshioki.example".into(),
            rp_id: "oshioki.example".into(),
            server_base_url: "https://oshioki.example".into(),
        };

        let request = sample_uac_request();
        let sealed = UacEnvelopeV1::seal(&request, std::slice::from_ref(&device)).unwrap();
        let challenge = URL_SAFE_NO_PAD.encode(uac_approve_challenge(&sealed.raw_json));
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://oshioki.example","crossOrigin":false}}"#
        );
        let mut auth_data = Sha256::digest(config.rp_id.as_bytes()).to_vec();
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&2_u32.to_be_bytes());
        let mut assertion_payload = auth_data.clone();
        assertion_payload.extend_from_slice(&Sha256::digest(client_data_json.as_bytes()));
        let sig: Signature = signer.sign(&assertion_payload);

        let approval = UacDecisionV1::ApproveWebauthn(UacApproveWebauthnV1 {
            version: UAC_WIRE_VERSION,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            credential_id: device.credential_id.clone(),
            authenticator_data: encode_base64url(&auth_data),
            client_data_json: encode_base64url(client_data_json.as_bytes()),
            signature: encode_base64url(sig.to_der().as_bytes()),
        });

        // Missing hook_config is ignored; valid hook_config approves.
        assert!(matches!(
            judge_uac(
                &approval,
                &request,
                &sealed.raw_json,
                std::slice::from_ref(&device),
                &sealed.deny_keys,
                None,
                10_010
            ),
            UacVerdict::Ignored(_)
        ));
        assert_eq!(
            judge_uac(
                &approval,
                &request,
                &sealed.raw_json,
                std::slice::from_ref(&device),
                &sealed.deny_keys,
                Some(&config),
                10_010
            ),
            UacVerdict::Approved(device)
        );
    }

    #[test]
    fn uac_caller_allowlist_requires_matching_sid() {
        let allowed = vec!["S-1-5-21-1-2-3-1001".into()];
        assert!(is_uac_caller_allowed(Some("S-1-5-21-1-2-3-1001"), &allowed));
        assert!(is_uac_caller_allowed(Some("s-1-5-21-1-2-3-1001"), &allowed));
        assert!(!is_uac_caller_allowed(
            Some("S-1-5-21-1-2-3-1002"),
            &allowed
        ));
        assert!(!is_uac_caller_allowed(None, &allowed));
        assert!(!is_uac_caller_allowed(Some("S-1-5-21-1-2-3-1001"), &[]));
    }

    #[test]
    fn uac_deny_cooldown_enforces_window_and_bounds_size() {
        let cooldown = UacDenyCooldown::new();
        let t0 = Instant::now();
        let sid = "S-1-5-21-1-2-3-1001";
        assert!(cooldown.remaining_at(sid, t0).is_none());

        cooldown.record_denial_at(sid, t0);
        assert!(
            cooldown
                .remaining_at("s-1-5-21-1-2-3-1001", t0 + Duration::from_secs(2))
                .is_some()
        );
        assert!(
            cooldown
                .remaining_at(sid, t0 + UAC_DENY_COOLDOWN + Duration::from_millis(1))
                .is_none()
        );

        // Table size stays bounded at `MAX_DENY_COOLDOWN_ENTRIES`.
        for i in 0..80_u32 {
            cooldown.record_denial_at(
                &format!("S-1-5-21-1-2-3-{}", 2000 + i),
                t0 + Duration::from_millis(u64::from(i)),
            );
        }
        assert!(cooldown.entries.lock().unwrap().len() <= MAX_DENY_COOLDOWN_ENTRIES);
    }
}
