//! Persistent relay and browser application for sudo approval.

mod db;
mod env_file;
mod socket_activation;
#[cfg(target_os = "linux")]
mod tailscale;

#[cfg(test)]
mod crypto_compat_tests;

use anyhow::{Context as _, Result, bail};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use clap::Parser;
use db::{AssertionRejected, InsertResult, RequestLifecycle, Store};
use env_file::ServerEnv;
use futures::StreamExt as _;
use oshioki_protocol::{
    AUTH_ENVELOPE_TYPE, ActivationV1, AliveV1, ApproveV1, AuthApproveWebauthnV1, AuthDecisionV1,
    AuthEnvelopeV1, DecisionV1, DenyV1, EnrollmentIntentV1, EnrollmentSubmissionV1,
    RequestEnvelopeV1, SealedDeviceBodyV1, TOOL_APPROVAL_SUBJECT, TOOL_ENVELOPE_TYPE,
    ToolAcknowledgementV1, ToolApprovalDecisionV1, ToolApprovalEnvelopeV1, ToolSealedBodyV1,
    UAC_ENVELOPE_TYPE, UacApproveWebauthnV1, UacDecisionV1, UacDenyV1, UacEnvelopeV1,
    VerifiedAssertionV1, verify_tool_decision_v1,
};
use oshioki_transport::{Ack, JetStreamMessage, NatsTransport, ServerTransport};
use p256::{
    ecdsa::signature::Signer as _,
    elliptic_curve::Generate as _,
    pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path as FsPath, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;
use tokio_util::io::ReaderStream;
use tracing::{error, info, warn};
use web_push_native::{Auth as WebPushAuth, WebPushBuilder};

/// Every path the authentication lane serves. The router is built from this
/// list and from nothing else, so the lane's route table is this array: a
/// test asserting that none of these is a refusal is a check on the router
/// itself rather than on the text of this file.
///
/// There is no denial route and there must never be one. Cancelling in the
/// browser sends nothing at all, and sudo asks for a password at the host's
/// deadline; a route that could record a "no" would turn a request nobody
/// read into a failure nobody chose.
const AUTH_ROUTES: [&str; 4] = [
    "/api/v1/auth/:id",
    "/api/v1/auth/:id/ack",
    "/api/v1/auth/:id/authenticate-webauthn",
    "/api/v1/auth/:id/verdict",
];

/// Every API path the Windows UAC elevation lane serves.
const UAC_ROUTES: [&str; 5] = [
    "/api/v1/uac/:id",
    "/api/v1/uac/:id/ack",
    "/api/v1/uac/:id/approve-webauthn",
    "/api/v1/uac/:id/deny",
    "/api/v1/uac/:id/verdict",
];

const MAX_HTTP_BODY: usize = 3 * 1024 * 1024;
/// Largest servable Darwin artifact. Release tarballs are tens of megabytes,
/// so this is headroom, not a fit: anything bigger is not ours to serve,
/// and refusing it before reading a byte keeps one request from eating the
/// server's memory.
const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// How many artifact streams run at once; the rest get 503. Streaming bounds
/// each response to its buffer, and this bounds their count (and open files).
const MAX_CONCURRENT_ARTIFACTS: usize = 8;
const PUSH_PROVIDER_TTL_CAP_SECS: i64 = 300;
const MAX_PUSH_HTTP_BODY: usize = 8 * 1024;
const MAX_PUSH_P256DH_B64: usize = 128;
const MAX_PUSH_AUTH_B64: usize = 64;
static VAPID_TEMP_COUNTER: AtomicI64 = AtomicI64::new(0);

#[derive(Clone)]
struct AppState {
    store: Arc<Store>,
    transport: Arc<dyn ServerTransport>,
    dist_root: Arc<PathBuf>,
    artifact_permits: Arc<Semaphore>,
    consumer_last_ok: Arc<AtomicI64>,
    outbox_last_ok: Arc<AtomicI64>,
    push_worker_last_ok: Arc<AtomicI64>,
    origin: Arc<String>,
    rp_id: Arc<String>,
    ntfy_url: Option<Arc<String>>,
    vapid: Arc<VapidConfig>,
}

#[derive(Clone)]
struct VapidConfig {
    private_key: Arc<Vec<u8>>,
    public_key: String,
    subject: String,
}

/// The claims RFC 8292 asks for, in the order earlier releases signed them.
#[derive(Debug, Serialize, Deserialize)]
struct VapidClaims {
    exp: i64,
    aud: String,
    sub: String,
}

#[derive(Debug, Deserialize)]
struct PushSubscriptionRequest {
    installation_token: Option<String>,
    version: u8,
    endpoint: String,
    expiration_time: Option<i64>,
    keys: PushSubscriptionKeys,
}

#[derive(Debug, Deserialize)]
struct PushSubscriptionKeys {
    p256dh: String,
    auth: String,
}

#[derive(Debug, Serialize)]
struct PushSubscriptionResponse {
    version: u8,
    subscription_id: String,
}

#[derive(Debug)]
struct ApiError(StatusCode);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": "request rejected"}))).into_response()
    }
}

#[derive(Debug, Serialize)]
struct RequestResponse {
    sealed: SealedDeviceBodyV1,
    expires_at: i64,
}

#[derive(Debug, Serialize)]
struct ToolRequestResponse {
    sealed: ToolSealedBodyV1,
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
struct ToolDecisionSubmission {
    request_json: String,
    decision: ToolApprovalDecisionV1,
}

#[derive(Debug, Parser)]
#[command(
    name = "oshioki-server",
    version,
    about = "Oshioki sudo approval server"
)]
struct Cli {
    /// Read server configuration from an absolute, owner-private KEY=VALUE file.
    #[arg(long = "env-file", value_name = "PATH")]
    env_file: Option<PathBuf>,
    /// Adopt a launchd-activated listening socket by Sockets dictionary name (macOS).
    #[arg(long = "launchd-socket", value_name = "NAME")]
    launchd_socket: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let env = env_file::load_server_env(cli.env_file.as_deref())?;
    tracing_subscriber::fmt()
        .with_env_filter(env_file::build_env_filter(env.get("RUST_LOG").as_deref()))
        .init();
    let database_path = env.required("OSHIOKI_STATE_PATH")?;
    let listen = env
        .get("OSHIOKI_LISTEN")
        .unwrap_or_else(|| "127.0.0.1:8443".into());
    let dist_root = env
        .get("OSHIOKI_DARWIN_DIST")
        .unwrap_or_else(|| "/opt/oshioki/dist/v1/darwin-arm64".into());
    let origin = env.required("OSHIOKI_ORIGIN")?;
    let runtime_config = oshioki_protocol::HookConfigV1 {
        version: 1,
        origin: origin.clone(),
        rp_id: env.required("OSHIOKI_RP_ID")?,
        server_base_url: origin.clone(),
    };
    runtime_config
        .validate()
        .context("validate server origin and RP ID")?;
    info!(origin=%runtime_config.origin, rp_id=%runtime_config.rp_id, "validated server WebAuthn configuration");
    #[cfg(target_os = "linux")]
    let direct = if env.get("OSHIOKI_TRANSPORT").as_deref() == Some("tailscale") {
        Some(tailscale::Endpoint::open(&origin, &listen).await?)
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let transport: Arc<dyn ServerTransport> = if let Some(endpoint) = &direct {
        endpoint.transport.clone()
    } else {
        transport_from_env(&env).await?
    };
    #[cfg(not(target_os = "linux"))]
    let transport = transport_from_env(&env).await?;
    let store = Arc::new(Store::open(FsPath::new(&database_path))?);
    #[cfg(target_os = "linux")]
    store.pin_transport(transport.direct().then_some(&origin))?;
    #[cfg(not(target_os = "linux"))]
    store.pin_transport(None)?;
    store.ready()?;
    let vapid = Arc::new(load_vapid_config_with_env(
        FsPath::new(&database_path),
        &origin,
        &env,
    )?);
    let state = AppState {
        store,
        transport,
        dist_root: Arc::new(PathBuf::from(dist_root)),
        artifact_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_ARTIFACTS)),
        consumer_last_ok: Arc::new(AtomicI64::new(0)),
        outbox_last_ok: Arc::new(AtomicI64::new(now())),
        push_worker_last_ok: Arc::new(AtomicI64::new(now())),
        origin: Arc::new(runtime_config.origin),
        rp_id: Arc::new(runtime_config.rp_id),
        ntfy_url: env.get("OSHIOKI_NTFY_URL").map(Arc::new),
        vapid,
    };
    spawn_workers(&state);
    let app = browser_routes();
    #[cfg(target_os = "linux")]
    let app = match &direct {
        Some(endpoint) => app.merge(endpoint.routes()),
        None => app,
    };
    let app = app
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY))
        .layer(middleware::from_fn(security_headers))
        .with_state(state);
    #[cfg(target_os = "linux")]
    if let Some(endpoint) = direct {
        return endpoint.serve(app).await;
    }
    let launchd_socket = cli
        .launchd_socket
        .or_else(|| env.get("OSHIOKI_LAUNCHD_SOCKET"));
    let listener = socket_activation::bind_or_activate(&listen, launchd_socket.as_deref()).await?;
    info!(listen, "sudo approval server listening");
    axum::serve(listener, app).await?;
    Ok(())
}

fn browser_routes() -> Router<AppState> {
    Router::new()
        .route("/r/:id", get(request_page))
        .route("/t/:id", get(tool_approval_page))
        .route("/a/:id", get(authentication_page))
        .route("/u/:id", get(uac_page))
        .route("/enroll/:id", get(enrollment_page))
        .route("/setup", get(setup_page))
        .route("/manifest.webmanifest", get(manifest))
        .route("/service-worker.js", get(service_worker))
        .route("/service-worker-tool-v1.js", get(tool_service_worker))
        .route("/assets/app.js", get(app_js))
        .route("/assets/tool-approval-v1.js", get(tool_approval_js))
        .route("/assets/app.css", get(app_css))
        .route("/assets/libsodium.js", get(libsodium_js))
        .route("/assets/icon-192.png", get(icon_192))
        .route("/assets/icon-512.png", get(icon_512))
        .route("/assets/apple-touch-icon.png", get(apple_touch_icon))
        .route("/api/v1/requests/:id", get(get_request))
        .route("/api/v1/requests/:id/ack", post(acknowledge_request))
        .route("/api/v1/requests/:id/approve", post(approve_request))
        .route("/api/v1/requests/:id/deny", post(deny_request))
        .route("/api/v1/requests/:id/verdict", get(recorded_verdict))
        .route("/api/v1/capabilities", get(capabilities))
        .route("/api/v1/tool-requests/:id", get(get_tool_request))
        .route(
            "/api/v1/tool-requests/:id/ack",
            post(acknowledge_tool_request),
        )
        .route(
            "/api/v1/tool-requests/:id/decision",
            post(submit_tool_decision),
        )
        .route(AUTH_ROUTES[0], get(get_auth_request))
        .route(AUTH_ROUTES[1], post(acknowledge_auth_request))
        .route(AUTH_ROUTES[2], post(authenticate_webauthn))
        .route(AUTH_ROUTES[3], get(recorded_auth_verdict))
        .route(UAC_ROUTES[0], get(get_uac_request))
        .route(UAC_ROUTES[1], post(acknowledge_uac_request))
        .route(UAC_ROUTES[2], post(approve_uac_webauthn))
        .route(UAC_ROUTES[3], post(deny_uac_request))
        .route(UAC_ROUTES[4], get(recorded_uac_verdict))
        .route(
            "/api/v1/enrollments/:id/submission",
            post(submit_enrollment),
        )
        .route("/api/v1/enrollments/:id/status", get(enrollment_status))
        .route("/api/v1/browser/pending", get(browser_pending))
        .route("/api/v1/push/config", get(push_config))
        .route("/api/v1/push/status", get(push_status))
        .route(
            "/api/v1/push/subscriptions",
            post(register_push_subscription).layer(DefaultBodyLimit::max(MAX_PUSH_HTTP_BODY)),
        )
        .route(
            "/api/v1/push/subscriptions/:id",
            delete(delete_push_subscription),
        )
        .route("/api/v1/devices/:fingerprint", get(get_device))
        .route("/healthz", get(health))
        .route("/dist/v1/darwin-arm64/*path", get(dist_file))
}

#[cfg(test)]
fn load_vapid_config(state_path: &FsPath, origin: &str) -> Result<VapidConfig> {
    load_vapid_config_with_env(state_path, origin, &ServerEnv::default())
}

fn load_vapid_config_with_env(
    state_path: &FsPath,
    origin: &str,
    env: &ServerEnv,
) -> Result<VapidConfig> {
    let path = env.get_os("OSHIOKI_VAPID_KEY_PATH").map_or_else(
        || {
            state_path
                .parent()
                .unwrap_or_else(|| FsPath::new("."))
                .join("vapid-private.pem")
        },
        PathBuf::from,
    );
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create VAPID key directory {}", parent.display()))?;
    }
    let private_pem = load_or_create_vapid_pem(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    let key = p256::SecretKey::from_pkcs8_pem(
        std::str::from_utf8(&private_pem).context("VAPID key is not UTF-8")?,
    )
    .context("parse VAPID private key")?;
    let signing_key = p256::ecdsa::SigningKey::from_slice(key.to_bytes().as_ref())
        .context("load VAPID private key")?;
    let public_key = oshioki_protocol::encode_base64url(
        signing_key.verifying_key().to_sec1_point(false).as_bytes(),
    );
    let subject = env
        .get("OSHIOKI_VAPID_SUBJECT")
        .unwrap_or_else(|| origin.to_owned());
    let parsed_subject = url::Url::parse(&subject).context("parse OSHIOKI_VAPID_SUBJECT")?;
    if !matches!(parsed_subject.scheme(), "https" | "mailto") {
        bail!("OSHIOKI_VAPID_SUBJECT must be an https or mailto URI");
    }
    Ok(VapidConfig {
        private_key: Arc::new(key.to_bytes().to_vec()),
        public_key,
        subject,
    })
}

fn load_or_create_vapid_pem(path: &FsPath) -> Result<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) => return Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("read VAPID key {}", path.display()));
        }
    }

    let key = p256::SecretKey::generate();
    let pem = key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .context("encode VAPID private key")?;
    let bytes = pem.as_bytes().to_vec();
    let parent = path.parent().unwrap_or_else(|| FsPath::new("."));
    for _ in 0..8 {
        let counter = VAPID_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = path.with_extension(format!(
            "pem.tmp-{}-{}-{}",
            std::process::id(),
            counter,
            uuid::Uuid::new_v4().simple()
        ));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("create VAPID key {}", temp_path.display()));
            }
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;

        match fs::hard_link(&temp_path, path) {
            Ok(()) => {
                sync_parent_directory(parent)?;
                let _ = fs::remove_file(&temp_path);
                sync_parent_directory(parent)?;
                return Ok(bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&temp_path);
                match fs::read(path) {
                    Ok(winner) => return Ok(winner),
                    Err(read_error) if read_error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(read_error) => {
                        return Err(read_error)
                            .with_context(|| format!("read VAPID key winner {}", path.display()));
                    }
                }
            }
            Err(error) => {
                let _ = fs::remove_file(&temp_path);
                return Err(error).with_context(|| format!("install VAPID key {}", path.display()));
            }
        }
    }
    bail!(
        "could not install VAPID key {} after concurrent initialization",
        path.display()
    )
}

fn sync_parent_directory(parent: &FsPath) -> Result<()> {
    File::open(parent)
        .with_context(|| format!("open VAPID key directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("sync VAPID key directory {}", parent.display()))?;
    Ok(())
}

fn spawn_broker_consumers(state: &AppState) {
    let request_state = state.clone();
    tokio::spawn(async move {
        loop {
            if let Err(error) = request_consumer(request_state.clone()).await {
                error!(%error, "request consumer stopped");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });
    let enrollment_state = state.clone();
    tokio::spawn(async move {
        loop {
            if let Err(error) = enrollment_consumer(enrollment_state.clone()).await {
                error!(%error, "enrollment consumer stopped");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });
}

fn spawn_workers(state: &AppState) {
    if !state.transport.direct() {
        spawn_broker_consumers(state);
    }
    let verdict_state = state.clone();
    tokio::spawn(async move { verdict_worker(verdict_state).await });
    let notification_state = state.clone();
    tokio::spawn(async move { ntfy_worker(notification_state).await });
    let push_state = state.clone();
    tokio::spawn(async move { push_worker(push_state).await });
    let cleanup_store = state.store.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            if let Err(error) = cleanup_store.cleanup(now()) {
                warn!(%error, "cleanup failed");
            }
        }
    });
}

async fn request_consumer(state: AppState) -> Result<()> {
    let mut batches = state.transport.requests().await?;
    state.consumer_last_ok.store(now(), Ordering::Relaxed);
    loop {
        let batch = match tokio::time::timeout(Duration::from_secs(10), batches.next()).await {
            Ok(Some(batch)) => batch,
            Ok(None) => bail!("request consumer stream closed"),
            Err(_) => {
                state.consumer_last_ok.store(now(), Ordering::Relaxed);
                continue;
            }
        };
        for message in batch? {
            // Payload and acknowledgement split apart: the ack closure is
            // single-use, and every arm below consumes it exactly once.
            let JetStreamMessage {
                subject,
                payload,
                ack,
            } = message;
            let raw = payload.as_slice();
            if raw.len() > oshioki_protocol::v1::MAX_ENVELOPE_BYTES {
                warn!(bytes = raw.len(), "terminating oversized request envelope");
                ack(Ack::Term).await?;
                state.consumer_last_ok.store(now(), Ordering::Relaxed);
                continue;
            }
            // Both the durable subject and the envelope tag must identify the
            // same lane. A compromised or misconfigured publisher cannot
            // submit an auth/tool payload through the legacy command subject
            // (or vice versa) and trigger another lane's storage or notice.
            let Some(lane) = request_delivery_lane(&subject, raw) else {
                warn!(%subject, "terminating request with mismatched subject and envelope type");
                ack(Ack::Term).await?;
                state.consumer_last_ok.store(now(), Ordering::Relaxed);
                continue;
            };
            match lane {
                RequestDeliveryLane::Authentication => {
                    ingest_auth_envelope(&state, raw, ack).await?;
                    state.consumer_last_ok.store(now(), Ordering::Relaxed);
                    continue;
                }
                RequestDeliveryLane::Tool => {
                    ingest_tool_envelope(&state, raw, ack).await?;
                    state.consumer_last_ok.store(now(), Ordering::Relaxed);
                    continue;
                }
                RequestDeliveryLane::Uac => {
                    ingest_uac_envelope(&state, raw, ack).await?;
                    state.consumer_last_ok.store(now(), Ordering::Relaxed);
                    continue;
                }
                RequestDeliveryLane::Command => {}
            }
            let envelope = match serde_json::from_slice::<RequestEnvelopeV1>(raw) {
                Ok(value) => value,
                Err(error) => {
                    warn!(%error, "terminating malformed request envelope");
                    ack(Ack::Term).await?;
                    state.consumer_last_ok.store(now(), Ordering::Relaxed);
                    continue;
                }
            };
            match state.store.ingest_request(raw, &envelope, now()) {
                Ok(result @ (InsertResult::Inserted | InsertResult::Identical)) => {
                    if result == InsertResult::Inserted {
                        queue_notification(&state, &envelope)?;
                    }
                    ack(Ack::Ok).await?;
                }
                Ok(InsertResult::Conflict) => {
                    warn!(request_id=%envelope.request_id, "terminating conflicting request id reuse");
                    ack(Ack::Term).await?;
                }
                Err(error) => {
                    warn!(%error, "terminating invalid or expired request");
                    ack(Ack::Term).await?;
                }
            }
            state.consumer_last_ok.store(now(), Ordering::Relaxed);
        }
    }
}

/// Reads only an envelope's `type` tag, so one delivery can be routed before
/// anything decides how to parse the rest of it. `None` covers both an
/// untagged legacy envelope and a payload that is not JSON at all; the
/// command decode is what reports the latter, as it always has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestDeliveryLane {
    Command,
    Authentication,
    Tool,
    Uac,
}

fn request_delivery_lane(subject: &str, raw: &[u8]) -> Option<RequestDeliveryLane> {
    let message_type = envelope_type(raw);
    if subject
        .strip_prefix("oshioki.request.")
        .is_some_and(|host| !host.is_empty())
        && message_type.is_none()
    {
        return Some(RequestDeliveryLane::Command);
    }
    if subject
        .strip_prefix("oshioki.auth.")
        .is_some_and(|host| !host.is_empty())
        && message_type.as_deref() == Some(AUTH_ENVELOPE_TYPE)
    {
        return Some(RequestDeliveryLane::Authentication);
    }
    if subject == TOOL_APPROVAL_SUBJECT && message_type.as_deref() == Some(TOOL_ENVELOPE_TYPE) {
        return Some(RequestDeliveryLane::Tool);
    }
    if subject
        .strip_prefix("oshioki.uac.")
        .is_some_and(|host| !host.is_empty())
        && message_type.as_deref() == Some(UAC_ENVELOPE_TYPE)
    {
        return Some(RequestDeliveryLane::Uac);
    }
    None
}

fn envelope_type(raw: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct EnvelopeTypeV1 {
        #[serde(rename = "type")]
        message_type: Option<String>,
    }
    serde_json::from_slice::<EnvelopeTypeV1>(raw)
        .ok()
        .and_then(|envelope| envelope.message_type)
}

/// Stores one contextual sudo authentication envelope, with the same
/// acknowledgement contract the command lane uses: stored or already stored
/// is an Ack, and anything undecodable, conflicting, or expired is a Term so
/// it never redelivers.
async fn ingest_auth_envelope(
    state: &AppState,
    raw: &[u8],
    ack: oshioki_transport::AckFn,
) -> Result<()> {
    let envelope = match serde_json::from_slice::<AuthEnvelopeV1>(raw) {
        Ok(value) => value,
        Err(error) => {
            warn!(%error, "terminating malformed authentication envelope");
            ack(Ack::Term).await?;
            return Ok(());
        }
    };
    match state.store.ingest_auth_request(raw, &envelope, now()) {
        Ok(result @ (InsertResult::Inserted | InsertResult::Identical)) => {
            if result == InsertResult::Inserted {
                queue_auth_notification(state, &envelope)?;
            }
            ack(Ack::Ok).await?;
        }
        Ok(InsertResult::Conflict) => {
            warn!(request_id=%envelope.request_id, "terminating conflicting authentication request id reuse");
            ack(Ack::Term).await?;
        }
        Err(error) => {
            warn!(%error, "terminating invalid or expired authentication request");
            ack(Ack::Term).await?;
        }
    }
    Ok(())
}

async fn ingest_tool_envelope(
    state: &AppState,
    raw: &[u8],
    ack: oshioki_transport::AckFn,
) -> Result<()> {
    let envelope = match serde_json::from_slice::<ToolApprovalEnvelopeV1>(raw) {
        Ok(value) => value,
        Err(error) => {
            warn!(%error, "terminating malformed tool approval envelope");
            ack(Ack::Term).await?;
            return Ok(());
        }
    };
    match state.store.ingest_tool_request(raw, &envelope, now()) {
        Ok(result @ (InsertResult::Inserted | InsertResult::Identical)) => {
            if result == InsertResult::Inserted {
                queue_tool_notification(state, &envelope.request_id)?;
            }
            ack(Ack::Ok).await?;
        }
        Ok(InsertResult::Conflict) => {
            warn!(request_id=%envelope.request_id, "terminating conflicting tool request id reuse");
            ack(Ack::Term).await?;
        }
        Err(error) => {
            warn!(%error, "terminating invalid or expired tool approval request");
            ack(Ack::Term).await?;
        }
    }
    Ok(())
}

async fn ingest_uac_envelope(
    state: &AppState,
    raw: &[u8],
    ack: oshioki_transport::AckFn,
) -> Result<()> {
    let envelope = match serde_json::from_slice::<UacEnvelopeV1>(raw) {
        Ok(value) => value,
        Err(error) => {
            warn!(%error, "terminating malformed UAC envelope");
            ack(Ack::Term).await?;
            return Ok(());
        }
    };
    match state.store.ingest_uac_request(raw, &envelope, now()) {
        Ok(result @ (InsertResult::Inserted | InsertResult::Identical)) => {
            if result == InsertResult::Inserted {
                queue_uac_notification(state, &envelope)?;
            }
            ack(Ack::Ok).await?;
        }
        Ok(InsertResult::Conflict) => {
            warn!(request_id=%envelope.request_id, "terminating conflicting UAC request id reuse");
            ack(Ack::Term).await?;
        }
        Err(error) => {
            warn!(%error, "terminating invalid or expired UAC request");
            ack(Ack::Term).await?;
        }
    }
    Ok(())
}

fn owner_hash(secret: &oshioki_protocol::OwnerSecret) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(secret.0).to_vec()
}

async fn enrollment_consumer(state: AppState) -> Result<()> {
    let mut intents = state
        .transport
        .subscribe("oshioki.enrollment.intent")
        .await?;
    let mut submissions = state
        .transport
        .subscribe("oshioki.enrollment.submission.>")
        .await?;
    let mut activations = state
        .transport
        .subscribe("oshioki.enrollment.activation.>")
        .await?;
    let mut revocations = state.transport.subscribe("oshioki.device.revoke.>").await?;
    loop {
        tokio::select! {
            Some(message) = intents.next() => {
                if let Ok(intent) = serde_json::from_slice::<EnrollmentIntentV1>(&message.payload) {
                    let outcome = (|| -> Result<()> {
                        intent.validate()?;
                        if intent.expires_at <= now() || intent.expires_at > now() + 300 {
                            bail!("invalid enrollment intent expiry");
                        }
                        let hash = oshioki_protocol::decode_base64url(&intent.secret_hash)?;
                        let owner = intent.owner_secret.as_ref().map(owner_hash);
                        if let InsertResult::Conflict = state.store.create_enrollment(
                            &intent.enrollment_id,
                            &hash,
                            intent.expires_at,
                            &intent.reply_subject,
                            owner.as_deref(),
                            intent.activation_secret_hash.as_deref(),
                        )? {
                            warn!(enrollment_id=%intent.enrollment_id, "conflicting enrollment intent");
                        }
                        Ok(())
                    })();
                    if let Err(error) = outcome { warn!(%error, "invalid enrollment intent"); }
                } else {
                    warn!("invalid enrollment intent");
                }
            },
            Some(message) = submissions.next() => match serde_json::from_slice::<EnrollmentSubmissionV1>(&message.payload) {
                // Native devices publish here; the hook reads the same
                // subject, and the stored submission is what a later
                // activation is bound to. Storage verifies nothing: the
                // hook's cryptographic check is what admits a device, and
                // first-wins keeps a later forgery from displacing it.
                Ok(submission) => {
                    if let Err(error) = submission.validate_shape() {
                        warn!(%error, "invalid enrollment submission");
                    } else {
                        match state.store.submit_enrollment(submission.enrollment_id(), &submission, now()) {
                            Err(error) => warn!(%error, "invalid enrollment submission"),
                            Ok(InsertResult::Conflict) => warn!(enrollment_id=%submission.enrollment_id(), "conflicting enrollment submission"),
                            Ok(_) => {}
                        }
                    }
                }
                Err(error) => warn!(%error, "invalid enrollment submission"),
            },
            Some(message) = activations.next() => match serde_json::from_slice::<ActivationV1>(&message.payload) {
                Ok(activation) if activation.version == 1 && !activation.enrollment_id.is_empty() => {
                    // No acknowledgement goes back on NATS: the hook confirms
                    // the enrollment by reading the device back over HTTPS,
                    // which is the only answer that says what this server
                    // actually stored. The hook restates the activation while
                    // the read-back says the record is missing, so an
                    // activation that arrives before its submission is stored
                    // heals on the next pass instead of failing the enroll.
                    let activation_secret_hash = activation
                        .activation_secret
                        .as_ref()
                        .map(oshioki_protocol::OwnerSecret::sha256_hex);
                    if let Err(error) = state.store.activate_enrollment(
                        &activation.enrollment_id,
                        &activation.device,
                        &state.rp_id,
                        activation_secret_hash.as_deref(),
                        now(),
                    ) {
                        warn!(%error, "invalid enrollment activation");
                    }
                },
                Ok(_) => warn!("invalid enrollment activation"),
                Err(error) => warn!(%error, "invalid enrollment activation"),
            },
            Some(message) = revocations.next() => {
                handle_revocation(&state, message.subject, &message.payload).await?;
            },
            else => bail!("enrollment subscription closed"),
        }
    }
}

/// The acknowledgement means processing finished. Older hooks wait for
/// it even when this host could only disable the device locally.
async fn handle_revocation(state: &AppState, subject: String, payload: &[u8]) -> Result<()> {
    if let Some(fingerprint) = subject.strip_prefix("oshioki.device.revoke.") {
        let owner = serde_json::from_slice::<oshioki_protocol::RevocationV1>(payload)
            .ok()
            .map(|message| owner_hash(&message.owner_secret));
        match state.store.revoke_device(fingerprint, owner.as_deref()) {
            Ok(false) => warn!(%fingerprint, "no matching device or owner for revocation"),
            Err(error) => {
                warn!(%error, %fingerprint, "revocation persistence failed");
                return Ok(());
            }
            Ok(true) => {}
        }
        state
            .transport
            .publish(format!("oshioki.device.revoked.{fingerprint}"), Vec::new())
            .await?;
    }
    Ok(())
}

/// Publishes verdicts, browser delivery receipts, and enrollment relays to
/// NATS. This lane never touches a notification row, so a dead ntfy endpoint
/// cannot delay an approval: while this worker is healthy, `/healthz` is
/// healthy.
async fn verdict_worker(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    loop {
        interval.tick().await;
        // Receipts for requests that died while the transport was down are
        // dropped before the drain, so an outage backlog never sits in front
        // of the request the hook is waiting on now (#59).
        if let Err(error) = state.store.expire_stale_deliveries(now()) {
            warn!(%error, "stale delivery receipt expiry failed");
        }
        match state.store.pending_verdicts(32) {
            Ok(items) => {
                let mut healthy = true;
                for item in items {
                    // The transport publishes then flushes; a flush failure
                    // surfaces here as a publish failure, preserving the
                    // observable contract.
                    if let Err(error) = state.transport.publish(item.subject, item.payload).await {
                        if oshioki_transport::is_permanent_publish_error(&error) {
                            error!(
                                %error,
                                outbox_id = item.id,
                                "abandoning outbox row after permanent publish error"
                            );
                            if let Err(abandon_error) =
                                state
                                    .store
                                    .abandon_outbox(item.id, now(), &error.to_string())
                            {
                                warn!(
                                    error = %abandon_error,
                                    outbox_id = item.id,
                                    "outbox abandon failed"
                                );
                                healthy = false;
                                break;
                            }
                            continue;
                        }
                        warn!(%error, outbox_id=item.id, "outbox publish failed");
                        healthy = false;
                        break;
                    }
                    if let Err(error) = state.store.mark_outbox_sent(item.id) {
                        warn!(%error, outbox_id=item.id, "outbox mark-sent failed");
                        healthy = false;
                        break;
                    }
                }
                if healthy {
                    state.outbox_last_ok.store(now(), Ordering::Relaxed);
                }
            }
            Err(error) => warn!(%error, "verdict outbox read failed"),
        }
    }
}

/// Delivers notifications on their own cadence with bounded backoff. A
/// failure here sleeps this worker only: verdicts keep flowing, and the
/// health check (driven by the verdict lane) stays green.
async fn ntfy_worker(state: AppState) {
    let http = reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .tls_built_in_webpki_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .expect("valid ntfy HTTP client");
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    let mut consecutive_failures: u32 = 0;
    loop {
        interval.tick().await;
        match state.store.pending_notifications(32) {
            Ok(items) => {
                let mut batch_clean = true;
                for item in items {
                    let result = http
                        .post(&item.subject)
                        .header("content-type", "application/json")
                        .body(item.payload.clone())
                        .send()
                        .await;
                    if !matches!(result, Ok(response) if response.status().is_success()) {
                        warn!(outbox_id = item.id, "ntfy delivery failed");
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        batch_clean = false;
                        break;
                    }
                    if let Err(error) = state.store.mark_outbox_sent(item.id) {
                        warn!(%error, outbox_id=item.id, "ntfy mark-sent failed");
                        batch_clean = false;
                        break;
                    }
                }
                if batch_clean {
                    consecutive_failures = 0;
                } else {
                    // Independent exponential backoff, capped at five
                    // minutes: a dead endpoint is retried, never hammered.
                    let wait = Duration::from_secs(1 << consecutive_failures.min(8))
                        .min(Duration::from_secs(300));
                    tokio::time::sleep(wait).await;
                }
            }
            Err(error) => warn!(%error, "ntfy outbox read failed"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PushDeliveryResult {
    Sent,
    Gone,
    Retry,
    Abandon,
}

struct BuiltPushRequest {
    body: Vec<u8>,
    headers: Vec<(String, Vec<u8>)>,
}

async fn push_worker(state: AppState) {
    loop {
        state.push_worker_last_ok.store(now(), Ordering::Relaxed);
        let item = match state.store.claim_push(now(), db::PUSH_LEASE_SECS) {
            Ok(Some(item)) => item,
            Ok(None) => {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            Err(error) => {
                warn!(%error, "Web Push outbox claim failed");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let result = send_push(&state, &item).await;
        state.push_worker_last_ok.store(now(), Ordering::Relaxed);
        let current = now();
        let update = match result {
            Ok(PushDeliveryResult::Sent) => {
                state
                    .store
                    .mark_push_sent(item.id, &item.claim_token, current)
            }
            Ok(PushDeliveryResult::Gone) => state.store.disable_push_for_claim(
                item.id,
                &item.endpoint_id,
                &item.claim_token,
                current,
                "endpoint_gone",
            ),
            Ok(PushDeliveryResult::Retry) => {
                state
                    .store
                    .retry_push(item.id, &item.claim_token, current, "provider_retry")
            }
            Ok(PushDeliveryResult::Abandon) => {
                state
                    .store
                    .abandon_push(item.id, &item.claim_token, current, "provider_rejected")
            }
            Err(error) => state.store.retry_push(
                item.id,
                &item.claim_token,
                current,
                &classify_push_error(&error),
            ),
        };
        if let Err(error) = update {
            warn!(%error, push_outbox_id=item.id, "Web Push result update failed");
        }
    }
}

async fn send_push(state: &AppState, item: &db::PushItem) -> Result<PushDeliveryResult> {
    if !matches!(
        item.request_kind.as_str(),
        "request" | "auth" | "tool" | "uac"
    ) || item.request_id.is_empty()
        || !(1..=db::PUSH_MAX_ATTEMPTS).contains(&item.attempts)
    {
        bail!("invalid push outbox row");
    }
    if push_ttl(item.expires_at, now()).is_none() {
        return Ok(PushDeliveryResult::Abandon);
    }
    if db::validate_push_endpoint(&item.endpoint).is_err() {
        return Ok(PushDeliveryResult::Abandon);
    }
    let Ok(endpoint_url) = url::Url::parse(&item.endpoint) else {
        return Ok(PushDeliveryResult::Abandon);
    };
    let Some(host) = endpoint_url.host_str() else {
        return Ok(PushDeliveryResult::Abandon);
    };
    let Some(port) = endpoint_url.port_or_known_default() else {
        return Ok(PushDeliveryResult::Abandon);
    };
    let addresses: Vec<_> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .context("resolve push endpoint timed out")?
    .context("resolve push endpoint")?
    .collect();
    if addresses.is_empty() || addresses.iter().any(|address| !is_public_ip(address.ip())) {
        return Ok(PushDeliveryResult::Abandon);
    }
    let pinned = addresses[0];
    let client = reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .tls_built_in_webpki_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .resolve(host, pinned)
        .build()
        .context("build pinned push client")?;

    let Some(ttl) = push_ttl(item.expires_at, now()) else {
        return Ok(PushDeliveryResult::Abandon);
    };
    let message = build_push_request(&state.vapid, item, ttl)?;
    let mut request = client.post(item.endpoint.as_str()).body(message.body);
    for (key, value) in message.headers {
        request = request.header(key, value);
    }
    let response = request.send().await.context("send Web Push request")?;
    let status = response.status();
    drop(response);
    Ok(classify_provider_response(status, &[]))
}

fn build_push_request(
    vapid: &VapidConfig,
    item: &db::PushItem,
    ttl: u32,
) -> Result<BuiltPushRequest> {
    let ua_public = web_push_native::p256::PublicKey::from_sec1_bytes(&item.p256dh)
        .map_err(|_| anyhow::anyhow!("invalid stored p256dh key"))?;
    let ua_auth = WebPushAuth::clone_from_slice(&item.auth);
    let message = WebPushBuilder::new(item.endpoint.parse()?, ua_public, ua_auth)
        .with_valid_duration(Duration::from_secs(u64::from(ttl)))
        .build(item.payload.clone())
        .context("encrypt and sign Web Push payload")?;
    let mut headers: Vec<_> = message
        .headers()
        .iter()
        .map(|(key, value)| (key.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    headers.push((
        "authorization".into(),
        vapid_authorization(vapid, &item.endpoint, ttl)?.into_bytes(),
    ));
    Ok(BuiltPushRequest {
        body: message.body().clone(),
        headers,
    })
}

fn vapid_authorization(vapid: &VapidConfig, endpoint: &str, ttl: u32) -> Result<String> {
    let signing_key = p256::ecdsa::SigningKey::from_slice(vapid.private_key.as_slice())
        .context("load VAPID signing key")?;
    let token = vapid_token(
        &signing_key,
        &VapidClaims {
            exp: now().saturating_add(i64::from(ttl)),
            aud: endpoint_audience(endpoint)?,
            sub: vapid.subject.clone(),
        },
    )?;
    let public_key = oshioki_protocol::encode_base64url(
        signing_key.verifying_key().to_sec1_point(false).as_bytes(),
    );
    Ok(format!("vapid t={token}, k={public_key}"))
}

/// Signs the claims as a compact ES256 JWT. The server only ever signs these
/// tokens, for push providers to check, so it needs no JWT parser.
fn vapid_token(signing_key: &p256::ecdsa::SigningKey, claims: &VapidClaims) -> Result<String> {
    let claims = serde_json::to_vec(claims).context("encode VAPID claims")?;
    let signed = format!(
        "{}.{}",
        oshioki_protocol::encode_base64url(br#"{"alg":"ES256"}"#),
        oshioki_protocol::encode_base64url(&claims)
    );
    let signature: p256::ecdsa::Signature = signing_key
        .try_sign(signed.as_bytes())
        .context("sign VAPID JWT")?;
    Ok(format!(
        "{signed}.{}",
        oshioki_protocol::encode_base64url(&signature.to_bytes())
    ))
}

fn endpoint_audience(endpoint: &str) -> Result<String> {
    let url = url::Url::parse(endpoint).context("parse push endpoint for VAPID audience")?;
    if url.scheme() != "https" {
        bail!("push endpoint VAPID audience must use HTTPS");
    }
    if url.host_str().is_none() {
        bail!("push endpoint has no VAPID audience host");
    }
    Ok(url.origin().ascii_serialization())
}

fn classify_provider_response(
    status: reqwest::StatusCode,
    _diagnostic_body: &[u8],
) -> PushDeliveryResult {
    if status.is_success() {
        PushDeliveryResult::Sent
    } else if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::GONE {
        PushDeliveryResult::Gone
    } else if status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
    {
        PushDeliveryResult::Retry
    } else {
        PushDeliveryResult::Abandon
    }
}

fn push_ttl(expires_at: i64, now: i64) -> Option<u32> {
    let remaining = expires_at.saturating_sub(now);
    if remaining <= 0 {
        return None;
    }
    Some(
        u32::try_from(remaining.min(PUSH_PROVIDER_TTL_CAP_SECS))
            .expect("documented push TTL cap fits u32"),
    )
}

fn classify_push_error(error: &anyhow::Error) -> String {
    let text = error.to_string();
    if text.contains("non-public") {
        "endpoint_private_address".into()
    } else if text.contains("resolve") {
        "dns_failure".into()
    } else if text.contains("timeout") || text.contains("timed out") {
        "timeout".into()
    } else {
        "transport_failure".into()
    }
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(octets[0] == 0
                || octets[0] == 10
                || octets[0] == 127
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                || (octets[0] == 198 && (18..=19).contains(&octets[1]))
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 224)
        }
        std::net::IpAddr::V6(ip) => {
            if let Some(ipv4) = ip.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(ipv4));
            }
            let segments = ip.segments();
            // DNS64 may use the RFC 6052 well-known prefix for an IPv4 provider.
            // Apply the same policy to the embedded destination.
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [.., a, b, c, d] = ip.octets();
                return is_public_ip(std::net::IpAddr::V4([a, b, c, d].into()));
            }
            // IANA global unicast, excluding IETF protocol assignments, 6to4
            // and both documentation prefixes.
            (segments[0] & 0xe000) == 0x2000
                && !matches!(
                    (segments[0], segments[1]),
                    (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                )
        }
    }
}

fn queue_notification(state: &AppState, envelope: &RequestEnvelopeV1) -> Result<()> {
    let Some(endpoint) = &state.ntfy_url else {
        return Ok(());
    };
    let payload = serde_json::to_vec(&json!({
        "title": format!("sudo on {}", envelope.host),
        "message": format!("{} requested sudo ({})", envelope.user, envelope.request_id),
        "click": format!("{}/r/{}", state.origin, envelope.request_id),
    }))?;
    state
        .store
        .queue_notification(&envelope.request_id, endpoint, &payload)
}

/// The authentication lane's notification. It names the host and the
/// request, and nothing about the account or the invocation: that context is
/// inside the sealed body, and a push notification is not a place to put it.
fn queue_auth_notification(state: &AppState, envelope: &AuthEnvelopeV1) -> Result<()> {
    let Some(endpoint) = &state.ntfy_url else {
        return Ok(());
    };
    let payload = serde_json::to_vec(&json!({
        "title": format!("sudo authentication on {}", envelope.host),
        "message": format!("sudo is asking for authentication ({})", envelope.request_id),
        "click": format!("{}/a/{}", state.origin, envelope.request_id),
    }))?;
    state
        .store
        .queue_notification(&envelope.request_id, endpoint, &payload)
}

fn queue_tool_notification(state: &AppState, request_id: &str) -> Result<()> {
    let Some(endpoint) = &state.ntfy_url else {
        return Ok(());
    };
    let payload = serde_json::to_vec(&json!({
        "title": "Tool permission request",
        "message": format!("Review tool request ({request_id})"),
        "click": format!("{}/t/{request_id}", state.origin),
    }))?;
    state
        .store
        .queue_notification(request_id, endpoint, &payload)
}

/// Zero-plaintext notification for the Windows UAC elevation lane.
fn queue_uac_notification(state: &AppState, envelope: &UacEnvelopeV1) -> Result<()> {
    let Some(endpoint) = &state.ntfy_url else {
        return Ok(());
    };
    let payload = serde_json::to_vec(&json!({
        "title": "Windows elevation request",
        "message": format!("Review elevation request ({})", envelope.request_id),
        "click": format!("{}/u/{}", state.origin, envelope.request_id),
    }))?;
    state
        .store
        .queue_notification(&format!("uac:{}", envelope.request_id), endpoint, &payload)
}

async fn request_page(Path(_id): Path<String>) -> Response {
    html(include_str!("../web/request.html"))
}
async fn tool_approval_page(Path(_id): Path<String>) -> Response {
    html(include_str!("../web/tool-approval.html"))
}
/// The authentication lane has its own page at its own path. Keeping it off
/// `/r/:id` is the simplest thing that leaves every existing request page
/// byte-for-byte what it was, and makes a link to the wrong lane a plain
/// 404 rather than a page that renders the wrong question.
async fn authentication_page(Path(_id): Path<String>) -> Response {
    html(include_str!("../web/auth.html"))
}
async fn uac_page(Path(_id): Path<String>) -> Response {
    html(include_str!("../web/uac.html"))
}
async fn enrollment_page(Path(_id): Path<String>) -> Response {
    html(include_str!("../web/enroll.html"))
}
async fn setup_page() -> Response {
    html(include_str!("../web/setup.html"))
}
async fn manifest() -> Response {
    asset(
        "application/manifest+json",
        include_bytes!("../web/manifest.webmanifest"),
        false,
    )
}
async fn service_worker() -> Response {
    asset(
        "application/javascript",
        include_bytes!("../web/service-worker.js"),
        false,
    )
}
async fn tool_service_worker() -> Response {
    asset(
        "application/javascript",
        include_bytes!("../web/service-worker.js"),
        false,
    )
}
// Only a matched bearer may receive this actionable 410. Keep all other
// client errors generic, including missing or unknown bearer tokens.
#[derive(Clone, Copy)]
struct ConfirmedRevocation;

#[derive(Debug, Default, Deserialize)]
struct BrowserPendingQuery {
    v: Option<String>,
}

async fn browser_pending(
    State(state): State<AppState>,
    Query(query): Query<BrowserPendingQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let include_uac = match query.v.as_deref() {
        None | Some("1") => false,
        Some("2") => true,
        Some(_) => return Err(ApiError(StatusCode::BAD_REQUEST)),
    };
    let token = bearer_token(&headers)?;
    match state
        .store
        .browser_pending(token.as_bytes(), now(), include_uac)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(db::BrowserInbox::Active(requests)) => Ok(Json(json!({
            "version": 1, "requests": requests,
        }))
        .into_response()),
        Some(db::BrowserInbox::Revoked(fingerprint)) => Ok((
            StatusCode::GONE,
            axum::Extension(ConfirmedRevocation),
            Json(json!({
                "version": 1, "error": "enrollment_revoked", "fingerprint": fingerprint,
            })),
        )
            .into_response()),
        None => Err(ApiError(StatusCode::UNAUTHORIZED)),
    }
}

async fn push_config(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "version": 1,
        "enabled": true,
        "vapid_public_key": state.vapid.public_key,
        "multi_enrollment": true,
    }))
}

async fn push_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<db::PushStatus>, ApiError> {
    let token = bearer_token(&headers)?;
    state
        .store
        .push_status(token.as_bytes())
        .map(Json)
        .map_err(|error| {
            if error.to_string().contains("not found") {
                ApiError(StatusCode::UNAUTHORIZED)
            } else {
                ApiError(StatusCode::INTERNAL_SERVER_ERROR)
            }
        })
}

async fn register_push_subscription(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<PushSubscriptionRequest>,
) -> Result<Json<PushSubscriptionResponse>, ApiError> {
    if input.version != 1 {
        return Err(ApiError(StatusCode::BAD_REQUEST));
    }
    if input.endpoint.len() > db::PUSH_MAX_ENDPOINT_BYTES
        || input.keys.p256dh.len() > MAX_PUSH_P256DH_B64
        || input.keys.auth.len() > MAX_PUSH_AUTH_B64
    {
        return Err(ApiError(StatusCode::BAD_REQUEST));
    }
    let token = bearer_token(&headers)?;
    let p256dh = oshioki_protocol::decode_base64url(&input.keys.p256dh)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST))?;
    let auth = oshioki_protocol::decode_base64url(&input.keys.auth)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST))?;
    let expiration_time = input.expiration_time.map(|value| {
        if value > 100_000_000_000 {
            value / 1000
        } else {
            value
        }
    });
    let id = state
        .store
        .register_push_membership(
            token.as_bytes(),
            &input.endpoint,
            &p256dh,
            &auth,
            expiration_time,
            input.installation_token.as_deref(),
            now(),
        )
        .map_err(|error| {
            let message = error.to_string();
            if message.contains("active WebAuthn") {
                ApiError(StatusCode::UNAUTHORIZED)
            } else if message.contains("another active") || message.contains("capability conflict")
            {
                ApiError(StatusCode::CONFLICT)
            } else {
                ApiError(StatusCode::BAD_REQUEST)
            }
        })?;
    Ok(Json(PushSubscriptionResponse {
        version: 1,
        subscription_id: id,
    }))
}

async fn delete_push_subscription(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let token = bearer_token(&headers)?;
    let deleted = state
        .store
        .delete_push_subscription(token.as_bytes(), &id, now())
        .map_err(|error| {
            if error.to_string().contains("active WebAuthn") {
                ApiError(StatusCode::UNAUTHORIZED)
            } else {
                ApiError(StatusCode::INTERNAL_SERVER_ERROR)
            }
        })?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError(StatusCode::NOT_FOUND))
    }
}
async fn app_js() -> Response {
    asset(
        "application/javascript",
        include_bytes!("../web/app.js"),
        false,
    )
}
async fn tool_approval_js() -> Response {
    asset(
        "application/javascript",
        include_bytes!("../web/app.js"),
        false,
    )
}
async fn capabilities() -> Json<serde_json::Value> {
    Json(json!({"tool_approval_version": 1}))
}
async fn app_css() -> Response {
    asset("text/css", include_bytes!("../web/app.css"), false)
}
async fn libsodium_js() -> Response {
    asset(
        "application/javascript",
        include_bytes!("../web/vendor/libsodium.js"),
        false,
    )
}
async fn icon_192() -> Response {
    asset(
        "image/png",
        include_bytes!("../web/assets/icon-192.png"),
        true,
    )
}
async fn icon_512() -> Response {
    asset(
        "image/png",
        include_bytes!("../web/assets/icon-512.png"),
        true,
    )
}
async fn apple_touch_icon() -> Response {
    asset(
        "image/png",
        include_bytes!("../web/assets/apple-touch-icon.png"),
        true,
    )
}

async fn get_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RequestResponse>, ApiError> {
    require_pending(&state, &id)?;
    let token = bearer_token(&headers)?;
    let request = state
        .store
        .sealed_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed = serde_json::from_str(&request.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(RequestResponse {
        sealed,
        expires_at: request.expires_at,
    }))
}

async fn get_tool_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ToolRequestResponse>, ApiError> {
    require_pending_tool(&state, &id)?;
    let token = bearer_token(&headers)?;
    let request = state
        .store
        .sealed_tool_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed = serde_json::from_str(&request.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(ToolRequestResponse {
        sealed,
        expires_at: request.expires_at,
    }))
}

async fn acknowledge_tool_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(acknowledgement): Json<ToolAcknowledgementV1>,
) -> Result<StatusCode, ApiError> {
    acknowledgement
        .validate(&id)
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    require_pending_tool(&state, &id)?;
    let token = bearer_token(&headers)?;
    state
        .store
        .sealed_tool_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let payload = serde_json::to_vec(&acknowledgement)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    state
        .transport
        .publish(format!("oshioki.tool.ack.{id}"), payload)
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE))?;
    Ok(StatusCode::ACCEPTED)
}

async fn submit_tool_decision(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(submission): Json<ToolDecisionSubmission>,
) -> Result<StatusCode, ApiError> {
    submission
        .decision
        .validate_shape()
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    if submission.decision.request_id() != id {
        return Err(ApiError(StatusCode::CONFLICT));
    }
    require_pending_tool(&state, &id)?;
    let token = bearer_token(&headers)?;
    let sealed = state
        .store
        .sealed_tool_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed: ToolSealedBodyV1 = serde_json::from_str(&sealed.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    if sealed.device_fingerprint != submission.decision.device_fingerprint() {
        return Err(ApiError(StatusCode::UNAUTHORIZED));
    }
    let device = state
        .store
        .active_device(&sealed.device_fingerprint)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let config = oshioki_protocol::HookConfigV1 {
        version: 1,
        origin: state.origin.as_str().to_owned(),
        rp_id: state.rp_id.as_str().to_owned(),
        server_base_url: state.origin.as_str().to_owned(),
    };
    verify_tool_decision_v1(
        &submission.decision,
        submission.request_json.as_bytes(),
        &device,
        &config,
        now(),
    )
    .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    match state.store.queue_tool_decision(
        &id,
        &sealed.device_fingerprint,
        &submission.decision,
        now(),
    ) {
        Ok(InsertResult::Inserted | InsertResult::Identical) => Ok(StatusCode::ACCEPTED),
        Ok(InsertResult::Conflict) => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.to_string().contains("expired") => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.to_string().contains("unknown") => Err(ApiError(StatusCode::NOT_FOUND)),
        Err(_) => Err(ApiError(StatusCode::CONFLICT)),
    }
}

async fn approve_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(approval): Json<ApproveV1>,
) -> Result<StatusCode, ApiError> {
    approval
        .validate_shape()
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    authorize_request(&state, &id, &headers, &approval.device_fingerprint)?;
    if approval.request_id != id {
        return Err(ApiError(StatusCode::CONFLICT));
    }
    let device = state
        .store
        .active_device(&approval.device_fingerprint)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let config = oshioki_protocol::HookConfigV1 {
        version: oshioki_protocol::VERSION_V1,
        origin: state.origin.as_str().to_owned(),
        rp_id: state.rp_id.as_str().to_owned(),
        server_base_url: state.origin.as_str().to_owned(),
    };
    let verified = match oshioki_protocol::verify_approval_assertion_v1(&approval, &device, &config)
    {
        Ok(verified) => verified,
        Err(error) => {
            warn!(
                request_id = %id,
                device = %approval.device_fingerprint,
                %error,
                "rejected WebAuthn approval assertion"
            );
            return Err(ApiError(StatusCode::FORBIDDEN));
        }
    };
    let fingerprint = approval.device_fingerprint.clone();
    queue_decision(
        &state,
        &id,
        &fingerprint,
        &DecisionV1::Approve(approval),
        Some(&verified),
    )
}

/// Relays an explicit browser liveness acknowledgement. The server does not
/// acknowledge a request when it ingests one, because that would claim that a
/// browser received it before any browser did. The browser posts this message
/// after it has authenticated, fetched, decrypted, and checked the request.
async fn acknowledge_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(acknowledgement): Json<AliveV1>,
) -> Result<StatusCode, ApiError> {
    acknowledgement
        .validate(&id)
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    require_pending(&state, &id)?;
    let token = bearer_token(&headers)?;
    state
        .store
        .sealed_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let payload = serde_json::to_vec(&acknowledgement)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    state
        .transport
        .publish(format!("oshioki.ack.{id}"), payload)
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE))?;
    Ok(StatusCode::ACCEPTED)
}

async fn deny_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(denial): Json<DenyV1>,
) -> Result<StatusCode, ApiError> {
    denial
        .validate_shape()
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    authorize_request(&state, &id, &headers, &denial.device_fingerprint)?;
    if denial.request_id != id {
        return Err(ApiError(StatusCode::CONFLICT));
    }
    let fingerprint = denial.device_fingerprint.clone();
    queue_decision(&state, &id, &fingerprint, &DecisionV1::Deny(denial), None)
}
fn authorize_request(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    fingerprint: &str,
) -> Result<(), ApiError> {
    require_pending(state, id)?;
    let token = bearer_token(headers)?;
    let request = state
        .store
        .sealed_request_for_token(id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed: SealedDeviceBodyV1 = serde_json::from_str(&request.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    if sealed.device_fingerprint != fingerprint {
        return Err(ApiError(StatusCode::UNAUTHORIZED));
    }
    Ok(())
}
fn require_pending(state: &AppState, id: &str) -> Result<(), ApiError> {
    match state
        .store
        .request_lifecycle(id, now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(RequestLifecycle::Pending) => Ok(()),
        Some(RequestLifecycle::Gone) => Err(ApiError(StatusCode::GONE)),
        None => Err(ApiError(StatusCode::NOT_FOUND)),
    }
}

fn require_pending_tool(state: &AppState, id: &str) -> Result<(), ApiError> {
    match state
        .store
        .tool_request_lifecycle(id, now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(RequestLifecycle::Pending) => Ok(()),
        Some(RequestLifecycle::Gone) => Err(ApiError(StatusCode::GONE)),
        None => Err(ApiError(StatusCode::NOT_FOUND)),
    }
}
fn queue_decision(
    state: &AppState,
    id: &str,
    fingerprint: &str,
    decision: &DecisionV1,
    assertion: Option<&VerifiedAssertionV1>,
) -> Result<StatusCode, ApiError> {
    match state
        .store
        .queue_decision(id, fingerprint, decision, assertion, now())
    {
        Ok(InsertResult::Inserted | InsertResult::Identical) => Ok(StatusCode::ACCEPTED),
        Ok(InsertResult::Conflict) => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.downcast_ref::<AssertionRejected>().is_some() => {
            warn!(
                request_id = %id,
                device = %fingerprint,
                %error,
                "rejected WebAuthn approval assertion"
            );
            Err(ApiError(StatusCode::FORBIDDEN))
        }
        Err(error) if error.to_string().contains("expired") => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.to_string().contains("unknown") => Err(ApiError(StatusCode::NOT_FOUND)),
        Err(_) => Err(ApiError(StatusCode::CONFLICT)),
    }
}

/// The sealed authentication body for the browser profile holding this API
/// token. Deliberately a separate path from `/api/v1/requests/:id`: an
/// authentication id is unknown to that route and a command request id is
/// unknown to this one, so a client aimed at the wrong lane is told so.
async fn get_auth_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RequestResponse>, ApiError> {
    require_pending_auth(&state, &id)?;
    let token = bearer_token(&headers)?;
    let request = state
        .store
        .sealed_auth_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed = serde_json::from_str(&request.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(RequestResponse {
        sealed,
        expires_at: request.expires_at,
    }))
}

/// Relays the browser's liveness acknowledgement for an authentication, on
/// the same `oshioki.ack.<id>` subject the hook already waits on.
async fn acknowledge_auth_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(acknowledgement): Json<AliveV1>,
) -> Result<StatusCode, ApiError> {
    acknowledgement
        .validate(&id)
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    require_pending_auth(&state, &id)?;
    let token = bearer_token(&headers)?;
    state
        .store
        .sealed_auth_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let payload = serde_json::to_vec(&acknowledgement)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    state
        .transport
        .publish(format!("oshioki.ack.{id}"), payload)
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE))?;
    Ok(StatusCode::ACCEPTED)
}

/// Queues one `WebAuthn` authentication assertion for the hook.
///
/// This is the only decision route on the lane. There is no denial
/// counterpart and there must never be one: cancelling in the browser sends
/// nothing, and the host then asks for a password. The server verifies the
/// device's `WebAuthn` assertion (device binding, origin, RP ID, UP+UV flags,
/// 32-byte challenge format, and P-256 signature) without learning the sealed
/// request plaintext; the host still binds the challenge digest to its exact
/// plaintext request against its own pinned registry.
async fn authenticate_webauthn(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(approval): Json<AuthApproveWebauthnV1>,
) -> Result<StatusCode, ApiError> {
    approval
        .validate_shape()
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    authorize_auth_request(&state, &id, &headers, &approval.device_fingerprint)?;
    if approval.request_id != id {
        return Err(ApiError(StatusCode::CONFLICT));
    }
    let device = state
        .store
        .active_device(&approval.device_fingerprint)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let config = oshioki_protocol::HookConfigV1 {
        version: oshioki_protocol::VERSION_V1,
        origin: state.origin.as_str().to_owned(),
        rp_id: state.rp_id.as_str().to_owned(),
        server_base_url: state.origin.as_str().to_owned(),
    };
    let verified =
        match oshioki_protocol::verify_webauthn_auth_assertion_v1(&approval, &device, &config) {
            Ok(verified) => verified,
            Err(error) => {
                warn!(
                    request_id = %id,
                    device = %approval.device_fingerprint,
                    %error,
                    "rejected WebAuthn authentication assertion"
                );
                return Err(ApiError(StatusCode::FORBIDDEN));
            }
        };
    let fingerprint = approval.device_fingerprint.clone();
    match state.store.queue_auth_decision(
        &id,
        &fingerprint,
        &AuthDecisionV1::AuthenticateWebauthn(approval),
        &verified,
        now(),
    ) {
        Ok(InsertResult::Inserted | InsertResult::Identical) => Ok(StatusCode::ACCEPTED),
        Ok(InsertResult::Conflict) => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.downcast_ref::<AssertionRejected>().is_some() => {
            warn!(
                request_id = %id,
                device = %fingerprint,
                %error,
                "rejected WebAuthn authentication assertion"
            );
            Err(ApiError(StatusCode::FORBIDDEN))
        }
        Err(error) if error.to_string().contains("expired") => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.to_string().contains("unknown") => Err(ApiError(StatusCode::NOT_FOUND)),
        Err(_) => Err(ApiError(StatusCode::CONFLICT)),
    }
}

/// The server's recorded assertion for an authentication request, in its own
/// lane: a command verdict is never readable here, nor this one there.
///
/// Follow-ups deferred out of this slice, recorded here so they are not
/// lost (none of them is a behaviour change made in this pass):
///
/// * This route is unauthenticated, for parity with
///   `/api/v1/requests/:id/verdict`: a verdict is an outcome, not a secret,
///   and the payload was already published on NATS. Whether either route
///   should require a token is one decision for both lanes together.
/// * Decision-to-status mapping in `queue_decision` and
///   `authenticate_webauthn` dispatches on `error.to_string().contains(...)`.
///   That is the existing command-lane pattern, carried over deliberately so
///   the two stay identical; a typed store error would be better and belongs
///   to both lanes at once.
/// * `SubmittedAuthContextV1::agent_label` is signed and carried but shown
///   nowhere — neither the browser page nor the agent's terminal prompt
///   renders it. The hook does not populate it yet, so displaying it is work
///   for whichever slice starts to.
async fn recorded_auth_verdict(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    match state
        .store
        .recorded_auth_verdict(&id)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(payload) => Ok(asset("application/json", &payload, false)),
        None => Err(ApiError(StatusCode::NOT_FOUND)),
    }
}

fn authorize_auth_request(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    fingerprint: &str,
) -> Result<(), ApiError> {
    require_pending_auth(state, id)?;
    let token = bearer_token(headers)?;
    let request = state
        .store
        .sealed_auth_request_for_token(id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed: SealedDeviceBodyV1 = serde_json::from_str(&request.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    if sealed.device_fingerprint != fingerprint {
        return Err(ApiError(StatusCode::UNAUTHORIZED));
    }
    Ok(())
}

fn require_pending_auth(state: &AppState, id: &str) -> Result<(), ApiError> {
    match state
        .store
        .auth_request_lifecycle(id, now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(RequestLifecycle::Pending) => Ok(()),
        Some(RequestLifecycle::Gone) => Err(ApiError(StatusCode::GONE)),
        None => Err(ApiError(StatusCode::NOT_FOUND)),
    }
}

async fn get_uac_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RequestResponse>, ApiError> {
    require_pending_uac(&state, &id)?;
    let token = bearer_token(&headers)?;
    let request = state
        .store
        .sealed_uac_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed = serde_json::from_str(&request.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(RequestResponse {
        sealed,
        expires_at: request.expires_at,
    }))
}

async fn acknowledge_uac_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(acknowledgement): Json<AliveV1>,
) -> Result<StatusCode, ApiError> {
    acknowledgement
        .validate(&id)
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    require_pending_uac(&state, &id)?;
    let token = bearer_token(&headers)?;
    state
        .store
        .sealed_uac_request_for_token(&id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let payload = serde_json::to_vec(&acknowledgement)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    state
        .transport
        .publish(format!("oshioki.ack.{id}"), payload)
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE))?;
    Ok(StatusCode::ACCEPTED)
}

async fn approve_uac_webauthn(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(approval): Json<UacApproveWebauthnV1>,
) -> Result<StatusCode, ApiError> {
    approval
        .validate_shape()
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    authorize_uac_request(&state, &id, &headers, &approval.device_fingerprint)?;
    if approval.request_id != id {
        return Err(ApiError(StatusCode::CONFLICT));
    }
    let device = state
        .store
        .active_device(&approval.device_fingerprint)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let config = oshioki_protocol::HookConfigV1 {
        version: oshioki_protocol::VERSION_V1,
        origin: state.origin.as_str().to_owned(),
        rp_id: state.rp_id.as_str().to_owned(),
        server_base_url: state.origin.as_str().to_owned(),
    };
    let verified =
        match oshioki_protocol::verify_uac_webauthn_assertion_v1(&approval, &device, &config) {
            Ok(verified) => verified,
            Err(error) => {
                warn!(
                    request_id = %id,
                    device = %approval.device_fingerprint,
                    %error,
                    "rejected WebAuthn UAC approval assertion"
                );
                return Err(ApiError(StatusCode::FORBIDDEN));
            }
        };
    let fingerprint = approval.device_fingerprint.clone();
    queue_uac_decision(
        &state,
        &id,
        &fingerprint,
        &UacDecisionV1::ApproveWebauthn(approval),
        Some(&verified),
    )
}

async fn deny_uac_request(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(denial): Json<UacDenyV1>,
) -> Result<StatusCode, ApiError> {
    denial
        .validate_shape()
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    authorize_uac_request(&state, &id, &headers, &denial.device_fingerprint)?;
    if denial.request_id != id {
        return Err(ApiError(StatusCode::CONFLICT));
    }
    let fingerprint = denial.device_fingerprint.clone();
    queue_uac_decision(
        &state,
        &id,
        &fingerprint,
        &UacDecisionV1::Deny(denial),
        None,
    )
}

async fn recorded_uac_verdict(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    match state
        .store
        .recorded_uac_verdict(&id)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(payload) => Ok(asset("application/json", &payload, false)),
        None => Err(ApiError(StatusCode::NOT_FOUND)),
    }
}

fn authorize_uac_request(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    fingerprint: &str,
) -> Result<(), ApiError> {
    require_pending_uac(state, id)?;
    let token = bearer_token(headers)?;
    let request = state
        .store
        .sealed_uac_request_for_token(id, token.as_bytes(), now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))?;
    let sealed: SealedDeviceBodyV1 = serde_json::from_str(&request.body_json)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?;
    if sealed.device_fingerprint != fingerprint {
        return Err(ApiError(StatusCode::UNAUTHORIZED));
    }
    Ok(())
}

fn require_pending_uac(state: &AppState, id: &str) -> Result<(), ApiError> {
    match state
        .store
        .uac_request_lifecycle(id, now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(RequestLifecycle::Pending) => Ok(()),
        Some(RequestLifecycle::Gone) => Err(ApiError(StatusCode::GONE)),
        None => Err(ApiError(StatusCode::NOT_FOUND)),
    }
}

fn queue_uac_decision(
    state: &AppState,
    id: &str,
    fingerprint: &str,
    decision: &UacDecisionV1,
    assertion: Option<&VerifiedAssertionV1>,
) -> Result<StatusCode, ApiError> {
    match state
        .store
        .queue_uac_decision(id, fingerprint, decision, assertion, now())
    {
        Ok(InsertResult::Inserted | InsertResult::Identical) => Ok(StatusCode::ACCEPTED),
        Ok(InsertResult::Conflict) => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.downcast_ref::<AssertionRejected>().is_some() => {
            warn!(
                request_id = %id,
                device = %fingerprint,
                %error,
                "rejected WebAuthn UAC approval assertion"
            );
            Err(ApiError(StatusCode::FORBIDDEN))
        }
        Err(error) if error.to_string().contains("expired") => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.to_string().contains("unknown") => Err(ApiError(StatusCode::NOT_FOUND)),
        Err(_) => Err(ApiError(StatusCode::CONFLICT)),
    }
}

async fn submit_enrollment(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(submission): Json<EnrollmentSubmissionV1>,
) -> Result<StatusCode, ApiError> {
    // Native devices publish their submission straight to NATS; the HTTP
    // path serves the browser only.
    if submission.enrollment_id() != id
        || !matches!(submission, EnrollmentSubmissionV1::Webauthn(_))
    {
        return Err(ApiError(StatusCode::CONFLICT));
    }
    submission
        .validate_shape()
        .map_err(|_| ApiError(StatusCode::CONFLICT))?;
    match state.store.submit_enrollment(&id, &submission, now()) {
        Ok(InsertResult::Inserted | InsertResult::Identical) => Ok(StatusCode::ACCEPTED),
        Ok(InsertResult::Conflict) => Err(ApiError(StatusCode::CONFLICT)),
        Err(error) if error.to_string().contains("expired") => Err(ApiError(StatusCode::GONE)),
        Err(error) if error.to_string().contains("unknown") => Err(ApiError(StatusCode::NOT_FOUND)),
        Err(_) => Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}
/// The server's recorded verdict for a request, if its authenticated API
/// accepted one. Public like the NATS verdict stream itself: hooks fetch it
/// to confirm relayed browser denials they cannot verify by signature.
/// Verdicts are outcomes, not secrets — the payload was already published.
async fn recorded_verdict(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    match state
        .store
        .recorded_verdict(&id)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
    {
        Some(payload) => Ok(asset("application/json", &payload, false)),
        None => Err(ApiError(StatusCode::NOT_FOUND)),
    }
}
async fn enrollment_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<db::EnrollmentView>, ApiError> {
    state
        .store
        .enrollment_status(&id, now())
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .map(Json)
        .ok_or(ApiError(StatusCode::NOT_FOUND))
}
async fn get_device(
    State(state): State<AppState>,
    Path(fingerprint): Path<String>,
) -> Result<Json<oshioki_protocol::DevicePublicRecordV1>, ApiError> {
    state
        .store
        .active_device(&fingerprint)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR))?
        .map(Json)
        .ok_or(ApiError(StatusCode::NOT_FOUND))
}
async fn health(State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    state
        .store
        .ready()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE))?;
    let current = now();
    let consumer_age = if state.transport.direct() {
        0
    } else {
        current - state.consumer_last_ok.load(Ordering::Relaxed)
    };
    let outbox_age = current - state.outbox_last_ok.load(Ordering::Relaxed);
    let push_worker_age = current - state.push_worker_last_ok.load(Ordering::Relaxed);
    if consumer_age > 30 || outbox_age > 30 {
        return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE));
    }
    Ok(Json(json!({
        "status":"ok",
        "transport": if state.transport.direct() { "tailscale" } else { "nats" },
        "consumer_age_seconds":consumer_age,
            "outbox_age_seconds":outbox_age,
            "push_worker_age_seconds":push_worker_age,
        "origin":state.origin.as_str(),
        "rp_id":state.rp_id.as_str(),
        "web_push": {
            "key_loaded": true,
            "public_key_available": !state.vapid.public_key.is_empty(),
            "worker_running": push_worker_age <= 30,
        },
    })))
}
async fn dist_file(
    State(state): State<AppState>,
    Path(path): Path<String>,
) -> Result<Response, ApiError> {
    dist_response(state.dist_root.as_ref(), &path, &state.artifact_permits).await
}

/// Serves one Darwin artifact as a stream, so response memory stays bounded
/// no matter how large the file is. Split from the handler so tests can
/// drive it without a NATS connection.
async fn dist_response(
    root: &std::path::Path,
    path: &str,
    permits: &Arc<Semaphore>,
) -> Result<Response, ApiError> {
    // The permit lives in the stream below, not in this frame: holding it
    // past the return is what bounds concurrent downloads rather than
    // concurrent handler entries.
    let permit = permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE))?;
    if path.is_empty()
        || path
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(ApiError(StatusCode::NOT_FOUND));
    }
    let root = tokio::fs::canonicalize(root)
        .await
        .map_err(|_| ApiError(StatusCode::NOT_FOUND))?;
    let file_path = tokio::fs::canonicalize(root.join(path))
        .await
        .map_err(|_| ApiError(StatusCode::NOT_FOUND))?;
    if !file_path.starts_with(&root) {
        return Err(ApiError(StatusCode::NOT_FOUND));
    }
    let file = tokio::fs::File::open(&file_path)
        .await
        .map_err(|_| ApiError(StatusCode::NOT_FOUND))?;
    let metadata = file
        .metadata()
        .await
        .map_err(|_| ApiError(StatusCode::NOT_FOUND))?;
    if !metadata.is_file() {
        return Err(ApiError(StatusCode::NOT_FOUND));
    }
    let len = metadata.len();
    if len > MAX_ARTIFACT_BYTES {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE));
    }
    // The closure captures the permit without otherwise using it, so the
    // download holds its concurrency slot until the stream is dropped.
    let stream = ReaderStream::new(file).map(move |chunk| {
        let _ = &permit;
        chunk
    });
    let mut response = Response::new(Body::from_stream(stream));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(
            if FsPath::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
            {
                "application/json"
            } else {
                "application/octet-stream"
            },
        ),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    Ok(response)
}

fn html(body: &'static str) -> Response {
    asset("text/html; charset=utf-8", body.as_bytes(), false)
}
fn asset(content_type: &str, body: &[u8], immutable: bool) -> Response {
    let mut response = Response::new(Body::from(body.to_vec()));
    let headers = response.headers_mut();
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type).expect("static content type"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-store"
        }),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    response
}
async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    if is_api
        && response.status().is_client_error()
        && response.extensions().get::<ConfirmedRevocation>().is_none()
    {
        let status = response.status();
        response = (status, Json(json!({"error": "request rejected"}))).into_response();
    }
    let headers = response.headers_mut();
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    response
}
fn bearer_token(headers: &HeaderMap) -> Result<String, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| value.len() >= 32)
        .map(ToOwned::to_owned)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED))
}
/// The direct listener is handled separately on Linux. Unknown names always fail closed.
async fn transport_from_env(env: &ServerEnv) -> Result<Arc<dyn ServerTransport>> {
    match env.get("OSHIOKI_TRANSPORT").as_deref() {
        None | Some("" | "nats") => Ok(Arc::new(
            NatsTransport::from_lookup(|name| env.get(name)).await?,
        )),
        Some(other) => bail!("unsupported transport: {other}"),
    }
}
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oshioki_protocol::ToolApprovalRequestV1;
    use sha2::Digest as _;
    use tower::util::ServiceExt as _;

    // Regenerate with OSHIOKI_WRITE_COMPAT_GOLDENS=1 cargo test -p oshioki-server.
    pub(super) fn assert_http_golden(name: &str, value: &serde_json::Value) {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/compat/goldens")
            .join(name);
        let pretty = serde_json::to_string_pretty(value).unwrap() + "\n";
        if std::env::var_os("OSHIOKI_WRITE_COMPAT_GOLDENS").is_some() {
            std::fs::write(path, pretty).unwrap();
        } else {
            assert_eq!(std::fs::read_to_string(path).unwrap(), pretty, "{name}");
        }
    }

    #[test]
    fn mapped_ipv4_addresses_follow_ipv4_public_address_policy() {
        let cases = [
            ("::ffff:127.0.0.1", false),
            ("::ffff:10.0.0.1", false),
            ("::ffff:172.16.0.1", false),
            ("::ffff:192.168.1.1", false),
            ("::ffff:8.8.8.8", true),
            ("2606:4700:4700::1111", true),
            ("::1", false),
        ];

        for (address, expected) in cases {
            assert_eq!(
                is_public_ip(address.parse().unwrap()),
                expected,
                "unexpected public-address classification for {address}"
            );
        }
    }

    #[test]
    fn push_provider_requires_public_routing_for_ipv6_and_nat64() {
        for address in [
            "::",
            "::1",
            "::192.0.2.1",
            "::ffff:0:192.0.2.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::100.64.0.1",
            "64:ff9b::169.254.0.1",
            "64:ff9b:1::1",
            "100::1",
            "100:0:0:1::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:c000:201::1",
            "3fff:fff::1",
            "5f00::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public_ip(address.parse().unwrap()), "{address}");
        }
        for address in [
            "64:ff9b::8.8.8.8",
            "2001:4860:4860::8888",
            "2606:4700::1111",
        ] {
            assert!(is_public_ip(address.parse().unwrap()), "{address}");
        }
    }

    fn test_vapid() -> VapidConfig {
        let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let pem = key
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .as_bytes()
            .to_vec();
        let key = p256::SecretKey::from_pkcs8_pem(std::str::from_utf8(&pem).unwrap()).unwrap();
        let signing_key = p256::ecdsa::SigningKey::from_slice(key.to_bytes().as_ref()).unwrap();
        VapidConfig {
            private_key: Arc::new(key.to_bytes().to_vec()),
            public_key: oshioki_protocol::encode_base64url(
                signing_key.verifying_key().to_sec1_point(false).as_bytes(),
            ),
            subject: "https://sudo.test".into(),
        }
    }

    pub(super) fn test_push_item() -> db::PushItem {
        let signing = p256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let mut p256dh = vec![4];
        p256dh.extend_from_slice(point.x().unwrap());
        p256dh.extend_from_slice(point.y().unwrap());
        db::PushItem {
            id: 1,
            endpoint_id: "pe_test".into(),
            endpoint: "https://push.example.test/send".into(),
            p256dh,
            auth: vec![9; db::PUSH_AUTH_BYTES],
            payload: br#"{"version":1,"lane":"request","request_id":"req-test"}"#.to_vec(),
            request_kind: "request".into(),
            request_id: "req-test".into(),
            expires_at: 100,
            claim_token: "claim".into(),
            attempts: 1,
        }
    }

    fn dist_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oshioki-dist-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn permits() -> Arc<Semaphore> {
        Arc::new(Semaphore::new(MAX_CONCURRENT_ARTIFACTS))
    }

    pub(crate) fn health_state(
        name: &str,
        consumer_age: i64,
        outbox_age: i64,
    ) -> (PathBuf, AppState) {
        let dir =
            std::env::temp_dir().join(format!("oshioki-health-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.sqlite3")).unwrap());
        store.ready().unwrap();
        let transport = oshioki_transport::MockTransport::new();
        let current = now();
        (
            dir,
            AppState {
                store,
                transport: Arc::new(transport),
                dist_root: Arc::new(PathBuf::from("/nonexistent")),
                artifact_permits: Arc::new(Semaphore::new(1)),
                consumer_last_ok: Arc::new(AtomicI64::new(current - consumer_age)),
                outbox_last_ok: Arc::new(AtomicI64::new(current - outbox_age)),
                push_worker_last_ok: Arc::new(AtomicI64::new(current)),
                origin: Arc::new("https://sudo.test:8443".into()),
                rp_id: Arc::new("sudo.test".into()),
                ntfy_url: None,
                vapid: Arc::new(test_vapid()),
            },
        )
    }

    #[tokio::test]
    async fn health_reports_public_webauthn_configuration() {
        let (dir, state) = health_state("metadata", 0, 0);
        let Json(body) = health(State(state)).await.unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["origin"], "https://sudo.test:8443");
        assert_eq!(body["rp_id"], "sudo.test");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn health_rejects_stale_workers() {
        let (dir, state) = health_state("stale", 31, 0);
        let error = health(State(state)).await.unwrap_err();
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn health_reports_dead_push_worker_without_claiming_it_is_running() {
        let (dir, state) = health_state("dead-push", 0, 0);
        state
            .push_worker_last_ok
            .store(now() - 31, Ordering::Relaxed);
        let Json(body) = health(State(state)).await.unwrap();
        assert_eq!(body["web_push"]["worker_running"], false);
        assert!(body["push_worker_age_seconds"].as_i64().unwrap() >= 31);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn setup_page_csp_allows_same_origin_manifest() {
        let response = setup_page().await;
        let csp = response
            .headers()
            .get("content-security-policy")
            .expect("csp")
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("worker-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert!(csp.contains("manifest-src 'self'"));
    }

    #[tokio::test]
    async fn tool_approval_advertises_versioned_browser_contract() {
        let Json(capabilities) = capabilities().await;
        assert_eq!(capabilities["tool_approval_version"], 1);

        let page = tool_approval_page(Path("tool-1".into())).await;
        let body = axum::body::to_bytes(page.into_body(), usize::MAX)
            .await
            .unwrap();
        let page = String::from_utf8(body.to_vec()).unwrap();
        assert!(page.contains("/assets/tool-approval-v1.js"));
        assert!(page.contains("Exact native permission request (signed JSON)"));
        assert!(page.contains("Approve once"));
        assert!(page.contains("Deny"));

        let script_response = app_js().await;
        let script = axum::body::to_bytes(script_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let script = String::from_utf8(script.to_vec()).unwrap();
        assert!(script.contains(r"oshioki/tool-approval/approve/v1\0"));
        assert!(script.contains(r"oshioki/tool-approval/deny/v1\0"));
        assert!(
            script.contains(r#"review("tool-input", request.native_event_json, escapeHidden)"#)
        );
        assert!(!script.contains("getElementById(\"tool-input\").innerHTML"));

        let worker_response = tool_service_worker().await;
        let worker = axum::body::to_bytes(worker_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let worker = String::from_utf8(worker.to_vec()).unwrap();
        assert!(worker.contains("\"tool\"") || worker.contains("tool:"));
    }

    #[tokio::test]
    async fn browser_pending_only_confirms_known_revocations_through_http() {
        let (dir, state, headers, fingerprint) = multi_push_api_state("browser-pending");
        state.store.revoke_device(&fingerprint, None).unwrap();
        let router = Router::new()
            .route("/api/v1/browser/pending", get(browser_pending))
            .layer(middleware::from_fn(security_headers))
            .with_state(state);
        for (header, expected_status, expected) in [
            (
                HeaderMap::new(),
                StatusCode::UNAUTHORIZED,
                json!({"error":"request rejected"}),
            ),
            (
                bearer("unknown-browser-token-012345678901234567890"),
                StatusCode::UNAUTHORIZED,
                json!({"error":"request rejected"}),
            ),
            (
                headers[1].clone(),
                StatusCode::OK,
                json!({"version":1,"requests":[]}),
            ),
            (
                headers[0].clone(),
                StatusCode::GONE,
                json!({"version":1,"error":"enrollment_revoked","fingerprint":fingerprint}),
            ),
        ] {
            let mut request = axum::http::Request::builder()
                .uri("/api/v1/browser/pending")
                .body(Body::empty())
                .unwrap();
            *request.headers_mut() = header;
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected_status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                expected
            );
        }
        drop(router);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn multi_push_api_state(name: &str) -> (PathBuf, AppState, [HeaderMap; 2], String) {
        let (dir, state) = health_state(name, 0, 0);
        let tokens = [
            "first-browser-token-012345678901234567890",
            "second-browser-token-012345678901234567890",
        ];
        let mut devices = [test_device(), test_device()];
        let second_credential = vec![2; 16];
        devices[1].credential_id = oshioki_protocol::encode_base64url(&second_credential);
        devices[1].fingerprint = oshioki_protocol::device_fingerprint(
            &second_credential,
            &oshioki_protocol::decode_base64url(&devices[1].credential_public_key).unwrap(),
            &oshioki_protocol::decode_base64url(&devices[1].box_public_key).unwrap(),
        );
        for (device, token) in devices.iter_mut().zip(tokens) {
            device.api_token_hash =
                oshioki_protocol::encode_base64url(&sha2::Sha256::digest(token.as_bytes()));
            state.store.put_device(device).unwrap();
        }
        let headers = tokens.map(|token| {
            let mut h = HeaderMap::new();
            h.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
            );
            h
        });
        (dir, state, headers, devices[0].fingerprint.clone())
    }

    fn multi_push_input(
        material: &db::PushItem,
        installation_token: Option<&str>,
    ) -> PushSubscriptionRequest {
        serde_json::from_value::<PushSubscriptionRequest>(json!({
            "version":1,"endpoint":material.endpoint,"expiration_time":null,
            "installation_token":installation_token,
            "keys":{"p256dh":oshioki_protocol::encode_base64url(&material.p256dh),"auth":oshioki_protocol::encode_base64url(&material.auth)}
        })).unwrap()
    }

    #[tokio::test]
    async fn push_api_advertises_and_enforces_multi_enrollment_capability() {
        let (dir, state, headers, first_fingerprint) = multi_push_api_state("push-api-multi");
        let capability = oshioki_protocol::encode_base64url(&[42; 32]);
        let material = test_push_item();
        let input = |capability: Option<&str>| multi_push_input(&material, capability);
        let Json(config) = push_config(State(state.clone())).await;
        assert_eq!(config["multi_enrollment"], true);
        let Json(first) = register_push_subscription(
            State(state.clone()),
            headers[0].clone(),
            Json(input(Some(&capability))),
        )
        .await
        .unwrap();
        assert_eq!(
            register_push_subscription(State(state.clone()), headers[1].clone(), Json(input(None)))
                .await
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            register_push_subscription(
                State(state.clone()),
                headers[0].clone(),
                Json(input(Some(&oshioki_protocol::encode_base64url(&[43; 32]))))
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::CONFLICT
        );
        let Json(second) = register_push_subscription(
            State(state.clone()),
            headers[1].clone(),
            Json(input(Some(&capability))),
        )
        .await
        .unwrap();
        assert_ne!(first.subscription_id, second.subscription_id);
        let Json(retry) = register_push_subscription(
            State(state.clone()),
            headers[1].clone(),
            Json(input(Some(&capability))),
        )
        .await
        .unwrap();
        assert_eq!(retry.subscription_id, second.subscription_id);
        assert_eq!(
            delete_push_subscription(
                State(state.clone()),
                Path(first.subscription_id.clone()),
                headers[1].clone()
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            delete_push_subscription(
                State(state.clone()),
                Path(first.subscription_id),
                headers[0].clone()
            )
            .await
            .unwrap(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            push_status(State(state.clone()), headers[1].clone())
                .await
                .unwrap()
                .0
                .count,
            1
        );
        state
            .store
            .set_device_active(&first_fingerprint, false)
            .unwrap();
        assert_eq!(
            register_push_subscription(
                State(state.clone()),
                headers[0].clone(),
                Json(input(Some(&capability)))
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::UNAUTHORIZED
        );
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn push_api_rejects_noncanonical_installation_tokens() {
        let (dir, state, headers, _) = multi_push_api_state("push-api-malformed");
        let material = test_push_item();
        let input = |token: Option<&str>| multi_push_input(&material, token);
        for malformed in ["bad".to_string(), format!("{}B", "A".repeat(42))] {
            assert_eq!(
                register_push_subscription(
                    State(state.clone()),
                    headers[0].clone(),
                    Json(input(Some(&malformed)))
                )
                .await
                .unwrap_err()
                .0,
                StatusCode::BAD_REQUEST
            );
        }
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn push_handlers_reject_unknown_bearers_and_unbounded_keys() {
        let (dir, state) = health_state("push-api-rejections", 0, 0);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static(
                "Bearer 012345678901234567890123456789012345678901234567890123456789",
            ),
        );
        assert_eq!(
            push_status(State(state.clone()), headers.clone())
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        let oversized_key = PushSubscriptionRequest {
            installation_token: None,
            version: 1,
            endpoint: "https://push.example.test/send".into(),
            expiration_time: None,
            keys: PushSubscriptionKeys {
                p256dh: "x".repeat(MAX_PUSH_P256DH_B64 + 1),
                auth: "y".into(),
            },
        };
        assert_eq!(
            register_push_subscription(State(state.clone()), headers.clone(), Json(oversized_key))
                .await
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            delete_push_subscription(State(state), Path("ps_missing".into()), headers)
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn push_subscription_route_returns_413_before_json_decode() {
        let (dir, state) = health_state("push-api-body-limit", 0, 0);
        let app = Router::new()
            .route(
                "/api/v1/push/subscriptions",
                post(register_push_subscription).layer(DefaultBodyLimit::max(MAX_PUSH_HTTP_BODY)),
            )
            .with_state(state);
        let body = serde_json::to_vec(&json!({
            "version": 1,
            "endpoint": "https://push.example.test/send",
            "expiration_time": null,
            "keys": {"p256dh": "x".repeat(MAX_PUSH_HTTP_BODY), "auth": "y"}
        }))
        .unwrap();
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/push/subscriptions")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn vapid_key_persists_across_config_loads() {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-vapid-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let state_path = dir.join("server").join("state.sqlite3");
        let first = load_vapid_config(&state_path, "https://sudo.test").unwrap();
        let second = load_vapid_config(&state_path, "https://sudo.test").unwrap();
        assert_eq!(first.public_key, second.public_key);
        assert_eq!(first.private_key, second.private_key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.join("server/vapid-private.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn vapid_initialization_is_noreplace_under_concurrency_and_ignores_stale_temp() {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-vapid-race-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let state_path = dir.join("server").join("state.sqlite3");
        std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        let stale_temp = state_path
            .parent()
            .unwrap()
            .join(format!("vapid-private.pem.tmp-{}", std::process::id()));
        std::fs::write(&stale_temp, b"stale initializer artifact").unwrap();

        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let path = state_path.clone();
                    scope.spawn(move || load_vapid_config(&path, "https://sudo.test"))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap().unwrap().public_key)
                .collect::<Vec<_>>()
        });
        assert_eq!(results.len(), 8);
        assert!(results.iter().all(|key| key == &results[0]));
        assert!(stale_temp.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn push_ttl_never_outlives_the_request_or_provider_cap() {
        assert_eq!(push_ttl(25, 20), Some(5));
        assert_eq!(push_ttl(20, 20), None);
        assert_eq!(push_ttl(20, 21), None);
        assert_eq!(push_ttl(20 + PUSH_PROVIDER_TTL_CAP_SECS + 1, 20), Some(300));
    }

    #[test]
    fn push_builder_emits_encrypted_payload_vapid_crypto_headers_and_ttl() {
        let vapid = test_vapid();
        let message = build_push_request(&vapid, &test_push_item(), 7).unwrap();
        assert!(!message.body.is_empty());
        assert!(
            message
                .headers
                .iter()
                .any(|(key, value)| { key.eq_ignore_ascii_case("ttl") && value == b"7" })
        );
        assert!(message.headers.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("content-encoding") && value == b"aes128gcm"
        }));
        let authorization = message
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| std::str::from_utf8(value).unwrap())
            .unwrap();
        assert!(message.headers.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("authorization")
                && value.starts_with(b"vapid t=")
                && value.windows(2).any(|part| part == b"k=")
        }));
        let token = authorization
            .strip_prefix("vapid t=")
            .and_then(|value| value.split_once(", k=").map(|(token, _)| token))
            .unwrap();
        let signing_key =
            p256::ecdsa::SigningKey::from_slice(vapid.private_key.as_slice()).unwrap();
        let claims =
            crypto_compat_tests::verified_claims(token, signing_key.verifying_key()).unwrap();
        assert_eq!(claims.aud, "https://push.example.test");
        assert_eq!(claims.sub, vapid.subject);
        assert!(claims.exp > 0);
        assert!(message.headers.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("content-type") && value == b"application/octet-stream"
        }));
        assert!(message.headers.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("content-length") && !value.is_empty()
        }));
    }

    #[test]
    fn provider_statuses_map_to_delivery_lifecycle() {
        assert_eq!(
            classify_provider_response(StatusCode::CREATED, &[]),
            PushDeliveryResult::Sent
        );
        assert_eq!(
            classify_provider_response(StatusCode::NOT_FOUND, &[]),
            PushDeliveryResult::Gone
        );
        assert_eq!(
            classify_provider_response(StatusCode::GONE, &[]),
            PushDeliveryResult::Gone
        );
        assert_eq!(
            classify_provider_response(StatusCode::TOO_MANY_REQUESTS, &[]),
            PushDeliveryResult::Retry
        );
        assert_eq!(
            classify_provider_response(StatusCode::BAD_GATEWAY, &[]),
            PushDeliveryResult::Retry
        );
        assert_eq!(
            classify_provider_response(StatusCode::BAD_REQUEST, &[]),
            PushDeliveryResult::Abandon
        );
    }

    #[test]
    fn provider_status_remains_authoritative_with_oversized_diagnostic_data() {
        let diagnostic = vec![b'x'; 4 * 1024 * 1024];
        assert_eq!(
            classify_provider_response(StatusCode::CREATED, &diagnostic),
            PushDeliveryResult::Sent
        );
        assert_eq!(
            classify_provider_response(StatusCode::NOT_FOUND, &diagnostic),
            PushDeliveryResult::Gone
        );
        assert_eq!(
            classify_provider_response(StatusCode::GONE, &diagnostic),
            PushDeliveryResult::Gone
        );
    }

    #[test]
    fn endpoint_audience_uses_canonical_https_origin() {
        assert_eq!(
            endpoint_audience("https://push.example.test/send").unwrap(),
            "https://push.example.test"
        );
        assert_eq!(
            endpoint_audience("https://push.example.test:8443/send").unwrap(),
            "https://push.example.test:8443"
        );
        assert_eq!(
            endpoint_audience("https://[2001:db8::1]/send").unwrap(),
            "https://[2001:db8::1]"
        );
        assert!(endpoint_audience("http://push.example.test/send").is_err());
    }

    async fn status(root: &std::path::Path, path: &str, permits: &Arc<Semaphore>) -> StatusCode {
        match dist_response(root, path, permits).await {
            Ok(response) => response.status(),
            Err(error) => error.0,
        }
    }

    /// Traversal shapes never reach the filesystem as themselves: empty,
    /// dot, and dot-dot components are rejected before canonicalization,
    /// and anything escaping the root is rejected after it.
    #[tokio::test]
    async fn traversal_attempts_are_not_found() {
        let dir = dist_root("traversal");
        std::fs::write(dir.join("manifest.json"), b"{}").unwrap();
        let permits = permits();
        for path in [
            "",
            ".",
            "..",
            "../manifest.json",
            "a/../../manifest.json",
            "a//manifest.json",
            "a/./manifest.json",
            "/manifest.json",
        ] {
            assert_eq!(
                status(&dir, path, &permits).await,
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Missing files and directories are 404 without a body read.
    #[tokio::test]
    async fn missing_and_directories_are_not_found() {
        let dir = dist_root("missing");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let permits = permits();
        assert_eq!(
            status(&dir, "nope.tar.gz", &permits).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(status(&dir, "sub", &permits).await, StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A symlink is resolved before the root check: pointing outside stays
    /// outside, pointing inside serves the target's bytes.
    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_resolve_before_the_root_check() {
        let dir = dist_root("symlink");
        let outside = dist_root("symlink-outside");
        std::fs::write(outside.join("secret"), b"secret").unwrap();
        std::fs::write(dir.join("real.tar.gz"), b"real").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), dir.join("evil")).unwrap();
        std::os::unix::fs::symlink(dir.join("real.tar.gz"), dir.join("alias.tar.gz")).unwrap();
        let permits = permits();
        assert_eq!(status(&dir, "evil", &permits).await, StatusCode::NOT_FOUND);
        let response = dist_response(&dir, "alias.tar.gz", &permits).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"real");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// The size cap is enforced from metadata before a byte is read (sparse
    /// files, so the over-limit case costs no I/O), and a file exactly at
    /// the cap serves with its length announced.
    #[tokio::test]
    async fn artifacts_over_the_cap_are_rejected() {
        let dir = dist_root("oversize");
        let big = std::fs::File::create(dir.join("big.tar.gz")).unwrap();
        big.set_len(MAX_ARTIFACT_BYTES + 1).unwrap();
        let exact = std::fs::File::create(dir.join("exact.tar.gz")).unwrap();
        exact.set_len(MAX_ARTIFACT_BYTES).unwrap();
        let permits = permits();
        assert_eq!(
            status(&dir, "big.tar.gz", &permits).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let response = dist_response(&dir, "exact.tar.gz", &permits).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            &HeaderValue::from(MAX_ARTIFACT_BYTES)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Small files stream their exact bytes with the content type the
    /// extension implies and an explicit length.
    #[tokio::test]
    async fn small_files_stream_verbatim() {
        let dir = dist_root("small");
        std::fs::write(dir.join("manifest.json"), br#"{"v":1}"#).unwrap();
        std::fs::write(dir.join("agent.tar.gz"), b"\x1f\x8bBinary").unwrap();
        let permits = permits();
        let json = dist_response(&dir, "manifest.json", &permits)
            .await
            .unwrap();
        assert_eq!(json.status(), StatusCode::OK);
        assert_eq!(
            json.headers().get(header::CONTENT_TYPE).unwrap(),
            &HeaderValue::from_static("application/json")
        );
        let body = axum::body::to_bytes(json.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), br#"{"v":1}"#);
        let tar = dist_response(&dir, "agent.tar.gz", &permits).await.unwrap();
        assert_eq!(
            tar.headers().get(header::CONTENT_TYPE).unwrap(),
            &HeaderValue::from_static("application/octet-stream")
        );
        assert_eq!(
            tar.headers().get(header::CONTENT_LENGTH).unwrap(),
            &HeaderValue::from_static("8")
        );
        let body = axum::body::to_bytes(tar.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"\x1f\x8bBinary");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Many simultaneous downloads all complete: over-limit requests shed
    /// with 503 and retry, so this also proves permits are released rather
    /// than leaked — a leak would stall here past the timeout instead.
    #[tokio::test]
    async fn concurrent_downloads_all_complete() {
        let dir = dist_root("concurrent");
        std::fs::write(dir.join("agent.tar.gz"), b"payload").unwrap();
        let dir = Arc::new(dir);
        let permits = permits();
        let downloads = (0..4 * MAX_CONCURRENT_ARTIFACTS).map(|_| {
            let dir = Arc::clone(&dir);
            let permits = Arc::clone(&permits);
            tokio::spawn(async move {
                for _ in 0..1000 {
                    match dist_response(&dir, "agent.tar.gz", &permits).await {
                        Ok(response) => {
                            assert_eq!(response.status(), StatusCode::OK);
                            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                                .await
                                .unwrap();
                            assert_eq!(body.as_ref(), b"payload");
                            return;
                        }
                        Err(error) => {
                            assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
                            tokio::task::yield_now().await;
                        }
                    }
                }
                panic!("a download never won a permit");
            })
        });
        let outstanding: Vec<_> = downloads.collect();
        tokio::time::timeout(Duration::from_secs(30), async {
            for download in outstanding {
                download.await.unwrap();
            }
        })
        .await
        .expect("downloads stalled: permits leak");
        let _ = std::fs::remove_dir_all(dir.as_ref());
    }

    /// Past the concurrency limit the handler sheds load with 503 instead
    /// of queueing unbounded work, and recovers when a slot frees.
    #[tokio::test]
    async fn downloads_past_the_limit_get_503() {
        let dir = dist_root("limit");
        std::fs::write(dir.join("agent.tar.gz"), b"payload").unwrap();
        let permits = permits();
        let held: Vec<_> = (0..MAX_CONCURRENT_ARTIFACTS)
            .map(|_| permits.clone().try_acquire_owned().unwrap())
            .collect();
        assert_eq!(
            status(&dir, "agent.tar.gz", &permits).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(held);
        assert_eq!(status(&dir, "agent.tar.gz", &permits).await, StatusCode::OK);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The verdict worker publishes every outbox row through the transport
    /// and marks it sent, so the publish ordering survives the seam: a
    /// duplicate publish in the recording would mean commit-before-ack
    /// flipped.
    #[tokio::test]
    async fn mock_transport_drives_verdict_worker() {
        let dir =
            std::env::temp_dir().join(format!("oshioki-server-verdict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.sqlite3")).unwrap());
        store.ready().unwrap();
        let device = test_device();
        store.put_device(&device).unwrap();
        let request_now = now();
        let envelope = RequestEnvelopeV1 {
            version: 1,
            request_id: "req-1".into(),
            host: "nas".into(),
            user: "eric".into(),
            issued_at: request_now,
            expires_at: request_now + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: device.fingerprint.clone(),
                ephemeral_pub: oshioki_protocol::v1::encode_base64url(&[4; 32]),
                nonce: oshioki_protocol::v1::encode_base64url(&[5; 12]),
                ciphertext: oshioki_protocol::v1::encode_base64url(&[6; 32]),
            }],
        };
        let raw = serde_json::to_vec(&envelope).unwrap();
        store.ingest_request(&raw, &envelope, now()).unwrap();
        let decision = DecisionV1::Deny(DenyV1 {
            version: 1,
            request_id: "req-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        });
        store
            .queue_decision("req-1", &device.fingerprint, &decision, None, now())
            .unwrap();
        let transport = oshioki_transport::MockTransport::new();
        let state = AppState {
            store: Arc::clone(&store),
            transport: Arc::new(transport.clone()),
            dist_root: Arc::new(PathBuf::from("/nonexistent")),
            artifact_permits: Arc::new(Semaphore::new(1)),
            consumer_last_ok: Arc::new(AtomicI64::new(0)),
            outbox_last_ok: Arc::new(AtomicI64::new(0)),
            push_worker_last_ok: Arc::new(AtomicI64::new(0)),
            origin: Arc::new("https://sudo.test".into()),
            rp_id: Arc::new("sudo.test".into()),
            ntfy_url: None,
            vapid: Arc::new(test_vapid()),
        };
        let worker = tokio::spawn(verdict_worker(state));
        let store_check = Arc::clone(&store);
        let transport_check = transport.clone();
        tokio::time::timeout(Duration::from_secs(2), async move {
            loop {
                if !transport_check.published().is_empty()
                    && store_check
                        .pending_verdicts(32)
                        .is_ok_and(|items| items.is_empty())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("verdict worker never drained the outbox");
        worker.abort();
        let published = transport.published();
        assert_eq!(
            published.len(),
            2,
            "duplicate publish means commit-before-ack flipped"
        );
        assert_eq!(published[0].0, "oshioki.delivery.req-1");
        let delivery: oshioki_protocol::DeliveryV1 =
            serde_json::from_slice(&published[0].1).unwrap();
        delivery.validate("req-1").unwrap();
        assert_eq!(published[1].0, "oshioki.verdict.req-1");
        assert_eq!(published[1].1, serde_json::to_vec(&decision).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #59 through the worker: after an outage the outbox holds a receipt
    /// for a request whose deadline has passed and one for a request still
    /// live. The live receipt goes out; the dead one is never published and
    /// never delays it.
    #[tokio::test]
    async fn the_verdict_worker_drops_receipts_past_their_deadline() {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-server-stale-delivery-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.sqlite3")).unwrap());
        store.ready().unwrap();
        let device = test_device();
        store.put_device(&device).unwrap();
        let sealed = vec![SealedDeviceBodyV1 {
            device_fingerprint: device.fingerprint.clone(),
            ephemeral_pub: oshioki_protocol::v1::encode_base64url(&[4; 32]),
            nonce: oshioki_protocol::v1::encode_base64url(&[5; 12]),
            ciphertext: oshioki_protocol::v1::encode_base64url(&[6; 32]),
        }];
        // Ingested against a clock long past: the request, and so its
        // receipt, died while the transport was unreachable.
        let expired = RequestEnvelopeV1 {
            version: 1,
            request_id: "req-stale".into(),
            host: "nas".into(),
            user: "eric".into(),
            issued_at: 1_000,
            expires_at: 1_000 + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS,
            sealed: sealed.clone(),
        };
        store
            .ingest_request(&serde_json::to_vec(&expired).unwrap(), &expired, 1_000)
            .unwrap();
        let live = RequestEnvelopeV1 {
            version: 1,
            request_id: "req-live".into(),
            host: "nas".into(),
            user: "eric".into(),
            issued_at: now(),
            expires_at: now() + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS,
            sealed,
        };
        store
            .ingest_request(&serde_json::to_vec(&live).unwrap(), &live, now())
            .unwrap();

        let transport = oshioki_transport::MockTransport::new();
        let state = AppState {
            store: Arc::clone(&store),
            transport: Arc::new(transport.clone()),
            dist_root: Arc::new(PathBuf::from("/nonexistent")),
            artifact_permits: Arc::new(Semaphore::new(1)),
            consumer_last_ok: Arc::new(AtomicI64::new(0)),
            outbox_last_ok: Arc::new(AtomicI64::new(0)),
            push_worker_last_ok: Arc::new(AtomicI64::new(0)),
            origin: Arc::new("https://sudo.test".into()),
            rp_id: Arc::new("sudo.test".into()),
            ntfy_url: None,
            vapid: Arc::new(test_vapid()),
        };
        let worker = tokio::spawn(verdict_worker(state));
        let store_check = Arc::clone(&store);
        let transport_check = transport.clone();
        tokio::time::timeout(Duration::from_secs(2), async move {
            loop {
                if store_check
                    .pending_verdicts(32)
                    .is_ok_and(|items| items.is_empty())
                    && !transport_check.published().is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("verdict worker never drained the outbox");
        worker.abort();
        let published = transport.published();
        assert_eq!(
            published
                .iter()
                .map(|(subject, _)| subject.as_str())
                .collect::<Vec<_>>(),
            vec!["oshioki.delivery.req-live"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A revocation delivery deactivates the device and confirms on the
    /// subject verbatim: the store transition comes first, then exactly one
    /// confirmation on `oshioki.device.revoked.<fingerprint>`.
    #[tokio::test]
    async fn mock_transport_drives_revocation() {
        let dir =
            std::env::temp_dir().join(format!("oshioki-server-revoke-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("state.sqlite3")).unwrap();
        store.ready().unwrap();
        let device = test_device();
        store.put_device(&device).unwrap();
        let transport = oshioki_transport::MockTransport::new();
        let state = AppState {
            store: Arc::new(store),
            transport: Arc::new(transport.clone()),
            dist_root: Arc::new(PathBuf::from("/nonexistent")),
            artifact_permits: Arc::new(Semaphore::new(1)),
            consumer_last_ok: Arc::new(AtomicI64::new(0)),
            outbox_last_ok: Arc::new(AtomicI64::new(0)),
            push_worker_last_ok: Arc::new(AtomicI64::new(0)),
            origin: Arc::new("https://sudo.test".into()),
            rp_id: Arc::new("sudo.test".into()),
            ntfy_url: None,
            vapid: Arc::new(test_vapid()),
        };
        handle_revocation(
            &state,
            format!("oshioki.device.revoke.{}", device.fingerprint),
            &[],
        )
        .await
        .unwrap();
        assert!(
            state
                .store
                .active_device(&device.fingerprint)
                .unwrap()
                .is_none()
        );
        let last = transport
            .published()
            .last()
            .map(|(subject, _)| subject.clone());
        assert_eq!(
            last,
            Some(format!("oshioki.device.revoked.{}", device.fingerprint))
        );
        // Old hooks must also finish local cleanup when the server record
        // belongs to a different host. No secret is echoed in the receipt.
        state.store.put_device(&device).unwrap();
        let owner = oshioki_protocol::OwnerSecret([4; 32]);
        rusqlite::Connection::open(dir.join("state.sqlite3"))
            .unwrap()
            .execute(
                "INSERT INTO device_owners VALUES (?1,?2)",
                rusqlite::params![device.fingerprint, owner_hash(&owner)],
            )
            .unwrap();
        let payload = |owner_secret| {
            serde_json::to_vec(&oshioki_protocol::RevocationV1 { owner_secret }).unwrap()
        };
        for (body, active) in [
            (vec![], true),
            (payload(oshioki_protocol::OwnerSecret([5; 32])), true),
            (payload(owner), false),
        ] {
            let count = transport.published().len();
            handle_revocation(
                &state,
                format!("oshioki.device.revoke.{}", device.fingerprint),
                &body,
            )
            .await
            .unwrap();
            assert_eq!(
                state
                    .store
                    .active_device(&device.fingerprint)
                    .unwrap()
                    .is_some(),
                active
            );
            assert_eq!(
                &transport.published()[count..],
                &[(
                    format!("oshioki.device.revoked.{}", device.fingerprint),
                    vec![]
                )]
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The request consumer double-acks identifiable requests and term-
    /// rejects oversized, malformed, or conflicting envelopes through the
    /// transport seam, preserving the store contract: the request row lands
    /// before the ack.
    #[tokio::test]
    async fn mock_transport_drives_request_consumer() {
        async fn wait_for(rx: &std::sync::mpsc::Receiver<()>, what: &str) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if rx.try_recv().is_ok() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{what} never fired"));
        }
        let dir =
            std::env::temp_dir().join(format!("oshioki-server-consume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.sqlite3")).unwrap());
        store.ready().unwrap();
        let device = test_device();
        store.put_device(&device).unwrap();
        let request_now = now();
        let valid_envelope = RequestEnvelopeV1 {
            version: 1,
            request_id: "req-consume".into(),
            host: "nas".into(),
            user: "eric".into(),
            issued_at: request_now,
            expires_at: request_now + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: device.fingerprint.clone(),
                ephemeral_pub: oshioki_protocol::v1::encode_base64url(&[4; 32]),
                nonce: oshioki_protocol::v1::encode_base64url(&[5; 12]),
                ciphertext: oshioki_protocol::v1::encode_base64url(&[6; 32]),
            }],
        };
        let valid_raw = serde_json::to_vec(&valid_envelope).unwrap();
        // A conflicting reuse of the same request id with a different payload
        // must term the redelivery, never double-commit.
        let mut conflict = valid_envelope.clone();
        conflict.user = "zed".into();
        let conflict_raw = serde_json::to_vec(&conflict).unwrap();
        let (ack_tx, ack_rx) = std::sync::mpsc::channel::<()>();
        let (term_tx, term_rx) = std::sync::mpsc::channel::<()>();
        let transport = oshioki_transport::MockTransport::new();
        // Oversized envelopes are terminated on length alone, before any
        // parse: a redelivery would only cost the same bytes again.
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.request.nas".into(),
            payload: vec![b'x'; oshioki_protocol::v1::MAX_ENVELOPE_BYTES + 1],
            on_term: Some(term_tx.clone()),
            on_ack: None,
        });
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.request.nas".into(),
            payload: b"not json".to_vec(),
            on_term: Some(term_tx.clone()),
            on_ack: None,
        });
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.request.nas".into(),
            payload: valid_raw.clone(),
            on_term: None,
            on_ack: Some(ack_tx),
        });
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.request.nas".into(),
            payload: conflict_raw,
            on_term: Some(term_tx),
            on_ack: None,
        });
        let state = AppState {
            store: Arc::clone(&store),
            transport: Arc::new(transport),
            dist_root: Arc::new(PathBuf::from("/nonexistent")),
            artifact_permits: Arc::new(Semaphore::new(1)),
            consumer_last_ok: Arc::new(AtomicI64::new(0)),
            outbox_last_ok: Arc::new(AtomicI64::new(0)),
            push_worker_last_ok: Arc::new(AtomicI64::new(0)),
            origin: Arc::new("https://sudo.test".into()),
            rp_id: Arc::new("sudo.test".into()),
            ntfy_url: None,
            vapid: Arc::new(test_vapid()),
        };
        let worker = tokio::spawn(request_consumer(state));
        // Oversized → term; malformed → term; valid → ack; conflict → term.
        // Poll without blocking so the single-threaded runtime keeps driving
        // the worker.
        wait_for(&term_rx, "oversized envelope term").await;
        wait_for(&term_rx, "malformed envelope term").await;
        wait_for(&ack_rx, "valid request ack").await;
        wait_for(&term_rx, "conflicting request term").await;
        worker.abort();
        // The valid request committed before the ack: the row is pending.
        assert!(
            store
                .request_lifecycle("req-consume", now())
                .unwrap()
                .is_some()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn auth_test_state(
        name: &str,
    ) -> (PathBuf, AppState, oshioki_transport::MockTransport, String) {
        let dir =
            std::env::temp_dir().join(format!("oshioki-server-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.sqlite3")).unwrap());
        store.ready().unwrap();
        let token = "browser-token-012345678901234567890".to_owned();
        let mut device = test_device();
        device.api_token_hash =
            oshioki_protocol::encode_base64url(&sha2::Sha256::digest(token.as_bytes()));
        store.put_device(&device).unwrap();
        let transport = oshioki_transport::MockTransport::new();
        let state = AppState {
            store,
            transport: Arc::new(transport.clone()),
            dist_root: Arc::new(PathBuf::from("/nonexistent")),
            artifact_permits: Arc::new(Semaphore::new(1)),
            consumer_last_ok: Arc::new(AtomicI64::new(0)),
            outbox_last_ok: Arc::new(AtomicI64::new(0)),
            push_worker_last_ok: Arc::new(AtomicI64::new(0)),
            origin: Arc::new("https://sudo.test".into()),
            rp_id: Arc::new("sudo.test".into()),
            ntfy_url: None,
            vapid: Arc::new(test_vapid()),
        };
        (dir, state, transport, token)
    }

    pub(crate) fn auth_envelope(id: &str, fingerprint: &str) -> AuthEnvelopeV1 {
        let issued_at = now() - 1;
        AuthEnvelopeV1 {
            message_type: AUTH_ENVELOPE_TYPE.into(),
            version: oshioki_protocol::AUTH_WIRE_VERSION,
            request_id: id.into(),
            host: "nas".into(),
            issued_at,
            expires_at: issued_at + 75,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: fingerprint.to_owned(),
                ephemeral_pub: oshioki_protocol::encode_base64url(&[4; 32]),
                nonce: oshioki_protocol::encode_base64url(&[5; 12]),
                ciphertext: oshioki_protocol::encode_base64url(&[6; 32]),
            }],
        }
    }

    pub(crate) fn command_envelope(id: &str, fingerprint: &str) -> RequestEnvelopeV1 {
        let issued_at = now() - 1;
        RequestEnvelopeV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: id.into(),
            host: "nas".into(),
            user: "eric".into(),
            issued_at,
            expires_at: issued_at + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS - 1,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: fingerprint.to_owned(),
                ephemeral_pub: oshioki_protocol::encode_base64url(&[4; 32]),
                nonce: oshioki_protocol::encode_base64url(&[5; 12]),
                ciphertext: oshioki_protocol::encode_base64url(&[6; 32]),
            }],
        }
    }

    fn tool_envelope(id: &str, fingerprint: &str) -> ToolApprovalEnvelopeV1 {
        let issued_at = now() - 1;
        ToolApprovalEnvelopeV1 {
            message_type: TOOL_ENVELOPE_TYPE.into(),
            version: oshioki_protocol::TOOL_WIRE_VERSION,
            request_id: id.into(),
            issued_at,
            expires_at: issued_at + 90,
            sealed: vec![ToolSealedBodyV1 {
                device_fingerprint: fingerprint.to_owned(),
                ephemeral_pub: oshioki_protocol::encode_base64url(&[4; 32]),
                nonce: oshioki_protocol::encode_base64url(&[5; 12]),
                ciphertext: oshioki_protocol::encode_base64url(&[6; 32]),
            }],
        }
    }

    fn tool_request(id: &str) -> (Vec<u8>, ToolApprovalRequestV1) {
        let request_now = now();
        let tool_input = json!({"command":"printf safe","description":"Print a short string"});
        let native_event_json = serde_json::to_string(&json!({
            "hook_event_name":"PermissionRequest",
            "tool_name":"Bash",
            "tool_input":tool_input.clone(),
            "cwd":"/tmp/project",
            "session_id":"session-1",
            "turn_id":"turn-1",
        }))
        .unwrap();
        let request = ToolApprovalRequestV1 {
            message_type: oshioki_protocol::TOOL_REQUEST_TYPE.into(),
            version: oshioki_protocol::TOOL_WIRE_VERSION,
            request_id: id.into(),
            nonce: oshioki_protocol::encode_base64url(&[6; 16]),
            harness: oshioki_protocol::ToolHarnessV1::Codex,
            event: "PermissionRequest".into(),
            tool_name: "Bash".into(),
            tool_input,
            cwd: "/tmp/project".into(),
            native_event_json,
            context: oshioki_protocol::ToolContextV1 {
                session_id: Some("session-1".into()),
                turn_id: Some("turn-1".into()),
                ..Default::default()
            },
            description: None,
            issued_at: request_now - 1,
            expires_at: request_now + 89,
        };
        let raw = serde_json::to_vec(&request).unwrap();
        (raw, request)
    }

    fn seed_parallel_tool_and_command(
        state: &AppState,
        id: &str,
        device: &oshioki_protocol::DevicePublicRecordV1,
    ) -> ToolApprovalEnvelopeV1 {
        let command = command_envelope(id, &device.fingerprint);
        let command_raw = serde_json::to_vec(&command).unwrap();
        assert_eq!(
            state
                .store
                .ingest_request(&command_raw, &command, now())
                .unwrap(),
            InsertResult::Inserted
        );
        let envelope = tool_envelope(id, &device.fingerprint);
        let envelope_raw = serde_json::to_vec(&envelope).unwrap();
        assert_eq!(
            state
                .store
                .ingest_tool_request(&envelope_raw, &envelope, now())
                .unwrap(),
            InsertResult::Inserted
        );
        envelope
    }

    fn signed_tool_decision(
        request: &ToolApprovalRequestV1,
        raw: &[u8],
        device: &oshioki_protocol::DevicePublicRecordV1,
        action: oshioki_protocol::ToolDecisionActionV1,
    ) -> ToolApprovalDecisionV1 {
        use p256::ecdsa::{SigningKey, signature::Signer as _};
        let signing = SigningKey::from_slice(&[2; 32]).unwrap();
        let challenge = oshioki_protocol::tool_approval_challenge(action, raw);
        let client_data = serde_json::to_vec(&json!({
            "type":"webauthn.get",
            "challenge":oshioki_protocol::v1::encode_base64url(&challenge),
            "origin":"https://sudo.test",
            "crossOrigin":false,
        }))
        .unwrap();
        let mut authenticator_data = sha2::Sha256::digest(b"sudo.test").to_vec();
        authenticator_data.extend_from_slice(&[0x05, 0, 0, 0, 1]);
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&sha2::Sha256::digest(&client_data));
        let signature: p256::ecdsa::Signature = signing.sign(&signed);
        let assertion = oshioki_protocol::ToolApprovalWebauthnV1 {
            version: oshioki_protocol::TOOL_WIRE_VERSION,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            credential_id: device.credential_id.clone(),
            authenticator_data: oshioki_protocol::v1::encode_base64url(&authenticator_data),
            client_data_json: oshioki_protocol::v1::encode_base64url(&client_data),
            signature: oshioki_protocol::v1::encode_base64url(signature.to_der().as_bytes()),
        };
        match action {
            oshioki_protocol::ToolDecisionActionV1::Approve => {
                ToolApprovalDecisionV1::Approve(assertion)
            }
            oshioki_protocol::ToolDecisionActionV1::Deny => ToolApprovalDecisionV1::Deny(assertion),
        }
    }

    pub(crate) fn webauthn_assertion(id: &str, fingerprint: &str) -> AuthApproveWebauthnV1 {
        webauthn_assertion_for(id, fingerprint, "https://sudo.test", "sudo.test")
    }

    pub(crate) fn webauthn_assertion_for(
        id: &str,
        fingerprint: &str,
        origin: &str,
        rp_id: &str,
    ) -> AuthApproveWebauthnV1 {
        webauthn_assertion_with_count(id, fingerprint, origin, rp_id, 1)
    }

    fn webauthn_assertion_with_count(
        id: &str,
        fingerprint: &str,
        origin: &str,
        rp_id: &str,
        sign_count: u32,
    ) -> AuthApproveWebauthnV1 {
        use p256::ecdsa::{SigningKey, signature::Signer as _};
        let signing = SigningKey::from_slice(&[2; 32]).unwrap();
        let challenge = sha2::Sha256::digest(id.as_bytes());
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": oshioki_protocol::encode_base64url(&challenge),
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();
        let mut authenticator_data = sha2::Sha256::digest(rp_id.as_bytes()).to_vec();
        authenticator_data.push(0x05);
        authenticator_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&sha2::Sha256::digest(&client_data));
        let signature: p256::ecdsa::Signature = signing.sign(&signed);
        AuthApproveWebauthnV1 {
            version: oshioki_protocol::AUTH_WIRE_VERSION,
            request_id: id.into(),
            device_fingerprint: fingerprint.to_owned(),
            credential_id: oshioki_protocol::encode_base64url(&[1; 16]),
            authenticator_data: oshioki_protocol::encode_base64url(&authenticator_data),
            client_data_json: oshioki_protocol::encode_base64url(&client_data),
            signature: oshioki_protocol::encode_base64url(signature.to_der().as_bytes()),
        }
    }

    fn signed_command_approval_with_count(
        id: &str,
        fingerprint: &str,
        origin: &str,
        rp_id: &str,
        sign_count: u32,
    ) -> ApproveV1 {
        let assertion = webauthn_assertion_with_count(id, fingerprint, origin, rp_id, sign_count);
        ApproveV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: assertion.request_id,
            device_fingerprint: assertion.device_fingerprint,
            credential_id: assertion.credential_id,
            authenticator_data: assertion.authenticator_data,
            client_data_json: assertion.client_data_json,
            signature: assertion.signature,
        }
    }

    fn signed_uac_approval_with_count(
        id: &str,
        fingerprint: &str,
        origin: &str,
        rp_id: &str,
        sign_count: u32,
    ) -> UacApproveWebauthnV1 {
        let assertion = webauthn_assertion_with_count(id, fingerprint, origin, rp_id, sign_count);
        UacApproveWebauthnV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: assertion.request_id,
            device_fingerprint: assertion.device_fingerprint,
            credential_id: assertion.credential_id,
            authenticator_data: assertion.authenticator_data,
            client_data_json: assertion.client_data_json,
            signature: assertion.signature,
        }
    }

    fn auth_assertion_count(id: &str, fingerprint: &str, count: u32) -> AuthApproveWebauthnV1 {
        webauthn_assertion_with_count(id, fingerprint, "https://sudo.test", "sudo.test", count)
    }

    fn cmd_approval_count(id: &str, fingerprint: &str, count: u32) -> ApproveV1 {
        signed_command_approval_with_count(id, fingerprint, "https://sudo.test", "sudo.test", count)
    }

    fn uac_approval_count(id: &str, fingerprint: &str, count: u32) -> UacApproveWebauthnV1 {
        signed_uac_approval_with_count(id, fingerprint, "https://sudo.test", "sudo.test", count)
    }

    fn signed_command_approval(
        id: &str,
        fingerprint: &str,
        origin: &str,
        rp_id: &str,
    ) -> ApproveV1 {
        signed_command_approval_with_count(id, fingerprint, origin, rp_id, 1)
    }

    fn bearer(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers
    }

    /// One authentication, from the durable stream to the verdict the hook
    /// reads back: it is stored in its own lane, served to the browser
    /// profile that owns it, acknowledged, and answered with a `WebAuthn`
    /// assertion queued on the verdict subject for this request id.
    #[tokio::test]
    async fn an_authentication_runs_from_ingest_to_verdict() {
        let (dir, state, transport, token) = auth_test_state("auth-lane");
        let device = test_device();
        let envelope = auth_envelope("auth-request", &device.fingerprint);
        let raw = serde_json::to_vec(&envelope).unwrap();
        assert_eq!(
            state
                .store
                .ingest_auth_request(&raw, &envelope, now())
                .unwrap(),
            InsertResult::Inserted
        );
        // A redelivery of the same bytes changes nothing.
        assert_eq!(
            state
                .store
                .ingest_auth_request(&raw, &envelope, now())
                .unwrap(),
            InsertResult::Identical
        );

        let Json(served) = get_auth_request(
            State(state.clone()),
            Path("auth-request".into()),
            bearer(&token),
        )
        .await
        .unwrap();
        assert_eq!(served.sealed.device_fingerprint, device.fingerprint);
        assert_eq!(served.expires_at, envelope.expires_at);

        let ack = AliveV1::for_request("auth-request");
        assert_eq!(
            acknowledge_auth_request(
                State(state.clone()),
                Path("auth-request".into()),
                bearer(&token),
                Json(ack.clone()),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            transport.published(),
            vec![(
                "oshioki.ack.auth-request".to_owned(),
                serde_json::to_vec(&ack).unwrap()
            )]
        );

        let assertion = webauthn_assertion("auth-request", &device.fingerprint);
        assert_eq!(
            authenticate_webauthn(
                State(state.clone()),
                Path("auth-request".into()),
                bearer(&token),
                Json(assertion.clone()),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );
        let queued = state
            .store
            .pending_verdicts(8)
            .unwrap()
            .into_iter()
            .find(|item| item.subject == "oshioki.verdict.auth-request")
            .expect("the assertion was queued on this request's verdict subject");
        let decision: AuthDecisionV1 = serde_json::from_slice(&queued.payload).unwrap();
        assert_eq!(
            decision,
            AuthDecisionV1::AuthenticateWebauthn(assertion.clone())
        );

        let recorded = state
            .store
            .recorded_auth_verdict("auth-request")
            .unwrap()
            .expect("the assertion is readable back on its own lane");
        assert_eq!(recorded, queued.payload);
        // Lane isolation both ways: the command verdict route knows nothing
        // about this id, and the authentication route nothing about a
        // command one.
        assert!(
            state
                .store
                .recorded_verdict("auth-request")
                .unwrap()
                .is_none()
        );

        // The request is answered: a second, different assertion is refused.
        let mut replacement = assertion;
        replacement.signature = oshioki_protocol::encode_base64url(&[9; 70]);
        assert_eq!(
            authenticate_webauthn(
                State(state),
                Path("auth-request".into()),
                bearer(&token),
                Json(replacement),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::GONE
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tool_request_serving_and_ack_use_the_tool_lane() {
        let (dir, state, transport, token) = auth_test_state("tool-serving-ack");
        let device = test_device();
        let id = "tool-shared-lane";
        let envelope = seed_parallel_tool_and_command(&state, id, &device);
        let Json(served) = get_tool_request(State(state.clone()), Path(id.into()), bearer(&token))
            .await
            .unwrap();
        assert_eq!(served.sealed.device_fingerprint, device.fingerprint);
        assert_eq!(served.expires_at, envelope.expires_at);

        let acknowledgement = ToolAcknowledgementV1::for_request(id);
        assert_eq!(
            acknowledge_tool_request(
                State(state.clone()),
                Path(id.into()),
                bearer(&token),
                Json(acknowledgement.clone()),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            transport.published(),
            vec![(
                format!("oshioki.tool.ack.{id}"),
                serde_json::to_vec(&acknowledgement).unwrap(),
            )]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn tool_request_requires_a_signed_terminal_choice_and_stays_in_its_lane() {
        let (dir, state, _transport, token) = auth_test_state("tool-signed-decision");
        let device = test_device();
        let id = "tool-shared-lane";
        seed_parallel_tool_and_command(&state, id, &device);
        let (request_raw, request) = tool_request(id);
        let deny = signed_tool_decision(
            &request,
            &request_raw,
            &device,
            oshioki_protocol::ToolDecisionActionV1::Deny,
        );
        let mut invalid = deny.clone();
        match &mut invalid {
            ToolApprovalDecisionV1::Approve(value) | ToolApprovalDecisionV1::Deny(value) => {
                value.signature = oshioki_protocol::encode_base64url(&[9; 64]);
            }
        }
        let submission = || ToolDecisionSubmission {
            request_json: String::from_utf8(request_raw.clone()).unwrap(),
            decision: invalid.clone(),
        };
        assert_eq!(
            submit_tool_decision(
                State(state.clone()),
                Path(id.into()),
                bearer(&token),
                Json(submission()),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::CONFLICT
        );

        assert_eq!(
            submit_tool_decision(
                State(state.clone()),
                Path(id.into()),
                bearer(&token),
                Json(ToolDecisionSubmission {
                    request_json: String::from_utf8(request_raw.clone()).unwrap(),
                    decision: deny.clone(),
                }),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );
        let queued = state
            .store
            .pending_verdicts(8)
            .unwrap()
            .into_iter()
            .find(|item| item.subject == format!("oshioki.tool.verdict.{id}"))
            .expect("signed tool denial is queued on its own subject");
        assert_eq!(
            serde_json::from_slice::<ToolApprovalDecisionV1>(&queued.payload).unwrap(),
            deny
        );
        assert!(state.store.recorded_verdict(id).unwrap().is_none());
        assert_eq!(
            state.store.request_lifecycle(id, now()).unwrap(),
            Some(RequestLifecycle::Pending),
            "tool decision must not consume the command lane's same-ID request"
        );

        let allow = signed_tool_decision(
            &request,
            &request_raw,
            &device,
            oshioki_protocol::ToolDecisionActionV1::Approve,
        );
        assert_eq!(
            submit_tool_decision(
                State(state),
                Path(id.into()),
                bearer(&token),
                Json(ToolDecisionSubmission {
                    request_json: String::from_utf8(request_raw).unwrap(),
                    decision: allow,
                }),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::GONE,
            "the first verified terminal decision wins"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The durable consumer checks both subject and envelope type: command
    /// and authentication envelopes store and Ack only in their own lanes.
    #[tokio::test]
    async fn the_consumer_stores_each_envelope_in_its_own_lane() {
        async fn wait_for(rx: &std::sync::mpsc::Receiver<()>, what: &str) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if rx.try_recv().is_ok() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{what} never fired"));
        }
        let dir = std::env::temp_dir().join(format!(
            "oshioki-server-consumer-lanes-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.sqlite3")).unwrap());
        store.ready().unwrap();
        let device = test_device();
        let transport = oshioki_transport::MockTransport::new();
        let (command_tx, command_rx) = std::sync::mpsc::channel();
        let (auth_tx, auth_rx) = std::sync::mpsc::channel();
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.request.nas".into(),
            payload: serde_json::to_vec(&command_envelope("cmd-1", &device.fingerprint)).unwrap(),
            on_term: None,
            on_ack: Some(command_tx),
        });
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.auth.nas".into(),
            payload: serde_json::to_vec(&auth_envelope("auth-1", &device.fingerprint)).unwrap(),
            on_term: None,
            on_ack: Some(auth_tx),
        });
        let state = AppState {
            store: Arc::clone(&store),
            transport: Arc::new(transport),
            dist_root: Arc::new(PathBuf::from("/nonexistent")),
            artifact_permits: Arc::new(Semaphore::new(1)),
            consumer_last_ok: Arc::new(AtomicI64::new(0)),
            outbox_last_ok: Arc::new(AtomicI64::new(0)),
            push_worker_last_ok: Arc::new(AtomicI64::new(0)),
            origin: Arc::new("https://sudo.test".into()),
            rp_id: Arc::new("sudo.test".into()),
            ntfy_url: None,
            vapid: Arc::new(test_vapid()),
        };
        let worker = tokio::spawn(request_consumer(state));
        wait_for(&command_rx, "command envelope ack").await;
        wait_for(&auth_rx, "authentication envelope ack").await;
        worker.abort();
        assert!(store.request_lifecycle("cmd-1", now()).unwrap().is_some());
        assert!(
            store
                .auth_request_lifecycle("cmd-1", now())
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .auth_request_lifecycle("auth-1", now())
                .unwrap()
                .is_some()
        );
        assert!(store.request_lifecycle("auth-1", now()).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn malformed_auth_and_unknown_request_types_are_terminated() {
        let (dir, state, transport, _token) = auth_test_state("malformed-request-types");
        let device = test_device();
        let (term_tx, term_rx) = std::sync::mpsc::channel();
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.auth.nas".into(),
            payload: serde_json::to_vec(&serde_json::json!({
                "type": AUTH_ENVELOPE_TYPE,
                "version": 2,
                "request_id": "auth-broken",
            }))
            .unwrap(),
            on_term: Some(term_tx.clone()),
            on_ack: None,
        });
        let mut disguised =
            serde_json::to_value(command_envelope("cmd-disguised", &device.fingerprint)).unwrap();
        disguised["type"] = serde_json::json!("sudo_something_else");
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.request.nas".into(),
            payload: serde_json::to_vec(&disguised).unwrap(),
            on_term: Some(term_tx),
            on_ack: None,
        });

        let worker = tokio::spawn(request_consumer(state.clone()));
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if term_rx.try_recv().is_ok() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("invalid request type was not terminated");
        }
        worker.abort();
        assert!(
            state
                .store
                .auth_request_lifecycle("auth-broken", now())
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .store
                .request_lifecycle("cmd-disguised", now())
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn request_subject_and_envelope_type_mismatches_have_no_lane_side_effects() {
        async fn wait_for(rx: &std::sync::mpsc::Receiver<()>) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if rx.try_recv().is_ok() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("mismatched delivery was not terminated");
        }

        let (dir, state, transport, _token) = auth_test_state("subject-type-mismatches");
        let device = test_device();
        let command =
            |id: &str| serde_json::to_vec(&command_envelope(id, &device.fingerprint)).unwrap();
        let authentication =
            |id: &str| serde_json::to_vec(&auth_envelope(id, &device.fingerprint)).unwrap();
        let tool = |id: &str| serde_json::to_vec(&tool_envelope(id, &device.fingerprint)).unwrap();
        let mismatches = [
            ("oshioki.auth.nas", "cmd-on-auth", command("cmd-on-auth")),
            (
                "oshioki.tool.request",
                "cmd-on-tool",
                command("cmd-on-tool"),
            ),
            (
                "oshioki.request.nas",
                "auth-on-command",
                authentication("auth-on-command"),
            ),
            (
                "oshioki.tool.request",
                "auth-on-tool",
                authentication("auth-on-tool"),
            ),
            (
                "oshioki.request.nas",
                "tool-on-command",
                tool("tool-on-command"),
            ),
            ("oshioki.auth.nas", "tool-on-auth", tool("tool-on-auth")),
        ];
        let (term_tx, term_rx) = std::sync::mpsc::channel();
        for (subject, _, payload) in &mismatches {
            transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
                subject: (*subject).into(),
                payload: payload.clone(),
                on_term: Some(term_tx.clone()),
                on_ack: None,
            });
        }

        let worker = tokio::spawn(request_consumer(state.clone()));
        for _ in &mismatches {
            wait_for(&term_rx).await;
        }
        worker.abort();

        for (_, id, _) in &mismatches {
            assert!(state.store.request_lifecycle(id, now()).unwrap().is_none());
            assert!(
                state
                    .store
                    .auth_request_lifecycle(id, now())
                    .unwrap()
                    .is_none()
            );
            assert!(
                state
                    .store
                    .tool_request_lifecycle(id, now())
                    .unwrap()
                    .is_none()
            );
        }
        assert!(state.store.pending_verdicts(32).unwrap().is_empty());
        assert!(state.store.pending_notifications(32).unwrap().is_empty());
        assert!(state.store.claim_push(now(), 30).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Neither lane answers for the other. A command approval or denial
    /// aimed at an authentication id, and an assertion aimed at a command
    /// id, are both refused before anything is stored or published.
    #[tokio::test]
    async fn a_decision_aimed_at_the_wrong_lane_is_refused() {
        let (dir, state, transport, token) = auth_test_state("cross-lane");
        let device = test_device();
        let auth = auth_envelope("auth-cross", &device.fingerprint);
        state
            .store
            .ingest_auth_request(&serde_json::to_vec(&auth).unwrap(), &auth, now())
            .unwrap();
        let command = command_envelope("cmd-cross", &device.fingerprint);
        state
            .store
            .ingest_request(&serde_json::to_vec(&command).unwrap(), &command, now())
            .unwrap();

        let approval = ApproveV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: "auth-cross".into(),
            device_fingerprint: device.fingerprint.clone(),
            credential_id: oshioki_protocol::encode_base64url(&[1; 16]),
            authenticator_data: oshioki_protocol::encode_base64url(&[7; 37]),
            client_data_json: oshioki_protocol::encode_base64url(b"{\"type\":\"webauthn.get\"}"),
            signature: oshioki_protocol::encode_base64url(&[8; 70]),
        };
        assert_eq!(
            approve_request(
                State(state.clone()),
                Path("auth-cross".into()),
                bearer(&token),
                Json(approval),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::NOT_FOUND
        );
        let denial = DenyV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: "auth-cross".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        };
        assert_eq!(
            deny_request(
                State(state.clone()),
                Path("auth-cross".into()),
                bearer(&token),
                Json(denial),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get_auth_request(
                State(state.clone()),
                Path("cmd-cross".into()),
                bearer(&token),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get_request(
                State(state.clone()),
                Path("auth-cross".into()),
                bearer(&token),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::NOT_FOUND
        );
        // Nothing above queued a verdict or published anything. (Ingest
        // queues a browser delivery receipt on each lane; that is not a
        // verdict and is expected here.)
        assert!(transport.published().is_empty());
        assert!(
            state
                .store
                .pending_verdicts(8)
                .unwrap()
                .iter()
                .all(|item| !item.subject.starts_with("oshioki.verdict."))
        );
        assert!(
            state
                .store
                .auth_request_lifecycle("auth-cross", now())
                .unwrap()
                .is_some()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The mirror of the case above: an authentication assertion may not be
    /// posted against a command request id, nor against an authentication id
    /// other than its own.
    #[tokio::test]
    async fn an_assertion_aimed_at_the_wrong_request_is_refused() {
        let (dir, state, transport, token) = auth_test_state("assertion-cross");
        let device = test_device();
        let auth = auth_envelope("auth-target", &device.fingerprint);
        state
            .store
            .ingest_auth_request(&serde_json::to_vec(&auth).unwrap(), &auth, now())
            .unwrap();
        let command = command_envelope("cmd-target", &device.fingerprint);
        state
            .store
            .ingest_request(&serde_json::to_vec(&command).unwrap(), &command, now())
            .unwrap();
        assert_eq!(
            authenticate_webauthn(
                State(state.clone()),
                Path("cmd-target".into()),
                bearer(&token),
                Json(webauthn_assertion("cmd-target", &device.fingerprint)),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            authenticate_webauthn(
                State(state.clone()),
                Path("auth-target".into()),
                bearer(&token),
                Json(webauthn_assertion("auth-other", &device.fingerprint)),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::CONFLICT
        );
        assert!(transport.published().is_empty());
        assert!(
            state
                .store
                .pending_verdicts(8)
                .unwrap()
                .iter()
                .all(|item| !item.subject.starts_with("oshioki.verdict."))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// There is no refusal on the authentication lane, and there must never
    /// be one: cancelling in the browser sends nothing and the host asks for
    /// a password. The wire type has no `Deny` variant at all, so this guards
    /// the three places that could still grow one — the lane's route table,
    /// a hand-registered route that bypassed it, and a button on the page.
    #[test]
    fn the_authentication_lane_has_no_denial() {
        // The router registers these and nothing else, so this is the lane's
        // complete route table.
        assert_eq!(AUTH_ROUTES.len(), 4);
        let prefix = concat!("/api/v1/", "auth/");
        for route in AUTH_ROUTES {
            assert!(route.starts_with(prefix), "{route}");
            for forbidden in ["deny", "refuse", "reject", "approve"] {
                assert!(!route.contains(forbidden), "{route}");
            }
        }
        assert!(AUTH_ROUTES.contains(&"/api/v1/auth/:id/authenticate-webauthn"));
        // And nothing registers a lane path outside that table: every line
        // of this file naming one is checked, so a hand-added `.route(...)`
        // in any form is caught too. The needle is split above so this test's
        // own source cannot match itself.
        for line in include_str!("main.rs").lines() {
            if !line.contains(prefix) {
                continue;
            }
            for forbidden in ["deny", "refuse", "reject", "approve"] {
                assert!(!line.contains(forbidden), "{line}");
            }
        }
        let page = include_str!("../web/auth.html");
        assert!(page.contains("id=\"authenticate\""));
        assert!(!page.to_lowercase().contains("deny"));
    }

    pub(crate) fn test_device() -> oshioki_protocol::DevicePublicRecordV1 {
        let credential_id = vec![1; 16];
        let signing = p256::ecdsa::SigningKey::from_slice(&[2; 32]).unwrap();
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
        let mut credential_public_key = Vec::new();
        ciborium::ser::into_writer(&cose, &mut credential_public_key).unwrap();
        let box_public_key = vec![3; 32];
        let fingerprint = oshioki_protocol::device_fingerprint(
            &credential_id,
            &credential_public_key,
            &box_public_key,
        );
        oshioki_protocol::DevicePublicRecordV1 {
            version: 1,
            kind: oshioki_protocol::DeviceKindV1::Webauthn,
            fingerprint,
            credential_id: oshioki_protocol::v1::encode_base64url(&credential_id),
            credential_public_key: oshioki_protocol::v1::encode_base64url(&credential_public_key),
            box_public_key: oshioki_protocol::v1::encode_base64url(&box_public_key),
            label: "test".into(),
            api_token_hash: oshioki_protocol::v1::encode_base64url(&[9; 32]),
            sign_count: 0,
            active: true,
        }
    }

    /// Browser liveness is an explicit authenticated message. Ingesting a
    /// request alone publishes nothing, a wrong token cannot publish, and a
    /// valid browser post is forwarded byte-for-byte on the ack subject.
    #[tokio::test]
    async fn browser_ack_requires_authenticated_pending_request() {
        let dir =
            std::env::temp_dir().join(format!("oshioki-server-browser-ack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.sqlite3")).unwrap());
        store.ready().unwrap();
        let token = "browser-token-012345678901234567890";
        let mut device = test_device();
        device.api_token_hash =
            oshioki_protocol::encode_base64url(&sha2::Sha256::digest(token.as_bytes()));
        store.put_device(&device).unwrap();
        let request_now = now();
        let request = RequestEnvelopeV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: "browser-ack-request".into(),
            host: "nas".into(),
            user: "eric".into(),
            issued_at: request_now - 1,
            expires_at: request_now + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS - 1,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: device.fingerprint.clone(),
                ephemeral_pub: oshioki_protocol::encode_base64url(&[4; 32]),
                nonce: oshioki_protocol::encode_base64url(&[5; 12]),
                ciphertext: oshioki_protocol::encode_base64url(&[6; 32]),
            }],
        };
        let raw = serde_json::to_vec(&request).unwrap();
        store.ingest_request(&raw, &request, request_now).unwrap();
        let transport = oshioki_transport::MockTransport::new();
        let state = AppState {
            store,
            transport: Arc::new(transport.clone()),
            dist_root: Arc::new(PathBuf::from("/nonexistent")),
            artifact_permits: Arc::new(Semaphore::new(1)),
            consumer_last_ok: Arc::new(AtomicI64::new(0)),
            outbox_last_ok: Arc::new(AtomicI64::new(0)),
            push_worker_last_ok: Arc::new(AtomicI64::new(0)),
            origin: Arc::new("https://sudo.test".into()),
            rp_id: Arc::new("sudo.test".into()),
            ntfy_url: None,
            vapid: Arc::new(test_vapid()),
        };
        assert!(transport.published().is_empty());

        let ack = AliveV1::for_request(&request.request_id);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let response = acknowledge_request(
            State(state.clone()),
            Path(request.request_id.clone()),
            headers.clone(),
            Json(ack.clone()),
        )
        .await
        .unwrap();
        assert_eq!(response, StatusCode::ACCEPTED);
        assert_eq!(
            transport.published(),
            vec![(
                format!("oshioki.ack.{}", request.request_id),
                serde_json::to_vec(&ack).unwrap()
            )]
        );

        let bad = acknowledge_request(
            State(state.clone()),
            Path(request.request_id.clone()),
            {
                let mut bad_headers = HeaderMap::new();
                bad_headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_static("Bearer wrong-token-012345678901234567890"),
                );
                bad_headers
            },
            Json(ack.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(bad.0, StatusCode::UNAUTHORIZED);
        assert_eq!(transport.published().len(), 1);

        let mismatch = acknowledge_request(
            State(state),
            Path("other-request".into()),
            headers,
            Json(ack),
        )
        .await
        .unwrap_err();
        assert_eq!(mismatch.0, StatusCode::CONFLICT);
        assert_eq!(transport.published().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_env_file_flags_help_and_version() {
        let none = Cli::try_parse_from(["oshioki-server"]).unwrap();
        assert_eq!(none.env_file, None);

        let spaced =
            Cli::try_parse_from(["oshioki-server", "--env-file", "/etc/oshioki/server.env"])
                .unwrap();
        assert_eq!(
            spaced.env_file,
            Some(PathBuf::from("/etc/oshioki/server.env"))
        );

        let equals =
            Cli::try_parse_from(["oshioki-server", "--env-file=/etc/oshioki/server.env"]).unwrap();
        assert_eq!(
            equals.env_file,
            Some(PathBuf::from("/etc/oshioki/server.env"))
        );

        let help = Cli::try_parse_from(["oshioki-server", "--help"]).unwrap_err();
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(help.to_string().contains("--env-file <PATH>"));

        let version = Cli::try_parse_from(["oshioki-server", "--version"]).unwrap_err();
        assert_eq!(version.kind(), clap::error::ErrorKind::DisplayVersion);

        assert!(Cli::try_parse_from(["oshioki-server", "--unknown"]).is_err());
        assert!(Cli::try_parse_from(["oshioki-server", "extra"]).is_err());
    }

    #[test]
    fn load_vapid_config_with_env_uses_env_file_entries() {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-server-vapid-env-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.sqlite3");
        let custom_key_path = dir.join("custom").join("vapid.pem");

        let mut file_map = std::collections::BTreeMap::new();
        file_map.insert(
            "OSHIOKI_VAPID_KEY_PATH".to_owned(),
            custom_key_path.to_string_lossy().into_owned(),
        );
        file_map.insert(
            "OSHIOKI_VAPID_SUBJECT".to_owned(),
            "mailto:security@example.com".to_owned(),
        );
        let env = ServerEnv::from_maps(std::collections::BTreeMap::new(), file_map);

        let vapid = load_vapid_config_with_env(&state_path, "https://sudo.test", &env).unwrap();
        assert_eq!(vapid.subject, "mailto:security@example.com");
        assert!(custom_key_path.is_file());
        assert!(!dir.join("vapid-private.pem").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn uac_envelope(id: &str, fingerprint: &str) -> UacEnvelopeV1 {
        let current = now();
        UacEnvelopeV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            envelope_type: UAC_ENVELOPE_TYPE.into(),
            request_id: id.into(),
            host: "win-box".into(),
            user: "alice".into(),
            issued_at: current - 1,
            expires_at: current + 60,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: fingerprint.to_owned(),
                ephemeral_pub: oshioki_protocol::encode_base64url(&[4; 32]),
                nonce: oshioki_protocol::encode_base64url(&[5; 12]),
                ciphertext: oshioki_protocol::encode_base64url(&[6; 32]),
            }],
        }
    }

    fn authed_get(uri: &str, token: &str) -> axum::http::Request<Body> {
        let mut req = axum::http::Request::builder()
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        *req.headers_mut() = bearer(token);
        req
    }

    fn authed_json_post(uri: &str, token: &str, body: Vec<u8>) -> axum::http::Request<Body> {
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .body(Body::from(body))
            .unwrap();
        *req.headers_mut() = bearer(token);
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        req
    }

    #[tokio::test]
    async fn uac_page_fetch_and_ack_routes_enforce_auth_and_lane_isolation() {
        let (dir, state, transport, token) = auth_test_state("uac-http-fetch-ack");
        let device = test_device();
        let env = uac_envelope("uac-approve-1", &device.fingerprint);
        state
            .store
            .ingest_uac_request(&serde_json::to_vec(&env).unwrap(), &env, now())
            .unwrap();
        let router = browser_routes()
            .layer(middleware::from_fn(security_headers))
            .with_state(state);

        let page = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/u/uac-approve-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(
            page.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");

        let fetched = router
            .clone()
            .oneshot(authed_get("/api/v1/uac/uac-approve-1", &token))
            .await
            .unwrap();
        assert_eq!(fetched.status(), StatusCode::OK);
        let fetched_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(fetched.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            fetched_json["sealed"]["device_fingerprint"],
            device.fingerprint
        );
        assert_eq!(
            router
                .clone()
                .oneshot(authed_get("/api/v1/requests/uac-approve-1", &token))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        let ack = AliveV1::for_request("uac-approve-1");
        let ack_bytes = serde_json::to_vec(&ack).unwrap();
        assert_eq!(
            router
                .oneshot(authed_json_post(
                    "/api/v1/uac/uac-approve-1/ack",
                    &token,
                    ack_bytes.clone(),
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            transport.published(),
            [("oshioki.ack.uac-approve-1".to_string(), ack_bytes)]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uac_approve_webauthn_and_verdict_routes_validate_and_record() {
        let (dir, state, _transport, token) = auth_test_state("uac-http-approve");
        let device = test_device();
        let env = uac_envelope("uac-approve-1", &device.fingerprint);
        state
            .store
            .ingest_uac_request(&serde_json::to_vec(&env).unwrap(), &env, now())
            .unwrap();
        let router = browser_routes()
            .layer(middleware::from_fn(security_headers))
            .with_state(state);

        let approval = uac_approval_count("uac-approve-1", &device.fingerprint, 1);
        let mut wrong_fp = approval.clone();
        wrong_fp.device_fingerprint = oshioki_protocol::encode_base64url(&[0; 16]);
        assert_eq!(
            router
                .clone()
                .oneshot(authed_json_post(
                    "/api/v1/uac/uac-approve-1/approve-webauthn",
                    &token,
                    serde_json::to_vec(&wrong_fp).unwrap(),
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            router
                .clone()
                .oneshot(authed_json_post(
                    "/api/v1/uac/uac-approve-1/approve-webauthn",
                    &token,
                    serde_json::to_vec(&approval).unwrap(),
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::ACCEPTED
        );
        let verdict_resp = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/uac/uac-approve-1/verdict")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verdict_resp.status(), StatusCode::OK);
        let recorded: UacDecisionV1 = serde_json::from_slice(
            &axum::body::to_bytes(verdict_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(recorded, UacDecisionV1::ApproveWebauthn(approval));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uac_deny_route_records_authenticated_mac_denial() {
        let (dir, state, _transport, token) = auth_test_state("uac-http-deny");
        let device = test_device();
        let env = uac_envelope("uac-deny-1", &device.fingerprint);
        state
            .store
            .ingest_uac_request(&serde_json::to_vec(&env).unwrap(), &env, now())
            .unwrap();
        let router = browser_routes()
            .layer(middleware::from_fn(security_headers))
            .with_state(state);

        let denial = UacDenyV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-deny-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            mac: oshioki_protocol::encode_base64url(&[9; 32]),
        };
        assert_eq!(
            router
                .clone()
                .oneshot(authed_json_post(
                    "/api/v1/uac/uac-deny-1/deny",
                    &token,
                    serde_json::to_vec(&denial).unwrap(),
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::ACCEPTED
        );
        let deny_verdict = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/uac/uac-deny-1/verdict")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny_verdict.status(), StatusCode::OK);
        let recorded_deny: UacDecisionV1 = serde_json::from_slice(
            &axum::body::to_bytes(deny_verdict.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(recorded_deny, UacDecisionV1::Deny(denial));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn browser_pending_gates_uac_lane_behind_v2_query_parameter() {
        let (dir, state, _transport, token) = auth_test_state("browser-pending-v2");
        let device = test_device();
        let command = command_envelope("req-1", &device.fingerprint);
        let uac = uac_envelope("uac-1", &device.fingerprint);
        state
            .store
            .ingest_request(&serde_json::to_vec(&command).unwrap(), &command, now())
            .unwrap();
        state
            .store
            .ingest_uac_request(&serde_json::to_vec(&uac).unwrap(), &uac, now())
            .unwrap();

        let router = browser_routes()
            .layer(middleware::from_fn(security_headers))
            .with_state(state);

        for (uri, expected_lanes) in [
            ("/api/v1/browser/pending", vec!["request"]),
            ("/api/v1/browser/pending?v=1", vec!["request"]),
            ("/api/v1/browser/pending?v=2", vec!["request", "uac"]),
        ] {
            let mut req = axum::http::Request::builder()
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            *req.headers_mut() = bearer(&token);
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 4096).await.unwrap(),
            )
            .unwrap();
            assert_eq!(body["version"], 1);
            let mut lanes: Vec<&str> = body["requests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["lane"].as_str().unwrap())
                .collect();
            lanes.sort_unstable();
            assert_eq!(lanes, expected_lanes, "{uri}");
        }

        let mut bad = axum::http::Request::builder()
            .uri("/api/v1/browser/pending?v=3")
            .body(Body::empty())
            .unwrap();
        *bad.headers_mut() = bearer(&token);
        assert_eq!(
            router.clone().oneshot(bad).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn jetstream_consumer_ingests_uac_and_rejects_mismatched_uac_subjects() {
        async fn wait_for(rx: &std::sync::mpsc::Receiver<()>, label: &str) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if rx.try_recv().is_ok() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
        }

        let (dir, mut state, transport, _token) = auth_test_state("uac-jetstream");
        state.ntfy_url = Some(Arc::new("https://ntfy.example.test/oshioki".into()));
        let device = test_device();
        let valid = uac_envelope("uac-js-1", &device.fingerprint);
        let mismatched = uac_envelope("uac-on-cmd", &device.fingerprint);
        let cmd_on_uac = command_envelope("cmd-on-uac", &device.fingerprint);

        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let (term_tx, term_rx) = std::sync::mpsc::channel();
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.uac.win-box".into(),
            payload: serde_json::to_vec(&valid).unwrap(),
            on_term: None,
            on_ack: Some(ack_tx),
        });
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.request.win-box".into(),
            payload: serde_json::to_vec(&mismatched).unwrap(),
            on_term: Some(term_tx.clone()),
            on_ack: None,
        });
        transport.push_request(oshioki_transport::mock::JetStreamMessageStub {
            subject: "oshioki.uac.win-box".into(),
            payload: serde_json::to_vec(&cmd_on_uac).unwrap(),
            on_term: Some(term_tx),
            on_ack: None,
        });

        let worker = tokio::spawn(request_consumer(state.clone()));
        wait_for(&ack_rx, "valid UAC ack").await;
        wait_for(&term_rx, "mismatched UAC on command subject term").await;
        wait_for(&term_rx, "mismatched command on UAC subject term").await;
        worker.abort();

        assert_eq!(
            state
                .store
                .uac_request_lifecycle("uac-js-1", now())
                .unwrap(),
            Some(RequestLifecycle::Pending)
        );
        assert!(
            state
                .store
                .uac_request_lifecycle("uac-on-cmd", now())
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .store
                .request_lifecycle("cmd-on-uac", now())
                .unwrap()
                .is_none()
        );
        // Zero-plaintext ntfy payload should point to /u/uac-js-1 without leaking user/host.
        let notifications = state.store.pending_notifications(10).unwrap();
        assert_eq!(notifications.len(), 1);
        let ntfy_json: serde_json::Value =
            serde_json::from_slice(&notifications[0].payload).unwrap();
        assert_eq!(ntfy_json["click"], "https://sudo.test/u/uac-js-1");
        assert!(!ntfy_json.to_string().contains("win-box"));
        assert!(!ntfy_json.to_string().contains("alice"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verdict_worker_abandons_permanent_publish_error_and_drains_subsequent_rows() {
        let (dir, state, transport, _token) = auth_test_state("permanent-outbox-error");
        let device = test_device();
        let first = command_envelope("req-poison", &device.fingerprint);
        let second = command_envelope("req-healthy", &device.fingerprint);
        state
            .store
            .ingest_request(&serde_json::to_vec(&first).unwrap(), &first, now())
            .unwrap();
        state
            .store
            .ingest_request(&serde_json::to_vec(&second).unwrap(), &second, now())
            .unwrap();
        // Drop the delivery receipts so only the two decisions remain.
        for item in state.store.pending_verdicts(16).unwrap() {
            state.store.mark_outbox_sent(item.id).unwrap();
        }
        let d1 = DecisionV1::Deny(DenyV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: "req-poison".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        });
        let d2 = DecisionV1::Deny(DenyV1 {
            version: oshioki_protocol::VERSION_V1,
            request_id: "req-healthy".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        });
        state
            .store
            .queue_decision("req-poison", &device.fingerprint, &d1, None, now())
            .unwrap();
        state
            .store
            .queue_decision("req-healthy", &device.fingerprint, &d2, None, now())
            .unwrap();

        // First publish fails permanently; second succeeds.
        transport.push_publish_outcome(Err(anyhow::Error::new(
            oshioki_transport::PermanentPublishError("max payload exceeded".into()),
        )));
        transport.push_publish_outcome(Ok(()));

        let worker = tokio::spawn(verdict_worker(state.clone()));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if state.store.pending_verdicts(8).unwrap().is_empty()
                    && state.outbox_last_ok.load(Ordering::Relaxed) > 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("verdict worker never recovered after permanent publish error");
        worker.abort();

        assert_eq!(
            transport
                .published()
                .iter()
                .map(|(subject, _)| subject.as_str())
                .collect::<Vec<_>>(),
            vec!["oshioki.verdict.req-healthy"]
        );
        assert!(
            state
                .store
                .recorded_verdict("req-poison")
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .store
                .recorded_verdict("req-healthy")
                .unwrap()
                .is_some()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn forged_webauthn_assertions_are_rejected_without_resolving_requests() {
        let (dir, state, _transport, token) = auth_test_state("forged-assertions");
        let device = test_device();
        let command = command_envelope("cmd-forged", &device.fingerprint);
        state
            .store
            .ingest_request(&serde_json::to_vec(&command).unwrap(), &command, now())
            .unwrap();
        let auth = auth_envelope("auth-forged", &device.fingerprint);
        state
            .store
            .ingest_auth_request(&serde_json::to_vec(&auth).unwrap(), &auth, now())
            .unwrap();

        // Command approval with shape-valid but forged signature is rejected with 403
        // and leaves the request pending for a legitimate approval.
        let valid_cmd = signed_command_approval(
            "cmd-forged",
            &device.fingerprint,
            "https://sudo.test",
            "sudo.test",
        );
        let mut forged_cmd = valid_cmd.clone();
        forged_cmd.signature =
            oshioki_protocol::encode_base64url(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        assert_eq!(
            approve_request(
                State(state.clone()),
                Path("cmd-forged".into()),
                bearer(&token),
                Json(forged_cmd),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            state.store.request_lifecycle("cmd-forged", now()).unwrap(),
            Some(RequestLifecycle::Pending)
        );
        assert!(
            state
                .store
                .recorded_verdict("cmd-forged")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            approve_request(
                State(state.clone()),
                Path("cmd-forged".into()),
                bearer(&token),
                Json(valid_cmd),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );

        // Authentication assertion with shape-valid but forged signature is rejected with 403
        // and leaves the request pending for a legitimate assertion.
        let valid_auth = auth_assertion_count("auth-forged", &device.fingerprint, 2);
        let mut forged_auth = valid_auth.clone();
        forged_auth.signature =
            oshioki_protocol::encode_base64url(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        assert_eq!(
            authenticate_webauthn(
                State(state.clone()),
                Path("auth-forged".into()),
                bearer(&token),
                Json(forged_auth),
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            state
                .store
                .auth_request_lifecycle("auth-forged", now())
                .unwrap(),
            Some(RequestLifecycle::Pending)
        );
        assert!(
            state
                .store
                .recorded_auth_verdict("auth-forged")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            authenticate_webauthn(
                State(state),
                Path("auth-forged".into()),
                bearer(&token),
                Json(valid_auth),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uac_webauthn_forged_replayed_and_regressed_assertions_return_403() {
        let (dir, state, _transport, token) = auth_test_state("uac-assertions");
        let device = test_device();
        let b = || bearer(&token);
        let p = |id: &str| Path(id.to_owned());
        for id in ["uac-1", "uac-2"] {
            let env = uac_envelope(id, &device.fingerprint);
            state
                .store
                .ingest_uac_request(&serde_json::to_vec(&env).unwrap(), &env, now())
                .unwrap();
        }

        // Forged UAC assertion returns 403 and leaves the request pending.
        let valid_uac1 = uac_approval_count("uac-1", &device.fingerprint, 3);
        let mut forged = valid_uac1.clone();
        forged.signature = oshioki_protocol::encode_base64url(&[0x30, 0x06, 2, 1, 1, 2, 1, 1]);
        assert_eq!(
            approve_uac_webauthn(State(state.clone()), p("uac-1"), b(), Json(forged))
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            state.store.uac_request_lifecycle("uac-1", now()).unwrap(),
            Some(RequestLifecycle::Pending)
        );
        assert!(state.store.recorded_uac_verdict("uac-1").unwrap().is_none());

        // Legitimate UAC assertion succeeds and advances stored sign_count.
        assert_eq!(
            approve_uac_webauthn(
                State(state.clone()),
                p("uac-1"),
                b(),
                Json(valid_uac1.clone())
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            state
                .store
                .active_device(&device.fingerprint)
                .unwrap()
                .unwrap()
                .sign_count,
            3
        );

        // Replaying uac-1's assertion or reusing a non-advancing sign_count returns 403.
        let mut replayed = valid_uac1;
        replayed.request_id = "uac-2".into();
        for bad in [
            replayed,
            uac_approval_count("uac-2", &device.fingerprint, 3),
        ] {
            assert_eq!(
                approve_uac_webauthn(State(state.clone()), p("uac-2"), b(), Json(bad))
                    .await
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                state.store.uac_request_lifecycle("uac-2", now()).unwrap(),
                Some(RequestLifecycle::Pending)
            );
        }

        // Advancing sign_count succeeds.
        let uac2 = uac_approval_count("uac-2", &device.fingerprint, 4);
        assert_eq!(
            approve_uac_webauthn(State(state.clone()), p("uac-2"), b(), Json(uac2))
                .await
                .unwrap(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            state
                .store
                .active_device(&device.fingerprint)
                .unwrap()
                .unwrap()
                .sign_count,
            4
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replayed_webauthn_assertions_return_403_across_lanes() {
        let (dir, state, _transport, token) = auth_test_state("assertion-replay");
        let device = test_device();
        let b = || bearer(&token);
        let p = |id: &str| Path(id.to_owned());
        for id in ["cmd-1", "cmd-2"] {
            let env = command_envelope(id, &device.fingerprint);
            state
                .store
                .ingest_request(&serde_json::to_vec(&env).unwrap(), &env, now())
                .unwrap();
        }
        for id in ["auth-1", "auth-2"] {
            let env = auth_envelope(id, &device.fingerprint);
            state
                .store
                .ingest_auth_request(&serde_json::to_vec(&env).unwrap(), &env, now())
                .unwrap();
        }
        let uac_env = uac_envelope("uac-1", &device.fingerprint);
        state
            .store
            .ingest_uac_request(&serde_json::to_vec(&uac_env).unwrap(), &uac_env, now())
            .unwrap();

        let cmd1 = cmd_approval_count("cmd-1", &device.fingerprint, 0);
        assert_eq!(
            approve_request(State(state.clone()), p("cmd-1"), b(), Json(cmd1.clone()))
                .await
                .unwrap(),
            StatusCode::ACCEPTED
        );

        // Replaying the exact assertion onto cmd-2, auth-1, or uac-1 returns 403 without resolving them.
        let mut replayed_cmd = cmd1.clone();
        replayed_cmd.request_id = "cmd-2".into();
        assert_eq!(
            approve_request(State(state.clone()), p("cmd-2"), b(), Json(replayed_cmd))
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        let replayed_auth = AuthApproveWebauthnV1 {
            version: oshioki_protocol::AUTH_WIRE_VERSION,
            request_id: "auth-1".into(),
            device_fingerprint: cmd1.device_fingerprint.clone(),
            credential_id: cmd1.credential_id.clone(),
            authenticator_data: cmd1.authenticator_data.clone(),
            client_data_json: cmd1.client_data_json.clone(),
            signature: cmd1.signature.clone(),
        };
        assert_eq!(
            authenticate_webauthn(State(state.clone()), p("auth-1"), b(), Json(replayed_auth))
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        let replayed_uac = UacApproveWebauthnV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-1".into(),
            device_fingerprint: cmd1.device_fingerprint,
            credential_id: cmd1.credential_id,
            authenticator_data: cmd1.authenticator_data,
            client_data_json: cmd1.client_data_json,
            signature: cmd1.signature,
        };
        assert_eq!(
            approve_uac_webauthn(State(state.clone()), p("uac-1"), b(), Json(replayed_uac))
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            state.store.uac_request_lifecycle("uac-1", now()).unwrap(),
            Some(RequestLifecycle::Pending)
        );

        // Distinct zero-counter assertions succeed, while replaying auth-1 onto auth-2 fails.
        let cmd2 = cmd_approval_count("cmd-2", &device.fingerprint, 0);
        assert_eq!(
            approve_request(State(state.clone()), p("cmd-2"), b(), Json(cmd2))
                .await
                .unwrap(),
            StatusCode::ACCEPTED
        );
        let auth1 = auth_assertion_count("auth-1", &device.fingerprint, 0);
        assert_eq!(
            authenticate_webauthn(State(state.clone()), p("auth-1"), b(), Json(auth1.clone()))
                .await
                .unwrap(),
            StatusCode::ACCEPTED
        );
        let mut replayed_auth2 = auth1;
        replayed_auth2.request_id = "auth-2".into();
        assert_eq!(
            authenticate_webauthn(State(state.clone()), p("auth-2"), b(), Json(replayed_auth2))
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_advancing_nonzero_sign_count_returns_403() {
        let (dir, state, _transport, token) = auth_test_state("assertion-sign-count");
        let device = test_device();
        for id in ["auth-1", "auth-2"] {
            let env = auth_envelope(id, &device.fingerprint);
            state
                .store
                .ingest_auth_request(&serde_json::to_vec(&env).unwrap(), &env, now())
                .unwrap();
        }

        assert_eq!(
            authenticate_webauthn(
                State(state.clone()),
                Path("auth-1".into()),
                bearer(&token),
                Json(auth_assertion_count("auth-1", &device.fingerprint, 10)),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            state
                .store
                .active_device(&device.fingerprint)
                .unwrap()
                .unwrap()
                .sign_count,
            10
        );

        for regressed_count in [10_u32, 9_u32] {
            let regressed = auth_assertion_count("auth-2", &device.fingerprint, regressed_count);
            assert_eq!(
                authenticate_webauthn(
                    State(state.clone()),
                    Path("auth-2".into()),
                    bearer(&token),
                    Json(regressed),
                )
                .await
                .unwrap_err()
                .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                state.store.auth_request_lifecycle("auth-2", now()).unwrap(),
                Some(RequestLifecycle::Pending)
            );
        }

        assert_eq!(
            authenticate_webauthn(
                State(state.clone()),
                Path("auth-2".into()),
                bearer(&token),
                Json(auth_assertion_count("auth-2", &device.fingerprint, 11)),
            )
            .await
            .unwrap(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            state
                .store
                .active_device(&device.fingerprint)
                .unwrap()
                .unwrap()
                .sign_count,
            11
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

    std::thread_local! {
        static THREAD_LOG_CAPTURE: std::cell::RefCell<Option<LogCapture>> =
            const { std::cell::RefCell::new(None) };
    }

    struct ThreadLogWriter;

    impl Write for ThreadLogWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            THREAD_LOG_CAPTURE.with(|slot| {
                if let Some(capture) = slot.borrow().as_ref() {
                    capture.0.lock().unwrap().extend_from_slice(buf);
                }
            });
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct ThreadLogMakeWriter;

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadLogMakeWriter {
        type Writer = ThreadLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            ThreadLogWriter
        }
    }

    struct ThreadLogGuard;

    impl Drop for ThreadLogGuard {
        fn drop(&mut self) {
            THREAD_LOG_CAPTURE.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }

    fn init_test_log_subscriber() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(ThreadLogMakeWriter)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
    }

    #[tokio::test]
    async fn rejected_webauthn_assertions_log_warning_without_bearer_token() {
        init_test_log_subscriber();

        let (dir, state, _transport, token) = auth_test_state("warn-on-403");
        let device = test_device();
        for id in ["cmd-warn-1", "cmd-warn-2"] {
            let env = command_envelope(id, &device.fingerprint);
            state
                .store
                .ingest_request(&serde_json::to_vec(&env).unwrap(), &env, now())
                .unwrap();
        }
        let auth_env = auth_envelope("auth-warn-1", &device.fingerprint);
        state
            .store
            .ingest_auth_request(&serde_json::to_vec(&auth_env).unwrap(), &auth_env, now())
            .unwrap();
        let uac_env = uac_envelope("uac-warn-1", &device.fingerprint);
        state
            .store
            .ingest_uac_request(&serde_json::to_vec(&uac_env).unwrap(), &uac_env, now())
            .unwrap();

        let captured = LogCapture::default();
        THREAD_LOG_CAPTURE.with(|slot| {
            *slot.borrow_mut() = Some(captured.clone());
        });
        let guard = ThreadLogGuard;

        {
            let s = &state;
            let b = || bearer(&token);
            let valid = cmd_approval_count("cmd-warn-1", &device.fingerprint, 5);
            let bad = oshioki_protocol::encode_base64url(&[0x30, 0x06, 2, 1, 1, 2, 1, 1]);
            let mut forged = valid.clone();
            forged.signature.clone_from(&bad);
            let p = |id: &str| Path(id.to_owned());
            assert_eq!(
                approve_request(State(s.clone()), p("cmd-warn-1"), b(), Json(forged))
                    .await
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                approve_request(State(s.clone()), p("cmd-warn-1"), b(), Json(valid.clone()))
                    .await
                    .unwrap(),
                StatusCode::ACCEPTED
            );
            let mut replayed = valid;
            replayed.request_id = "cmd-warn-2".into();
            assert_eq!(
                approve_request(State(s.clone()), p("cmd-warn-2"), b(), Json(replayed))
                    .await
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN
            );
            let regressed = auth_assertion_count("auth-warn-1", &device.fingerprint, 5);
            assert_eq!(
                authenticate_webauthn(State(s.clone()), p("auth-warn-1"), b(), Json(regressed))
                    .await
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN
            );
            let mut forged_uac = uac_approval_count("uac-warn-1", &device.fingerprint, 6);
            forged_uac.signature = bad;
            assert_eq!(
                approve_uac_webauthn(State(s.clone()), p("uac-warn-1"), b(), Json(forged_uac))
                    .await
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN
            );
        }
        drop(guard);

        let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("WARN"), "expected WARN log lines:\n{logs}");
        for needle in [
            "cmd-warn-1",
            "cmd-warn-2",
            "auth-warn-1",
            "uac-warn-1",
            device.fingerprint.as_str(),
            "replayed WebAuthn assertion",
            "sign_count did not advance",
        ] {
            assert!(logs.contains(needle), "missing {needle}:\n{logs}");
        }
        assert!(
            !logs.contains(&token),
            "bearer token must never be logged:\n{logs}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
