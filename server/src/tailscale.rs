//! Direct HTTPS requests for browsers on a tailnet. No broker subscriptions,
//! forwarded identity headers or client-selected reply addresses.
mod listener;

#[cfg(test)]
mod tests;

use crate::{
    ApiError, AppState, bearer_token,
    db::{InsertResult, Store},
    now, queue_auth_notification, queue_notification, queue_tool_notification,
};
use anyhow::{Result, bail};
use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use listener::{Listener, LocalApi};
use oshioki_protocol::{
    ActivationV1, AuthEnvelopeV1, DeviceKindV1, EnrollmentIntentV1, RequestEnvelopeV1,
    ToolApprovalEnvelopeV1, decode_base64url,
};
use oshioki_transport::{BoxFuture, InboundStream, RequestStream, ServerTransport};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::watch;

pub(super) struct Endpoint {
    listener: Listener,
    pub(super) transport: Arc<Dispatch>,
}

#[derive(Clone, Copy)]
struct Peer(SocketAddr);

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Sudo,
    Tools,
}

#[derive(Default)]
pub(super) struct Dispatch {
    changed: watch::Sender<()>,
}

impl ServerTransport for Dispatch {
    fn direct(&self) -> bool {
        true
    }

    fn requests(&self) -> BoxFuture<'_, RequestStream> {
        Box::pin(async { bail!("the HTTPS listener accepts direct requests") })
    }

    fn subscribe(&self, _: &str) -> BoxFuture<'_, InboundStream> {
        Box::pin(async { bail!("no broker subscriptions in direct mode") })
    }

    fn publish(&self, subject: String, _: Vec<u8>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // The durable browser record is already committed. A wake-up
            // contains no data. Each waiter reads only its exact lane and ID.
            if subject.starts_with("oshioki.verdict.")
                || subject.starts_with("oshioki.tool.verdict.")
                || subject.starts_with("oshioki.enrollment.submission.")
            {
                self.changed.send_replace(());
            }
            Ok(())
        })
    }
}

impl Endpoint {
    pub(super) fn routes(&self) -> Router<AppState> {
        routes(self.listener.api.clone(), self.transport.clone())
    }
}

fn routes(api: LocalApi, transport: Arc<Dispatch>) -> Router<AppState> {
    Router::new()
        .route("/api/v1/tailscale/:scope/check", get(check))
        .route("/api/v1/tailscale/:scope/:operation", post(receive))
        .layer(Extension(api))
        .layer(Extension(transport))
}

struct Caller {
    scope: Scope,
    owner: [u8; 32],
}

fn denied() -> ApiError {
    ApiError(StatusCode::FORBIDDEN)
}
fn invalid<E>(_: E) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST)
}
fn internal<E>(_: E) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR)
}

impl Caller {
    // Multiple independent profiles can share a node. Bind the existing
    // private enrollment owner to the daemon's immutable node ID and grant.
    fn new(scope: Scope, node: &str, token: &str) -> Result<Self, ApiError> {
        let secret = decode_base64url(token).map_err(|_| denied())?;
        if secret.len() != 32 {
            return Err(denied());
        }
        let mut hash = Sha256::new();
        hash.update(b"oshioki/tailscale/owner/v1\0");
        hash.update([match scope {
            Scope::Sudo => 1,
            Scope::Tools => 2,
        }]);
        hash.update(node.as_bytes());
        hash.update(secret);
        Ok(Self {
            scope,
            owner: hash.finalize().into(),
        })
    }

    fn check_recipients<'a>(
        &self,
        store: &Store,
        fingerprints: impl Iterator<Item = &'a str>,
    ) -> Result<(), ApiError> {
        for fingerprint in fingerprints {
            if !store
                .owns_browser(fingerprint, &self.owner, true)
                .map_err(internal)?
            {
                return Err(denied());
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    fingerprint: String,
}

/// Test the actual grant on the same connection path as enrollment. This
/// does not read a credential, create a record or publish a notification.
async fn check(
    Path(scope): Path<Scope>,
    Extension(Peer(peer)): Extension<Peer>,
    Extension(api): Extension<LocalApi>,
) -> Result<Json<serde_json::Value>, ApiError> {
    api.identify(peer, scope).await.map_err(|_| denied())?;
    Ok(Json(serde_json::json!({
        "version": 1, "scope": scope, "authorized": true
    })))
}

async fn receive(
    State(state): State<AppState>,
    Path((scope, operation)): Path<(Scope, String)>,
    Extension(Peer(peer)): Extension<Peer>,
    Extension(api): Extension<LocalApi>,
    Extension(dispatch): Extension<Arc<Dispatch>>,
    request: Request,
) -> Result<Response, ApiError> {
    let token = bearer_token(request.headers())?;
    let node = api.identify(peer, scope).await.map_err(|_| denied())?;
    let caller = Caller::new(scope, &node, &token)?;
    let payload = tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), crate::MAX_HTTP_BODY),
    )
    .await
    .map_err(|_| ApiError(StatusCode::REQUEST_TIMEOUT))?
    .map_err(|_| ApiError(StatusCode::PAYLOAD_TOO_LARGE))?;
    route(&state, &dispatch, &caller, &operation, &payload)
}

fn enroll(
    store: &Store,
    caller: &Caller,
    payload: &[u8],
    current: i64,
) -> Result<(String, i64), ApiError> {
    let intent: EnrollmentIntentV1 = serde_json::from_slice(payload).map_err(invalid)?;
    intent.validate().map_err(invalid)?;
    if intent.owner_secret.is_some()
        || intent.activation_secret_hash.is_some()
        || intent.expires_at <= current
        || intent.expires_at > current + 300
    {
        return Err(ApiError(StatusCode::BAD_REQUEST));
    }
    let result = store
        .create_enrollment(
            &intent.enrollment_id,
            &decode_base64url(&intent.secret_hash).map_err(invalid)?,
            intent.expires_at,
            &intent.reply_subject,
            Some(&caller.owner),
            None,
        )
        .map_err(internal)?;
    if result == InsertResult::Conflict
        || !store
            .owns_enrollment(&intent.enrollment_id, &caller.owner)
            .map_err(internal)?
    {
        return Err(denied());
    }
    Ok((intent.enrollment_id, intent.expires_at))
}

fn activate(
    state: &AppState,
    caller: &Caller,
    payload: &[u8],
    current: i64,
) -> Result<Response, ApiError> {
    let store = &state.store;
    let activation: ActivationV1 = serde_json::from_slice(payload).map_err(invalid)?;
    if activation.activation_secret.is_some() {
        return Err(ApiError(StatusCode::BAD_REQUEST));
    }
    if activation.version != 1
        || activation.device.kind != DeviceKindV1::Webauthn
        || !store
            .owns_enrollment(&activation.enrollment_id, &caller.owner)
            .map_err(internal)?
    {
        return Err(denied());
    }
    if let Err(error) = store.activate_enrollment(
        &activation.enrollment_id,
        &activation.device,
        &state.rp_id,
        None,
        current,
    ) && !store
        .direct_activation_matches(
            &activation.enrollment_id,
            &activation.device,
            &caller.owner,
            current,
        )
        .map_err(internal)?
    {
        return Err(invalid(error));
    }
    if !store
        .owns_browser(&activation.device.fingerprint, &caller.owner, true)
        .map_err(internal)?
    {
        return Err(denied());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn route(
    state: &AppState,
    dispatch: &Dispatch,
    caller: &Caller,
    operation: &str,
    payload: &[u8],
) -> Result<Response, ApiError> {
    let store = &state.store;
    let current = now();
    let (kind, id, expiry) = match (caller.scope, operation) {
        (_, "enroll") => {
            let (id, expiry) = enroll(store, caller, payload, current)?;
            ("enrollment_submission", id, expiry)
        }
        (_, "activate") => return activate(state, caller, payload, current),
        (_, "revoke") => {
            let revoke: Revoke = serde_json::from_slice(payload).map_err(invalid)?;
            if !store
                .owns_browser(&revoke.fingerprint, &caller.owner, false)
                .map_err(internal)?
                || !store
                    .revoke_device(&revoke.fingerprint, Some(&caller.owner))
                    .map_err(internal)?
            {
                return Err(denied());
            }
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        (Scope::Sudo, "command") => {
            let request: RequestEnvelopeV1 = serde_json::from_slice(payload).map_err(invalid)?;
            request.validate_at(current).map_err(invalid)?;
            caller.check_recipients(
                store,
                request.sealed.iter().map(|r| r.device_fingerprint.as_str()),
            )?;
            inserted(
                store
                    .ingest_request(payload, &request, current)
                    .map_err(invalid)?,
                || queue_notification(state, &request),
            )?;
            ("decision", request.request_id, request.expires_at)
        }
        (Scope::Sudo, "auth") => {
            let request: AuthEnvelopeV1 = serde_json::from_slice(payload).map_err(invalid)?;
            request.validate_at(current).map_err(invalid)?;
            caller.check_recipients(
                store,
                request.sealed.iter().map(|r| r.device_fingerprint.as_str()),
            )?;
            inserted(
                store
                    .ingest_auth_request(payload, &request, current)
                    .map_err(invalid)?,
                || queue_auth_notification(state, &request),
            )?;
            ("auth_decision", request.request_id, request.expires_at)
        }
        (Scope::Tools, "tool") => {
            let request: ToolApprovalEnvelopeV1 =
                serde_json::from_slice(payload).map_err(invalid)?;
            request.validate_at(current).map_err(invalid)?;
            caller.check_recipients(
                store,
                request.sealed.iter().map(|r| r.device_fingerprint.as_str()),
            )?;
            inserted(
                store
                    .ingest_tool_request(payload, &request, current)
                    .map_err(invalid)?,
                || queue_tool_notification(state, &request.request_id),
            )?;
            ("tool_decision", request.request_id, request.expires_at)
        }
        _ => return Err(denied()),
    };
    Ok(long_poll(
        store.clone(),
        dispatch.changed.subscribe(),
        kind,
        id,
        expiry,
    ))
}

fn inserted(result: InsertResult, notify: impl FnOnce() -> Result<()>) -> Result<(), ApiError> {
    match result {
        InsertResult::Inserted => notify().map_err(internal),
        InsertResult::Identical => Ok(()),
        InsertResult::Conflict => Err(ApiError(StatusCode::CONFLICT)),
    }
}

fn long_poll(
    store: Arc<Store>,
    mut changed: watch::Receiver<()>,
    kind: &'static str,
    id: String,
    expiry: i64,
) -> Response {
    // Return headers only after the request is stored. Subscribing before
    // the first read catches even a decision made as headers are sent.
    // Dropping the HTTP body drops the wait without cancelling a decision.
    let reply = futures::stream::once(async move {
        let lifetime =
            Duration::from_secs(u64::try_from(expiry.saturating_sub(now())).unwrap_or_default());
        let wait = async {
            loop {
                if let Some(payload) = store.direct_reply(kind, &id)? {
                    return Ok::<_, anyhow::Error>(payload);
                }
                changed.changed().await?;
            }
        };
        tokio::time::timeout(lifetime, wait)
            .await
            .unwrap_or_else(|_| Ok(Vec::new()))
    });
    Response::new(Body::from_stream(reply))
}
