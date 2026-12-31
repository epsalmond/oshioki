//! The seam between oshioki and how its messages travel. A transport owns
//! connections, subject selection, and delivery semantics; what travels on
//! those subjects, the v1 JSON envelopes and the sealed bodies inside them,
//! is defined by `oshioki-protocol` and is identical on every transport.
//! `OSHIOKI_TRANSPORT` selects the backend at startup; `nats` is the default
//! and the direct HTTPS client is available with the `tailscale` feature.

#[cfg(feature = "direct")]
pub mod direct;
pub mod https;
pub mod mock;
pub mod nats;
pub mod releases;
#[cfg(feature = "tailscale")]
pub mod tailscale;

use std::pin::Pin;
use std::{error::Error as StdError, fmt};

use anyhow::Result;
use futures::Stream;

pub use mock::MockTransport;
pub use nats::NatsTransport;
use oshioki_protocol::{
    ActivationV1, DecisionV1, EnrollmentIntentV1, EnrollmentSubmissionV1, ToolApprovalDecisionV1,
    UacDecisionV1, auth_v1::AuthDecisionV1,
};

/// A transport reports these control-plane milestones before a verdict. A
/// delivery receipt proves that the relay durably routed a request to an
/// active browser recipient; an agent acknowledgement proves that the agent
/// or browser has actually received it. Neither receipt authorizes sudo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookProgress {
    /// The transport could not establish or deliver the request.
    TransportFailed(String),
    /// The transport is present, but its agent did not acknowledge the
    /// request before the short liveness deadline.
    DaemonNotResponding(String),
    /// The relay durably routed the request to an active browser recipient,
    /// but that browser has not opened it yet.
    RequestDelivered,
    /// The agent or browser acknowledged receipt and the hook is waiting for
    /// the signed decision.
    WaitingForApproval,
    /// A peer responded with a malformed control message. This is a terminal
    /// protocol failure, not a transport outage.
    ProtocolFailed(String),
}

/// Typed failures that leave the password branch eligible in the sudo
/// plugin. The hook keeps its verified denials as ordinary errors, so an
/// outer context string cannot turn them into fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookTransportFailure {
    Transport(String),
    Daemon(String),
    Expired(String),
    /// A message that arrived did not decode as any control message this
    /// build recognizes: version skew, a truncated frame, or a bug -- never
    /// evidence that the request was answered. Per issue #68 this is a local
    /// fault like a dropped connection, not a denial, so it leaves the
    /// password branch eligible exactly as the other variants here do. The
    /// sudo command and authentication waits no longer produce it: anyone
    /// with publish rights on a request's reply subjects could send such a
    /// message, so those waits skip it instead of ending on it. The browser
    /// tool-approval lane still does.
    Protocol(String),
}

impl fmt::Display for HookTransportFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(detail) => write!(formatter, "transport failed: {detail}"),
            Self::Daemon(detail) => write!(formatter, "daemon not responding: {detail}"),
            Self::Expired(detail) => write!(formatter, "approval expired: {detail}"),
            Self::Protocol(detail) => write!(formatter, "protocol decode failed: {detail}"),
        }
    }
}

impl StdError for HookTransportFailure {}

/// A publish failure that retrying the same payload on the same subject can
/// never fix (such as exceeding the broker's max payload limit or an invalid
/// NATS subject). Outbox workers abandon the row rather than stalling the
/// queue forever.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermanentPublishError(pub String);

impl fmt::Display for PermanentPublishError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "permanent publish error: {}", self.0)
    }
}

impl StdError for PermanentPublishError {}

/// Returns true when any cause in `error` is a [`PermanentPublishError`].
pub fn is_permanent_publish_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(<dyn StdError + 'static>::is::<PermanentPublishError>)
}

/// A boxed future the traits hand back, so they stay object-safe: hook and
/// server hold `Box<dyn ...Transport>` and dynamic dispatch needs `Pin<Box>`
/// here, not `impl Future` in the method position.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// The candidate decisions for one request, in arrival order.
///
/// A transport yields only messages that decode as the expected decision
/// type for the expected request ID. Everything else on the reply subject is
/// skipped. The hook still verifies each candidate and keeps reading when
/// verification fails, so the first *valid* decision wins: an unprivileged
/// publisher cannot end the request by sending something malformed or
/// forged. The stream ends with one error when the deadline passes
/// ([`HookTransportFailure::Expired`]) or the subscription closes
/// ([`HookTransportFailure::Daemon`]), then yields `None`.
pub type DecisionStream<T> = Pin<Box<dyn Stream<Item = Result<T>> + Send>>;

/// What the hook needs from a transport: one sudo decision round trip and
/// the enrollment/revocation lanes. Production hooks run exactly one of
/// these per process, so the trait is object-safe and the hook holds a
/// `Box<dyn HookTransport>`.
pub trait HookTransport: Send + Sync {
    /// Publishes the sealed request for `host`, waits for its liveness
    /// receipt, and returns the decisions that arrive for `request_id` until
    /// `timeout` (measured from the call) fires. The browser flag comes from
    /// the hook's trusted pinned registry and permits the server's delivery
    /// receipt to extend the short native liveness wait. See
    /// [`DecisionStream`] for what the stream yields.
    fn request_decision(
        &self,
        host: &str,
        request_id: &str,
        payload: Vec<u8>,
        timeout: std::time::Duration,
        has_browser_recipient: bool,
        progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
    ) -> BoxFuture<'_, DecisionStream<DecisionV1>>;

    /// Publishes the sealed contextual sudo authentication envelope for
    /// `host` on the separate authentication lane and returns the
    /// [`AuthDecisionV1`] candidates for `request_id` until `timeout`. The
    /// lane is deliberately distinct from `request_decision`: an
    /// authentication verdict is never a command approval and the two must
    /// not share a subject namespace for the request itself.
    fn request_authentication(
        &self,
        host: &str,
        request_id: &str,
        payload: Vec<u8>,
        timeout: std::time::Duration,
        has_browser_recipient: bool,
        progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
    ) -> BoxFuture<'_, DecisionStream<AuthDecisionV1>>;

    /// Publishes the sealed Windows UAC elevation envelope for `host` on the
    /// separate `oshioki.uac.<host>` lane and returns the [`UacDecisionV1`]
    /// candidates for `request_id` until `timeout`.
    fn request_uac(
        &self,
        host: &str,
        request_id: &str,
        payload: Vec<u8>,
        timeout: std::time::Duration,
        has_browser_recipient: bool,
        progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
    ) -> BoxFuture<'_, DecisionStream<UacDecisionV1>>;

    /// Publishes one browser-only tool approval request on its isolated lane
    /// and waits for the first terminal signed decision until `timeout`.
    /// This path never subscribes to or publishes on native Mac approval
    /// subjects.
    fn request_tool_approval(
        &self,
        request_id: &str,
        payload: Vec<u8>,
        timeout: std::time::Duration,
        progress: std::sync::Arc<dyn Fn(HookProgress) + Send + Sync>,
    ) -> BoxFuture<'_, ToolApprovalDecisionV1>;

    /// Publishes the enrollment intent, confirming server-side delivery
    /// before returning. Returns the pre-publish reply subscription so the
    /// caller can hand it to `await_submission`: dropping it here would
    /// lose the reply, so the caller owns it.
    fn publish_enrollment_intent(
        &self,
        intent: &EnrollmentIntentV1,
    ) -> BoxFuture<'_, InboundStream>;

    /// Waits for the device's submission on the reply stream opened by
    /// `publish_enrollment_intent`, bound by `submission_deadline`. Legal
    /// only on a stream that call returned: the subscription must predate
    /// the intent or the reply can race past it.
    fn await_submission(
        &self,
        enrollment_id: &str,
        reply_stream: InboundStream,
        submission_deadline: tokio::time::Instant,
    ) -> BoxFuture<'_, EnrollmentSubmissionV1>;

    /// Publishes the activation for an enrolled device.
    fn publish_activation(&self, activation: &ActivationV1) -> BoxFuture<'_, ()>;

    /// Wait for processing, including a refusal when the owner differs.
    /// Check the public record separately to learn whether it is active.
    fn revoke(
        &self,
        fingerprint: &str,
        owner: Option<oshioki_protocol::OwnerSecret>,
    ) -> BoxFuture<'_, ()>;

    /// Streams one delivery per approval request, as `oshioki watch` prints
    /// them, until the stream is dropped. The stream yields raw request
    /// subjects so a terminal viewer can show hosts.
    fn watch_requests(&self) -> BoxFuture<'_, InboundStream>;
}

/// One inbound core pub/sub delivery with its physical subject, so handlers
/// can strip a known prefix to recover a fingerprint
/// (`oshioki.device.revoke.<fingerprint>`), as today.
pub struct InboundMessage {
    pub subject: String,
    pub payload: Vec<u8>,
}

/// The acknowledgement one message-carrying future resolves to. `Send`-boxed
/// (rather than `async fn` on a trait) so the single-use ack handles stay
/// move-safe through the store-transaction boundary.
pub type AckFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// Which acknowledgement a delivery resolves to: `Term` rejects the message
/// permanently so it never redelivers, `Ok` accepts it with server-side
/// confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ack {
    Term,
    Ok,
}

/// Builds a delivery's one acknowledgement on demand, so only the arm the
/// consumer actually reaches is ever constructed.
pub type AckFn = Box<dyn FnOnce(Ack) -> AckFuture + Send>;

/// One durable request-stream delivery. `ack` is single-use: calling it
/// consumes the message's acknowledgement exactly once.
pub struct JetStreamMessage {
    /// Original NATS subject attached to the durable delivery.
    pub subject: String,
    pub payload: Vec<u8>,
    pub ack: AckFn,
}

/// What the server needs from a transport: the durable request source plus
/// plain subscribe/publish for the enrollment, verdict, and revocation lanes.
pub trait ServerTransport: Send + Sync {
    /// Direct HTTPS handles requests and enrollment in its HTTP routes.
    fn direct(&self) -> bool {
        false
    }

    /// Opens the durable request source. The stream yields one batch per
    /// delivery; batches stay one message each, matching today's consumer.
    /// The liveness heartbeat stays in the server, not here.
    fn requests(&self) -> BoxFuture<'_, RequestStream>;

    /// Subscribes to one subject (wildcards allowed) until the stream is
    /// dropped.
    fn subscribe(&self, subject: &str) -> BoxFuture<'_, InboundStream>;

    /// Publishes one payload on `subject` and confirms server-side delivery
    /// before returning (publish then flush).
    fn publish(&self, subject: String, payload: Vec<u8>) -> BoxFuture<'_, ()>;
}

/// The durable request source `ServerTransport::requests` opens: one batch
/// per delivery, one message per batch.
pub type RequestStream = Pin<Box<dyn Stream<Item = Result<Vec<JetStreamMessage>>> + Send>>;

/// One open subscription `ServerTransport::subscribe` yields.
pub type InboundStream = Pin<Box<dyn Stream<Item = InboundMessage> + Send>>;
