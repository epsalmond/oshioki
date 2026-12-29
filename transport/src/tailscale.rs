//! Synchronous, brokerless browser approvals. A successful response header
//! confirms routing. Its body is the one decision (or enrollment submission).
//! The hook still verifies the original, unmodified protocol messages.

use crate::{
    BoxFuture, DecisionStream, HookProgress, HookTransport, HookTransportFailure, InboundMessage,
    InboundStream,
    nats::{auth_decision_for, command_decision_for},
};
use anyhow::{Context as _, Result, bail, ensure};
use futures::{StreamExt as _, stream};
use oshioki_protocol::{
    ActivationV1, AuthDecisionV1, DecisionV1, EnrollmentIntentV1, EnrollmentSubmissionV1,
    OwnerSecret, ToolApprovalDecisionV1, UacDecisionV1, encode_base64url,
};
use reqwest::{Client, Response, Url};
use std::{sync::Arc, time::Duration};
use tokio::time::{Instant, timeout_at};

const MAX_REPLY: usize = 1024 * 1024;
const CONNECTION_LIMIT: Duration = Duration::from_secs(5);
type Progress = Arc<dyn Fn(HookProgress) + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Sudo,
    Tools,
}

pub struct TailscaleTransport {
    client: Client,
    base: String,
    owner: OwnerSecret,
    scope: Scope,
}

fn is_node_name(host: &str) -> bool {
    let Some((node, tailnet)) = host
        .strip_suffix(".ts.net")
        .and_then(|name| name.split_once('.'))
    else {
        return false;
    };
    [node, tailnet].into_iter().all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub fn validate_origin(origin: &str) -> Result<()> {
    let url = Url::parse(origin).context("invalid Tailscale origin")?;
    ensure!(
        url.scheme() == "https"
            && url.origin().ascii_serialization() == origin
            && url.port() != Some(0)
            && url.host_str().is_some_and(is_node_name),
        "direct approvals need the canonical HTTPS origin of a Tailscale node"
    );
    Ok(())
}

fn unavailable(reason: &str) -> anyhow::Error {
    HookTransportFailure::Transport(reason.to_owned()).into()
}
fn expired() -> anyhow::Error {
    HookTransportFailure::Expired("Tailscale approval deadline reached".into()).into()
}

async fn receive(mut response: Response, deadline: Instant) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    loop {
        let chunk = timeout_at(deadline, response.chunk())
            .await
            .map_err(|_| expired())?
            .map_err(|_| unavailable("Tailscale reply interrupted"))?;
        let Some(chunk) = chunk else { break };
        if chunk.len() > MAX_REPLY - result.len() {
            return Err(unavailable("Tailscale reply too large"));
        }
        result.extend_from_slice(&chunk);
    }
    if result.is_empty() {
        return Err(expired());
    }
    Ok(result)
}

impl TailscaleTransport {
    pub fn new(origin: &str, owner: OwnerSecret, scope: Scope) -> Result<Self> {
        validate_origin(origin)?;
        // Use the same system trust store as enrollment and device lookups.
        // The sudo plugin and PAM both start the hook with a clean environment.
        // Select roots explicitly because workspace builds unify reqwest features.
        let client = Client::builder()
            .tls_built_in_root_certs(false)
            .tls_built_in_native_certs(true)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECTION_LIMIT)
            .build()?;
        let profile = match scope {
            Scope::Sudo => "sudo",
            Scope::Tools => "tools",
        };
        Ok(Self {
            client,
            base: format!("{origin}/api/v1/tailscale/{profile}"),
            owner,
            scope,
        })
    }

    async fn send(&self, operation: &str, body: Vec<u8>, deadline: Instant) -> Result<Response> {
        let response = self.post(operation, body, deadline).await?;
        Self::check_status(response)
    }

    async fn post(&self, operation: &str, body: Vec<u8>, deadline: Instant) -> Result<Response> {
        let request = self
            .client
            .post(format!("{}/{operation}", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .bearer_auth(encode_base64url(&self.owner.0))
            .body(body);
        timeout_at(
            deadline.min(Instant::now() + CONNECTION_LIMIT),
            request.send(),
        )
        .await
        .map_err(|_| unavailable("Tailscale server did not confirm delivery in time"))?
        .map_err(|_| unavailable("could not reach the Tailscale HTTPS server"))
    }

    fn check_status(response: Response) -> Result<Response> {
        if !response.status().is_success() {
            let message = match response.status().as_u16() {
                401 | 403 => "Tailscale did not authorize this node, host or enrollment",
                404 => "this server does not offer direct Tailscale approvals",
                409 => "Tailscale approval request conflicts with an existing record",
                _ => "Tailscale server could not route this request",
            };
            return Err(unavailable(message));
        }
        Ok(response)
    }

    async fn decision<T: Send + 'static>(
        &self,
        operation: &str,
        id: String,
        payload: Vec<u8>,
        timeout: Duration,
        progress: Progress,
        decode: fn(&[u8], &str) -> Option<T>,
    ) -> Result<DecisionStream<T>> {
        let deadline = Instant::now() + timeout;
        let response = self.send(operation, payload, deadline).await?;
        progress(HookProgress::RequestDelivered);
        Ok(Box::pin(stream::once(async move {
            decode(&receive(response, deadline).await?, &id)
                .ok_or_else(|| unavailable("invalid Tailscale decision"))
        })))
    }
}

impl HookTransport for TailscaleTransport {
    fn request_decision(
        &self,
        _: &str,
        id: &str,
        payload: Vec<u8>,
        timeout: Duration,
        browser: bool,
        progress: Progress,
    ) -> BoxFuture<'_, DecisionStream<DecisionV1>> {
        let id = id.to_owned();
        Box::pin(async move {
            if !browser || self.scope != Scope::Sudo {
                return Err(unavailable("direct sudo needs a browser enrollment"));
            }
            self.decision(
                "command",
                id,
                payload,
                timeout,
                progress,
                command_decision_for,
            )
            .await
        })
    }

    fn request_authentication(
        &self,
        _: &str,
        id: &str,
        payload: Vec<u8>,
        timeout: Duration,
        browser: bool,
        progress: Progress,
    ) -> BoxFuture<'_, DecisionStream<AuthDecisionV1>> {
        let id = id.to_owned();
        Box::pin(async move {
            if !browser || self.scope != Scope::Sudo {
                return Err(unavailable(
                    "direct authentication needs a browser enrollment",
                ));
            }
            self.decision("auth", id, payload, timeout, progress, auth_decision_for)
                .await
        })
    }

    fn request_uac(
        &self,
        _: &str,
        _: &str,
        _: Vec<u8>,
        _: Duration,
        _: bool,
        _: Progress,
    ) -> BoxFuture<'_, DecisionStream<UacDecisionV1>> {
        Box::pin(async {
            Err(unavailable(
                "Windows UAC elevation approvals require the broker transport",
            ))
        })
    }

    fn request_tool_approval(
        &self,
        id: &str,
        payload: Vec<u8>,
        timeout: Duration,
        progress: Progress,
    ) -> BoxFuture<'_, ToolApprovalDecisionV1> {
        let id = id.to_owned();
        Box::pin(async move {
            ensure!(self.scope == Scope::Tools, "expected a tool profile");
            let deadline = Instant::now() + timeout;
            let response = self.send("tool", payload, deadline).await?;
            progress(HookProgress::RequestDelivered);
            let decision: ToolApprovalDecisionV1 =
                serde_json::from_slice(&receive(response, deadline).await?)?;
            ensure!(decision.request_id() == id, "tool decision ID mismatch");
            Ok(decision)
        })
    }

    fn publish_enrollment_intent(
        &self,
        intent: &EnrollmentIntentV1,
    ) -> BoxFuture<'_, InboundStream> {
        let mut intent = intent.clone();
        Box::pin(async move {
            ensure!(
                intent.owner_secret.take().as_ref() == Some(&self.owner),
                "enrollment owner changed"
            );
            intent.activation_secret_hash = None;
            intent.validate()?;
            let remaining = intent
                .expires_at
                .saturating_sub(time::OffsetDateTime::now_utc().unix_timestamp());
            let deadline =
                Instant::now() + Duration::from_secs(u64::try_from(remaining.clamp(0, 300))?);
            let response = self
                .send("enroll", serde_json::to_vec(&intent)?, deadline)
                .await?;
            let replies: InboundStream = Box::pin(
                stream::once(async move {
                    receive(response, deadline)
                        .await
                        .ok()
                        .map(|payload| InboundMessage {
                            subject: intent.reply_subject,
                            payload,
                        })
                })
                .filter_map(std::future::ready),
            );
            Ok(replies)
        })
    }

    fn await_submission(
        &self,
        id: &str,
        mut replies: InboundStream,
        deadline: Instant,
    ) -> BoxFuture<'_, EnrollmentSubmissionV1> {
        let id = id.to_owned();
        Box::pin(async move {
            let message = timeout_at(deadline, replies.next())
                .await
                .context("enrollment timed out")?
                .context("Tailscale enrollment closed without a submission")?;
            let submission: EnrollmentSubmissionV1 = serde_json::from_slice(&message.payload)?;
            ensure!(submission.enrollment_id() == id, "enrollment ID mismatch");
            ensure!(
                matches!(submission, EnrollmentSubmissionV1::Webauthn(_)),
                "direct enrollment requires a browser"
            );
            Ok(submission)
        })
    }

    fn publish_activation(&self, activation: &ActivationV1) -> BoxFuture<'_, ()> {
        let mut activation = activation.clone();
        activation.activation_secret = None;
        Box::pin(async move {
            // Only activation is idempotent under the same owner and exact
            // record. Retry once if no HTTP response arrived. An explicit
            // refusal is final, and the hook still verifies the stored record.
            let payload = serde_json::to_vec(&activation)?;
            let deadline = Instant::now() + CONNECTION_LIMIT * 2;
            let response = match self.post("activate", payload.clone(), deadline).await {
                Ok(response) => response,
                Err(_) => self.post("activate", payload, deadline).await?,
            };
            Self::check_status(response)?;
            Ok(())
        })
    }

    fn revoke(&self, fingerprint: &str, owner: Option<OwnerSecret>) -> BoxFuture<'_, ()> {
        let payload = serde_json::to_vec(&serde_json::json!({"fingerprint": fingerprint}));
        Box::pin(async move {
            ensure!(
                owner.as_ref() == Some(&self.owner),
                "missing Tailscale enrollment owner"
            );
            self.send("revoke", payload?, Instant::now() + CONNECTION_LIMIT)
                .await?;
            Ok(())
        })
    }

    fn watch_requests(&self) -> BoxFuture<'_, InboundStream> {
        Box::pin(async { bail!("direct Tailscale requests are private to enrolled browsers") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn activation_retries_a_lost_response_but_never_a_refusal() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let activation = ActivationV1 {
            version: 1,
            enrollment_id: "test-invitation".into(),
            device: oshioki_protocol::DevicePublicRecordV1 {
                version: 1,
                kind: oshioki_protocol::DeviceKindV1::Webauthn,
                fingerprint: "test-device".into(),
                credential_id: "test-id".into(),
                credential_public_key: "test-key".into(),
                box_public_key: "test-box".into(),
                label: "test".into(),
                api_token_hash: "test-hash".into(),
                sign_count: 0,
                active: true,
            },
            activation_secret: None,
        };
        for lose_first in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let transport = TailscaleTransport {
                client: Client::builder().no_proxy().build().unwrap(),
                base: format!("http://{}", listener.local_addr().unwrap()),
                owner: OwnerSecret([7; 32]),
                scope: Scope::Sudo,
            };
            let expected = serde_json::to_vec(&activation).unwrap();
            let server = async {
                for attempt in 0..2 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut message = Vec::new();
                    while !message.ends_with(&expected) {
                        assert!(stream.read_buf(&mut message).await.unwrap() > 0);
                        assert!(message.len() < 4096);
                    }
                    assert!(message.starts_with(b"POST /activate HTTP/1.1\r\n"));
                    if lose_first && attempt == 0 {
                        // The server committed this exact record but its reply was lost.
                        continue;
                    }
                    let status = if lose_first {
                        "204 No Content"
                    } else {
                        "403 Forbidden"
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    stream.write_all(reply.as_bytes()).await.unwrap();
                    break;
                }
            };
            let call = async {
                let result = transport.publish_activation(&activation).await;
                assert_eq!(result.is_ok(), lose_first);
                if !lose_first {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("did not authorize")
                    );
                }
            };
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(call, server) })
                .await
                .unwrap();
        }
    }

    #[test]
    fn direct_origin_must_be_canonical_and_private() {
        for bad in [
            "http://host.example.ts.net",
            "https://host.example.test",
            "https://example.ts.net",
            "https://a.b.c.ts.net",
            "https://node..ts.net",
            "https://-node.example.ts.net",
            "https://node.example-.ts.net",
            "https://node_two.example.ts.net",
            "https://node.example.ts.net:0",
            "https://node.example.ts.net:443",
            "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.ts.net",
            "https://host.example.ts.net.other.test",
            "https://user@host.example.ts.net",
            "https://host.example.ts.net/path",
            "https://host.example.ts.net?secret",
            "https://host.example.ts.net#secret",
            "https://127.0.0.1",
        ] {
            assert!(validate_origin(bad).is_err(), "{bad}");
        }
        for good in [
            "https://host.example.ts.net",
            "https://host.example.ts.net:18444",
            "https://a.b.ts.net",
            "https://node-2.tail-1.ts.net:65535",
        ] {
            validate_origin(good).unwrap();
        }
    }

    #[tokio::test]
    async fn request_uac_fails_closed_on_direct_tailscale_transport() {
        let transport = TailscaleTransport {
            client: Client::builder().no_proxy().build().unwrap(),
            base: "https://host.example.ts.net/api/v1/tailscale/sudo".into(),
            owner: OwnerSecret([7; 32]),
            scope: Scope::Sudo,
        };
        let Err(error) = transport
            .request_uac(
                "win-host",
                "uac-1",
                Vec::new(),
                Duration::from_secs(1),
                true,
                Arc::new(|_| {}),
            )
            .await
        else {
            panic!("expected direct Tailscale transport to reject UAC requests");
        };
        assert!(error.to_string().contains("broker transport"));
    }
}
