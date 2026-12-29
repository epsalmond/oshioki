//! Exercise the Axum handlers against a temporary `LocalAPI` socket. The only
//! simulated part of attribution is what the daemon knows about each address.
use super::*;
use crate::tests::{
    auth_envelope, command_envelope, health_state, test_device, webauthn_assertion_for,
};
use axum::{body::to_bytes, http::Request, middleware};
use oshioki_protocol::{
    AuthDecisionV1, DecisionV1, DenyV1, EnrollmentSubmissionV1, encode_base64url,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::UnixListener,
    task::JoinHandle,
};
use tower::ServiceExt as _;

const ID: &str = "direct-browser-approval";
const DEVICE_TOKEN: &str = "browser-token-012345678901234567890";
const ORIGIN: &str = "https://node.example.ts.net:18444";

async fn serve_whois(listener: UnixListener) {
    loop {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(socket);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let address = line
            .strip_prefix("GET /localapi/v0/whois?addr=")
            .unwrap()
            .split_once("%3A1234 ")
            .unwrap()
            .0
            .to_owned();
        loop {
            line.clear();
            if stream.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        let body = json!({
            "Node":{"StableID":format!("node-{address}"),"Addresses":[format!("{address}/32")]},
            "CapMap":{"github.com/epsalmond/oshioki":[{"sudo":address != "100.64.0.4", "tools":true}]}
        })
        .to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    }
}

struct Fixture {
    dir: std::path::PathBuf,
    tasks: [JoinHandle<()>; 2],
    app: Router,
    state: AppState,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new(name: &str) -> Self {
        let (dir, mut state) = health_state(name, 0, 0);
        let dispatch = Arc::new(Dispatch::default());
        state.transport = dispatch.clone();
        state.store.pin_transport(Some(ORIGIN)).unwrap();
        let path = dir.join("whois.sock");
        let socket = UnixListener::bind(&path).unwrap();
        let api = LocalApi::new(&path).unwrap();
        let app = crate::browser_routes()
            .merge(routes(api, dispatch))
            .layer(middleware::from_fn(crate::security_headers))
            .with_state(state.clone());
        Self {
            dir,
            app,
            tasks: [
                tokio::spawn(serve_whois(socket)),
                tokio::spawn(crate::verdict_worker(state.clone())),
            ],
            state,
        }
    }

    async fn post(&self, node: u8, token: &str, path: &str, value: &impl Serialize) -> Response {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/{path}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("x-forwarded-for", "100.64.0.2")
            .header("tailscale-user-login", "operator@example.com")
            .extension(Peer(format!("100.64.0.{node}:1234").parse().unwrap()))
            .body(Body::from(serde_json::to_vec(value).unwrap()))
            .unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn host(&self, path: &str, value: &impl Serialize) -> Response {
        self.post(
            2,
            &encode_base64url(&[1; 32]),
            &format!("tailscale/sudo/{path}"),
            value,
        )
        .await
    }

    async fn assert_other_owners_denied(&self, path: &str, value: &impl Serialize) {
        for (node, key, scope) in [(3, 1, "sudo"), (2, 2, "sudo"), (2, 1, "tools")] {
            let response = self
                .post(
                    node,
                    &encode_base64url(&[key; 32]),
                    &format!("tailscale/{scope}/{path}"),
                    value,
                )
                .await;
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{node} {key} {scope} {path}"
            );
        }
    }

    async fn enroll(&self) -> String {
        let intent = EnrollmentIntentV1 {
            version: 1,
            enrollment_id: ID.into(),
            reply_subject: format!("oshioki.enrollment.submission.{ID}"),
            secret_hash: encode_base64url(&[8; 32]),
            expires_at: now() + 60,
            owner_secret: None,
            activation_secret_hash: None,
        };
        let waiting = self.host("enroll", &intent).await;
        assert_eq!(waiting.status(), StatusCode::OK);
        self.assert_other_owners_denied("enroll", &intent).await;
        let mut device = test_device();
        device.api_token_hash = encode_base64url(&Sha256::digest(DEVICE_TOKEN.as_bytes()));
        let submission = crate::db::tests::browser_submission(ID, &device);
        self.state
            .store
            .submit_enrollment(ID, &submission, now())
            .unwrap();
        assert_eq!(reply::<EnrollmentSubmissionV1>(waiting).await, submission);
        let fingerprint = device.fingerprint.clone();
        let activation = ActivationV1 {
            version: 1,
            enrollment_id: ID.into(),
            device,
            activation_secret: None,
        };
        self.assert_other_owners_denied("activate", &activation)
            .await;
        assert_eq!(
            self.host("activate", &activation).await.status(),
            StatusCode::NO_CONTENT
        );
        fingerprint
    }
}

async fn reply<T: DeserializeOwned>(response: Response) -> T {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = tokio::time::timeout(
        Duration::from_secs(3),
        to_bytes(response.into_body(), 1024 * 1024),
    )
    .await
    .unwrap()
    .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn enrollment_is_bound_to_one_node_profile_and_grant_through_revocation() {
    let fixture = Fixture::new("direct-owner");
    let fingerprint = fixture.enroll().await;
    let command = command_envelope(ID, &fingerprint);
    fixture
        .assert_other_owners_denied("command", &command)
        .await;
    let revoke = json!({"fingerprint": fingerprint});
    fixture.assert_other_owners_denied("revoke", &revoke).await;
    assert_eq!(
        fixture.host("revoke", &revoke).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        fixture.host("command", &command).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn direct_activation_retry_requires_the_same_active_record_and_owner() {
    let fixture = Fixture::new("direct-repeat");
    let fingerprint = fixture.enroll().await;
    let mut device = test_device();
    device.api_token_hash = encode_base64url(&Sha256::digest(DEVICE_TOKEN.as_bytes()));
    let activation = ActivationV1 {
        version: 1,
        enrollment_id: ID.into(),
        device,
        activation_secret: None,
    };
    fixture
        .assert_other_owners_denied("activate", &activation)
        .await;
    assert_eq!(
        fixture.host("activate", &activation).await.status(),
        StatusCode::NO_CONTENT
    );
    let mut changed = json!(activation);
    changed["device"]["label"] = json!("different label");
    assert_eq!(
        fixture.host("activate", &changed).await.status(),
        StatusCode::BAD_REQUEST
    );
    let mut with_secret = activation.clone();
    with_secret.activation_secret = Some(oshioki_protocol::OwnerSecret([9; 32]));
    assert_eq!(
        fixture.host("activate", &with_secret).await.status(),
        StatusCode::BAD_REQUEST
    );
    let intent_with_policy = EnrollmentIntentV1 {
        version: 1,
        enrollment_id: "direct-reject-policy".into(),
        reply_subject: "oshioki.enrollment.submission.direct-reject-policy".into(),
        secret_hash: encode_base64url(&[8; 32]),
        expires_at: now() + 60,
        owner_secret: None,
        activation_secret_hash: Some(oshioki_protocol::OwnerSecret([9; 32]).sha256_hex()),
    };
    assert_eq!(
        fixture.host("enroll", &intent_with_policy).await.status(),
        StatusCode::BAD_REQUEST
    );
    let revoke = json!({"fingerprint": fingerprint});
    assert_eq!(
        fixture.host("revoke", &revoke).await.status(),
        StatusCode::NO_CONTENT
    );
    assert!(
        !fixture
            .host("activate", &activation)
            .await
            .status()
            .is_success()
    );
    assert_eq!(
        fixture
            .host("command", &command_envelope(ID, &fingerprint))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn concurrent_command_and_auth_only_receive_their_own_browser_decision() {
    let fixture = Fixture::new("direct-lanes");
    let fingerprint = fixture.enroll().await;
    let command = command_envelope(ID, &fingerprint);
    let response = fixture.host("command", &command).await;
    let command_reply = tokio::spawn(reply::<DecisionV1>(response));
    let response = fixture.host("auth", &auth_envelope(ID, &fingerprint)).await;
    let auth_reply = tokio::spawn(reply::<AuthDecisionV1>(response));
    let approval = webauthn_assertion_for(
        ID,
        &fingerprint,
        &fixture.state.origin,
        &fixture.state.rp_id,
    );
    let result = fixture
        .post(
            4,
            DEVICE_TOKEN,
            &format!("auth/{ID}/authenticate-webauthn"),
            &approval,
        )
        .await;
    assert_eq!(result.status(), StatusCode::ACCEPTED);
    assert_eq!(
        auth_reply.await.unwrap(),
        AuthDecisionV1::AuthenticateWebauthn(approval)
    );
    assert!(!command_reply.is_finished());
    let denial = DenyV1 {
        version: 1,
        request_id: ID.into(),
        device_fingerprint: fingerprint,
        signature: None,
    };
    let result = fixture
        .post(4, DEVICE_TOKEN, &format!("requests/{ID}/deny"), &denial)
        .await;
    assert_eq!(result.status(), StatusCode::ACCEPTED);
    assert_eq!(
        command_reply.await.unwrap(),
        DecisionV1::Deny(denial.clone())
    );
    // Recover the same verdict after disconnect, without re-notifying.
    let retry = fixture.host("command", &command).await;
    assert_eq!(reply::<DecisionV1>(retry).await, DecisionV1::Deny(denial));
}

#[tokio::test]
async fn direct_state_cannot_change_transports_or_origins() {
    let fixture = Fixture::new("direct-state");
    fixture.state.store.pin_transport(Some(ORIGIN)).unwrap();
    assert!(fixture.state.store.pin_transport(None).is_err());
    assert!(
        fixture
            .state
            .store
            .pin_transport(Some("https://elsewhere.example.ts.net"))
            .is_err()
    );
}

#[tokio::test]
async fn check_verifies_the_nodes_grant_without_starting_an_enrollment() {
    let fixture = Fixture::new("direct-check");
    let mut allowed = Vec::new();
    for (scope, node, expected) in [
        ("sudo", 2, StatusCode::OK),
        ("sudo", 4, StatusCode::FORBIDDEN),
        ("tools", 4, StatusCode::OK),
    ] {
        let request = Request::builder()
            .uri(format!("/api/v1/tailscale/{scope}/check"))
            .extension(Peer(format!("100.64.0.{node}:1234").parse().unwrap()))
            .body(Body::empty())
            .unwrap();
        let response = fixture.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            allowed.push(reply::<serde_json::Value>(response).await);
        }
    }
    crate::tests::assert_http_golden("tailscale-grant-checks-v1.json", &json!(allowed));
}
