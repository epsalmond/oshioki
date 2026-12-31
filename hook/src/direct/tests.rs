use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use oshioki_protocol::{
    AliveV1, ApproveNativeV1, AuthApproveNativeV1, AuthDecisionV1, AuthEnvelopeV1, DecisionV1,
    DeviceRegistryV1, RequestEnvelopeV1, SealedDeviceBodyV1, approve_challenge, auth_challenge,
    unseal_v1,
};
use oshioki_transport::direct::accept;
use p256::ecdsa::{SigningKey, signature::Signer as _};
use tokio::{net::TcpListener, task::JoinHandle};
use x25519_dalek::StaticSecret;

use super::*;
use crate::{
    CHECK_RC_DENIED, CHECK_RC_UNAVAILABLE, build_synthetic_request, check_error_exit_code,
    execute_auth_request_at, execute_request_at, tests::deny_for, tests::private_socket_test_dir,
    write_registry_to,
};

const MAC_BOX: [u8; 32] = [52; 32];

/// A host with one paired Mac, a direct route to a loopback port, and a
/// broker that only counts who comes by.
struct Host {
    directory: PathBuf,
    device: DevicePublicRecordV1,
    mac: TcpListener,
    broker: Arc<AtomicUsize>,
    counter: JoinHandle<()>,
    requester_key: [u8; 32],
}

impl Drop for Host {
    fn drop(&mut self) {
        self.counter.abort();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn signing() -> SigningKey {
    SigningKey::from_slice(&[51; 32]).unwrap()
}

fn mac_device(signing: &SigningKey, label: &str) -> DevicePublicRecordV1 {
    let public = signing
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let box_key = Secret::from_bytes(MAC_BOX).public_key();
    let credential_id = oshioki_protocol::native_credential_id(&public);
    let device = DevicePublicRecordV1 {
        version: VERSION_V1,
        kind: DeviceKindV1::SecureEnclave,
        fingerprint: oshioki_protocol::device_fingerprint(&credential_id, &public, &box_key),
        credential_id: URL_SAFE_NO_PAD.encode(&credential_id),
        credential_public_key: URL_SAFE_NO_PAD.encode(&public),
        box_public_key: URL_SAFE_NO_PAD.encode(box_key),
        label: label.into(),
        api_token_hash: URL_SAFE_NO_PAD.encode([33; 32]),
        sign_count: 0,
        active: true,
    };
    device.validate().unwrap();
    device
}

fn pin(directory: &Path, devices: Vec<DevicePublicRecordV1>) {
    write_registry_to(
        directory,
        &DeviceRegistryV1 {
            version: VERSION_V1,
            devices,
        },
    )
    .unwrap();
}

async fn host() -> Host {
    let directory = private_socket_test_dir();
    let device = mac_device(&signing(), "test Mac");
    pin(&directory, vec![device.clone()]);
    let nats = TcpListener::bind("127.0.0.1:0").await.unwrap();
    fs::write(
        directory.join("config.env"),
        format!("NATS_URL=nats://{}\n", nats.local_addr().unwrap()),
    )
    .unwrap();
    let broker = Arc::new(AtomicUsize::new(0));
    let visits = Arc::clone(&broker);
    let counter = tokio::spawn(async move {
        while nats.accept().await.is_ok() {
            visits.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mac = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = mac.local_addr().unwrap().to_string().parse().unwrap();
    let record = setup(&directory, &address, None).unwrap();
    Host {
        requester_key: record.key().unwrap(),
        directory,
        device,
        mac,
        broker,
        counter,
    }
}

type MacChannel = Channel<TcpStream>;

impl Host {
    async fn connected(&self) -> MacChannel {
        let (stream, _) = self.mac.accept().await.unwrap();
        let offer = accept(stream, &Secret::from_bytes(MAC_BOX)).await.unwrap();
        assert_eq!(offer.requester(), &self.requester_key);
        offer.admit().await.unwrap()
    }

    /// Runs one command request against `mac` and returns its exit code.
    fn command(&self, mac: impl Future<Output = ()>) -> impl Future<Output = (i32, String)> {
        let request = execute_request_at(
            build_synthetic_request(),
            Duration::from_secs(20),
            &self.directory,
            false,
        );
        Box::pin(async move {
            let (result, ()) = tokio::join!(request, mac);
            outcome(&result)
        })
    }

    fn authentication(&self, mac: impl Future<Output = ()>) -> impl Future<Output = (i32, String)> {
        let request = execute_auth_request_at(
            crate::auth_tests::auth_request(),
            Duration::from_secs(20),
            &self.directory,
            None,
        );
        Box::pin(async move {
            let (result, ()) = tokio::join!(request, mac);
            outcome(&result)
        })
    }

    fn broker_visits(&self) -> usize {
        self.broker.load(Ordering::SeqCst)
    }
}

fn outcome(result: &Result<()>) -> (i32, String) {
    match result {
        Ok(()) => (0, String::new()),
        Err(error) => (check_error_exit_code(error), format!("{error:#}")),
    }
}

fn unsealed(bodies: &[SealedDeviceBodyV1]) -> Vec<u8> {
    unseal_v1(&bodies[0], &StaticSecret::from(MAC_BOX)).unwrap()
}

/// Reads a command envelope, acknowledges it and waits for the confirmation.
async fn take_command(channel: &mut MacChannel) -> (String, Vec<u8>) {
    let bytes = channel.receive(usize::MAX >> 1).await.unwrap().unwrap();
    let envelope: RequestEnvelopeV1 = serde_json::from_slice(&bytes).unwrap();
    let raw = unsealed(&envelope.sealed);
    confirm(channel, &envelope.request_id).await;
    (envelope.request_id, raw)
}

async fn confirm(channel: &mut MacChannel, request_id: &str) {
    reply(channel, &AliveV1::for_request(request_id)).await;
    let bytes = channel.receive(1024).await.unwrap().unwrap();
    assert_eq!(
        DirectControlV1::parse(&bytes),
        Some(DirectControlV1::commit(request_id))
    );
}

async fn reply(channel: &mut MacChannel, message: &impl Serialize) {
    channel
        .send(&serde_json::to_vec(message).unwrap())
        .await
        .unwrap();
}

fn sign(key: &SigningKey, challenge: &[u8]) -> String {
    let signature: p256::ecdsa::Signature = key.sign(challenge);
    URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())
}

fn approval(
    key: &SigningKey,
    device: &DevicePublicRecordV1,
    request_id: &str,
    raw: &[u8],
) -> DecisionV1 {
    DecisionV1::ApproveNative(ApproveNativeV1 {
        version: VERSION_V1,
        request_id: request_id.into(),
        device_fingerprint: device.fingerprint.clone(),
        signature: sign(key, &approve_challenge(raw)),
    })
}

#[tokio::test]
async fn a_direct_mac_approves_and_the_broker_never_hears_of_it() {
    let host = host().await;
    let (code, error) = host
        .command(async {
            let mut channel = host.connected().await;
            let (id, raw) = take_command(&mut channel).await;
            // A kind a newer agent might add says nothing.
            reply(&mut channel, &serde_json::json!({"type": "later"})).await;
            reply(&mut channel, &approval(&signing(), &host.device, &id, &raw)).await;
        })
        .await;
    assert_eq!(code, 0, "{error}");
    assert_eq!(host.broker_visits(), 0);
}

#[tokio::test]
async fn a_direct_mac_authenticates() {
    let host = host().await;
    let (code, error) = host
        .authentication(async {
            let mut channel = host.connected().await;
            let bytes = channel.receive(usize::MAX >> 1).await.unwrap().unwrap();
            let envelope: AuthEnvelopeV1 = serde_json::from_slice(&bytes).unwrap();
            let raw = unsealed(&envelope.sealed);
            confirm(&mut channel, &envelope.request_id).await;
            let decision = AuthDecisionV1::AuthenticateNative(AuthApproveNativeV1 {
                version: oshioki_protocol::AUTH_WIRE_VERSION,
                request_id: envelope.request_id,
                device_fingerprint: host.device.fingerprint.clone(),
                signature: sign(&signing(), &auth_challenge(&raw)),
            });
            reply(&mut channel, &decision).await;
        })
        .await;
    assert_eq!(code, 0, "{error}");
    assert_eq!(host.broker_visits(), 0);
}

#[tokio::test]
async fn only_a_signed_denial_denies() {
    let host = host().await;
    let (code, error) = host
        .command(async {
            let mut channel = host.connected().await;
            let (id, _) = take_command(&mut channel).await;
            let denial = DecisionV1::Deny(deny_for(&signing(), &id, &host.device));
            reply(&mut channel, &denial).await;
        })
        .await;
    assert_eq!(code, CHECK_RC_DENIED, "{error}");

    let (code, error) = host
        .command(async {
            let mut channel = host.connected().await;
            let (id, _) = take_command(&mut channel).await;
            let mut denial = deny_for(&signing(), &id, &host.device);
            denial.signature = None;
            reply(&mut channel, &DecisionV1::Deny(denial)).await;
        })
        .await;
    assert_eq!(code, CHECK_RC_UNAVAILABLE, "{error}");
    assert_eq!(host.broker_visits(), 0);
}

/// The channel proves who talks, never what is allowed. Even the paired Mac's
/// own connection cannot approve without its signing key.
#[tokio::test]
async fn the_channel_alone_approves_nothing() {
    let host = host().await;
    let other = SigningKey::from_slice(&[53; 32]).unwrap();
    for case in 0..3 {
        let (code, error) = host
            .command(async {
                let mut channel = host.connected().await;
                let (id, raw) = take_command(&mut channel).await;
                let decision = match case {
                    0 => approval(&other, &host.device, &id, &raw),
                    1 => approval(&signing(), &host.device, &id, b"another request"),
                    _ => approval(&signing(), &host.device, "another-id", &raw),
                };
                reply(&mut channel, &decision).await;
            })
            .await;
        assert_eq!(code, CHECK_RC_UNAVAILABLE, "case {case}: {error}");
    }
    assert_eq!(host.broker_visits(), 0);
}

/// Once the Mac may have asked somebody, nothing else asks.
#[tokio::test]
async fn a_mac_that_goes_away_after_the_confirmation_is_unavailable() {
    let host = host().await;
    let vanish = || async {
        let mut channel = host.connected().await;
        take_command(&mut channel).await;
    };
    let (code, error) = host.command(vanish()).await;
    assert_eq!(code, CHECK_RC_UNAVAILABLE, "{error}");
    assert!(error.contains("without a decision"), "{error}");

    let (code, error) = host
        .command(async {
            let mut channel = host.connected().await;
            take_command(&mut channel).await;
            channel.send(b"not a decision").await.unwrap();
        })
        .await;
    assert_eq!(code, CHECK_RC_UNAVAILABLE, "{error}");
    assert_eq!(host.broker_visits(), 0);
}

#[tokio::test]
async fn a_mac_that_never_took_the_request_leaves_it_to_the_broker() {
    let host = host().await;
    let mut visits = 0;
    for (case, expected) in [
        ("closes", "does not allow this host's key"),
        ("strange program", "another program"),
        ("refuses", "too many requests are waiting"),
        ("hangs up", "closed without an acknowledgement"),
        ("answers early", "before the acknowledgement"),
        ("other request", "invalid alive acknowledgement"),
    ] {
        let mac = async {
            if case == "closes" {
                drop(host.mac.accept().await.unwrap());
                return;
            }
            if case == "strange program" {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let (mut stream, _) = host.mac.accept().await.unwrap();
                stream.write_all(&[0, 48]).await.unwrap();
                stream.write_all(&[1; 48]).await.unwrap();
                // All it ever sees is the start of a handshake it cannot read.
                let mut seen = Vec::new();
                stream.read_to_end(&mut seen).await.unwrap();
                assert_eq!(seen.len(), 99);
                return;
            }
            let mut channel = host.connected().await;
            let bytes = channel.receive(usize::MAX >> 1).await.unwrap().unwrap();
            let envelope: RequestEnvelopeV1 = serde_json::from_slice(&bytes).unwrap();
            match case {
                "refuses" => reply(&mut channel, &DirectControlV1::refused(REFUSED_BUSY)).await,
                "answers early" => {
                    let raw = unsealed(&envelope.sealed);
                    let decision = approval(&signing(), &host.device, &envelope.request_id, &raw);
                    reply(&mut channel, &decision).await;
                }
                "other request" => reply(&mut channel, &AliveV1::for_request("other")).await,
                _ => {}
            }
        };
        let progress: Arc<dyn Fn(HookProgress) + Send + Sync> = Arc::new(|_| {});
        let request = build_synthetic_request();
        let raw = request.raw_json().unwrap();
        let devices = [host.device.clone()];
        let envelope = crate::seal_request(&request, &raw, &devices).unwrap();
        let payload = serde_json::to_vec(&envelope).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let asked = ask(
            &host.directory,
            &request.request_id,
            &payload,
            deadline,
            &devices,
            &progress,
        );
        let (outcome, ()) = tokio::join!(asked, mac);
        let Outcome::Skipped { reason, .. } = outcome else {
            panic!("{case}: {outcome:?}")
        };
        assert!(reason.contains(expected), "{case}: {reason}");
    }
    // The same at the level of a whole request, on both lanes.
    let refuse = || async { drop(host.mac.accept().await.unwrap()) };
    for authentication in [false, true] {
        let (code, error) = if authentication {
            host.authentication(refuse()).await
        } else {
            host.command(refuse()).await
        };
        assert_eq!(code, CHECK_RC_UNAVAILABLE, "{error}");
        visits += 1;
        assert_eq!(host.broker_visits(), visits, "{error}");
    }
}

/// A port that accepts and never answers stands in for a Mac that is asleep.
#[tokio::test]
async fn a_silent_mac_costs_two_seconds() {
    let host = host().await;
    let progress: Arc<dyn Fn(HookProgress) + Send + Sync> = Arc::new(|_| {});
    let started = std::time::Instant::now();
    let outcome = ask(
        &host.directory,
        "req-1",
        b"{}",
        Instant::now() + Duration::from_secs(20),
        std::slice::from_ref(&host.device),
        &progress,
    )
    .await;
    let elapsed = started.elapsed();
    let Outcome::Skipped { reason, .. } = outcome else {
        panic!("{outcome:?}")
    };
    assert!(reason.contains("off or asleep"), "{reason}");
    assert!(elapsed >= CONNECT_BUDGET, "{elapsed:?}");
    assert!(
        elapsed < CONNECT_BUDGET + Duration::from_millis(700),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn a_revoked_mac_and_damaged_settings_switch_off_only_this_route() {
    let host = host().await;
    let path = host.directory.join(FILE);
    let good = fs::read(&path).unwrap();
    let never = std::future::pending::<()>;
    let mut visits = 0;
    for case in ["permissions", "garbage", "version", "revoked"] {
        match case {
            "permissions" => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            }
            "garbage" => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                fs::write(&path, "{").unwrap();
            }
            "version" => {
                let text = String::from_utf8(good.clone()).unwrap();
                fs::write(&path, text.replace("\"version\": 1", "\"version\": 9")).unwrap();
            }
            _ => {
                fs::write(&path, &good).unwrap();
                let other = SigningKey::from_slice(&[54; 32]).unwrap();
                pin(&host.directory, vec![mac_device(&other, "new Mac")]);
            }
        }
        assert!(configured(&host.directory));
        let request = execute_request_at(
            build_synthetic_request(),
            Duration::from_secs(20),
            &host.directory,
            false,
        );
        let result = tokio::select! {
            result = request => result,
            () = never() => unreachable!(),
        };
        let (code, error) = outcome(&result);
        assert_eq!(code, CHECK_RC_UNAVAILABLE, "{case}: {error}");
        visits += 1;
        assert_eq!(host.broker_visits(), visits, "{case}: {error}");
    }
}

#[tokio::test]
async fn a_host_can_have_the_direct_route_alone() {
    let host = host().await;
    fs::write(host.directory.join("config.env"), "").unwrap();
    let (code, error) = host
        .command(async { drop(host.mac.accept().await.unwrap()) })
        .await;
    assert_eq!(code, CHECK_RC_UNAVAILABLE);
    assert!(error.contains("direct Mac"), "{error}");
    assert!(error.contains("no NATS fallback configured"), "{error}");
}

#[tokio::test]
async fn setup_keeps_the_key_private_and_stable() {
    let host = host().await;
    let path = host.directory.join(FILE);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let name = "mac.example.ts.net".parse().unwrap();
    let again = setup(&host.directory, &name, None).unwrap();
    assert_eq!(again.key().unwrap(), host.requester_key);
    assert_eq!(again.host, hostname());
    let secret = load(&host.directory).unwrap().unwrap().secret;
    let printed = serde_json::to_string(&again).unwrap();
    assert!(!printed.contains(&encode_base64url(secret.as_bytes())));

    let second = mac_device(&SigningKey::from_slice(&[54; 32]).unwrap(), "second");
    pin(&host.directory, vec![host.device.clone(), second.clone()]);
    assert!(setup(&host.directory, &name, None).is_err());
    assert!(setup(&host.directory, &name, Some("unknown")).is_err());
    setup(&host.directory, &name, Some(&second.fingerprint)).unwrap();

    fs::write(
        host.directory.join("config.env"),
        "OSHIOKI_TRANSPORT=tailscale\n",
    )
    .unwrap();
    assert!(setup(&host.directory, &name, None).is_err());

    remove(&host.directory).unwrap();
    assert!(!configured(&host.directory));
    remove(&host.directory).unwrap();
}

#[tokio::test]
async fn a_check_names_the_problem_and_asks_nobody() {
    let host = host().await;
    let answer = |message: DirectControlV1| {
        let host = &host;
        async move {
            let mut channel = host.connected().await;
            let bytes = channel.receive(1024).await.unwrap().unwrap();
            assert_eq!(
                DirectControlV1::parse(&bytes),
                Some(DirectControlV1::check())
            );
            reply(&mut channel, &message).await;
        }
    };
    let (line, ()) = tokio::join!(
        describe(&host.directory),
        answer(DirectControlV1::ready(&hostname()))
    );
    assert!(line.ends_with("(test Mac): ready"), "{line}");
    let (line, ()) = tokio::join!(
        describe(&host.directory),
        answer(DirectControlV1::ready("another-host"))
    );
    assert!(line.contains("under another name"), "{line}");
    let (line, ()) = tokio::join!(describe(&host.directory), async {
        drop(host.mac.accept().await.unwrap());
    });
    assert!(line.contains("does not allow this host's key"), "{line}");
}
