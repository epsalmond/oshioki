//! Simulated Touch ID at the blocking callback used by the native prompt.
//! The disposable identity and its test-only assurance label never leave
//! this process. No platform biometric, Keychain, or PAM calls are made.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::Duration;

use oshioki_protocol::{
    AuthDecisionV1, AuthEnvelopeV1, ControlMessageOutcome, ControlMessageV1, DeviceKindV1, Error,
    decode_control_message, verify_native_authentication_v1,
};

use super::{auth_envelope, auth_request, enclave_labelled_identity, identity};
use crate::touchid::{AttemptError, Outcome, PromptCancel, ScreenLock, TouchIdPrompt};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Script {
    Match,
    Cancel,
    Reject,
    Locked,
    LateMatch,
}

struct Screen {
    locked: bool,
    polled: Arc<AtomicBool>,
}

impl ScreenLock for Screen {
    fn is_locked(&self) -> bool {
        self.polled.store(true, Ordering::SeqCst);
        self.locked
    }
}

struct Sheet(mpsc::Sender<u64>);

impl PromptCancel for Sheet {
    fn begin(&self) -> u64 {
        1
    }

    fn cancel(&self, attempt: u64) {
        // The blocking callback may already have hit its timeout guard.
        let _ = self.0.send(attempt);
    }
}

async fn exercise(script: Script) {
    let agent = enclave_labelled_identity();
    let pin = agent.device_record("simulated Mac");
    let mut request = auth_request();
    request.issued_at = time::OffsetDateTime::now_utc().unix_timestamp();
    request.expires_at = request.issued_at
        + match script {
            Script::Locked | Script::LateMatch => 3,
            _ => 60,
        };
    let (envelope, raw) = auth_envelope(&request, std::slice::from_ref(&pin));
    let bytes = serde_json::to_vec(&envelope).unwrap();
    let received: AuthEnvelopeV1 = serde_json::from_slice(&bytes).unwrap();
    let opened = agent.open_auth_request(&received).unwrap().unwrap();
    assert_eq!(opened.raw, raw);

    let (cancel, canceled) = mpsc::channel();
    let polled = Arc::new(AtomicBool::new(false));
    let screen = Screen {
        locked: script == Script::Locked,
        polled: Arc::clone(&polled),
    };
    let prompt = TouchIdPrompt::new(Box::new(screen), Arc::new(Sheet(cancel)));
    let signed = Arc::new(AtomicBool::new(false));
    let completed = Arc::clone(&signed);
    let outcome = prompt
        .ask(&request.request_id, request.expires_at, move || {
            match script {
                Script::Cancel => return Err(AttemptError::Canceled),
                Script::Reject => {
                    return Err(AttemptError::Failed(anyhow::anyhow!("simulated refusal")));
                }
                Script::Locked => panic!("a locked screen must never reach the signer"),
                Script::LateMatch => {
                    // Return a real signature only *after* cancellation. The
                    // prompt must discard it even if the backend succeeded.
                    assert_eq!(canceled.recv_timeout(Duration::from_secs(10)).unwrap(), 1);
                }
                Script::Match => {}
            }
            let assertion = agent
                .authenticate(&opened, "simulated authentication")
                .unwrap();
            completed.store(true, Ordering::SeqCst);
            Ok(assertion)
        })
        .await;
    assert!(
        polled.load(Ordering::SeqCst),
        "prompt never checked the screen"
    );
    assert_eq!(
        signed.load(Ordering::SeqCst),
        matches!(script, Script::Match | Script::LateMatch)
    );
    match script {
        Script::Match => {
            let Outcome::Approved(decision) = outcome.unwrap() else {
                panic!("match produced no authentication")
            };
            let response = serde_json::to_vec(&decision).unwrap();
            let ControlMessageOutcome::Message(ControlMessageV1::AuthDecision(
                AuthDecisionV1::AuthenticateNative(assertion),
            )) = decode_control_message(&response).unwrap()
            else {
                panic!("expected a native authentication on the response lane")
            };
            let verify = |bytes: &[u8], device| {
                verify_native_authentication_v1(&assertion, bytes, device, request.issued_at)
            };
            verify(&raw, &pin).unwrap();
            let other = enclave_labelled_identity().device_record("other simulated Mac");
            assert!(matches!(verify(&raw, &other), Err(Error::BadVerdict(_))));
            let mut software = pin.clone();
            software.kind = DeviceKindV1::Software;
            assert!(matches!(verify(&raw, &software), Err(Error::BadVerdict(_))));
            assert!(
                verify_native_authentication_v1(&assertion, &raw, &pin, request.expires_at)
                    .is_err()
            );
            // An equivalent JSON value with different bytes cannot reuse this signature.
            let mut changed = raw;
            changed.push(b' ');
            assert!(matches!(
                verify(&changed, &pin),
                Err(Error::InvalidSignature)
            ));
        }
        Script::Cancel => assert_eq!(outcome.unwrap(), Outcome::Denied),
        Script::Reject => assert_eq!(outcome.unwrap_err().to_string(), "simulated refusal"),
        Script::Locked | Script::LateMatch => assert_eq!(outcome.unwrap(), Outcome::Expired),
    }
}

#[tokio::test]
async fn match_verifies_only_for_the_pinned_key_and_exact_request() {
    exercise(Script::Match).await;
}

#[tokio::test]
async fn cancellation_denies_without_an_assertion() {
    exercise(Script::Cancel).await;
}

#[tokio::test]
async fn signer_refusal_is_an_error_without_an_assertion() {
    exercise(Script::Reject).await;
}

#[tokio::test]
async fn locked_screen_expires_without_calling_the_signer() {
    exercise(Script::Locked).await;
}

#[tokio::test]
async fn timeout_discards_a_late_signature() {
    exercise(Script::LateMatch).await;
}

#[test]
fn software_cannot_open_sign_or_answer_a_browser_ceremony() {
    let software = identity();
    let device = software.device_record("software");
    let request = auth_request();
    let (envelope, raw) = auth_envelope(&request, &[device]);
    assert!(
        software
            .open_auth_request_at(&envelope, request.issued_at)
            .is_err()
    );
    let opened = oshioki_protocol::OpenedAuthRequestV1 {
        request,
        raw,
        recipients: vec![],
    };
    assert!(software.authenticate(&opened, "test").is_err());
    assert!(software.sign_browser_relay(b"test", "test").is_err());
}

/// Private peer for scripts/test-upgrade-packages. Only the library test
/// executable contains this signer. A new key lives for one container run.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the disposable package test container"]
fn package_peer() {
    use oshioki_protocol::{
        AliveV1, RequestEnvelopeV1,
        socket_v1::{decode_frame_len, encode_frame},
    };
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    assert_eq!(std::env::var("OSHIOKI_PACKAGE_FIXTURE").as_deref(), Ok("1"));
    let agent = enclave_labelled_identity();
    let listener = UnixListener::bind("agent.sock").unwrap();
    let record = serde_json::to_vec(&agent.device_record("package fixture")).unwrap();
    fs::write("record.tmp", record).unwrap();
    fs::rename("record.tmp", "record").unwrap();
    for connection in listener.incoming() {
        let mut socket = connection.unwrap();
        let mut prefix = [0; 4];
        socket.read_exact(&mut prefix).unwrap();
        let mut bytes = vec![0; decode_frame_len(prefix).unwrap()];
        socket.read_exact(&mut bytes).unwrap();
        let answer = fs::read_to_string("answer").unwrap();
        let (id, response) = if std::env::var_os("OSHIOKI_PACKAGE_PLUGIN").is_some() {
            let envelope: RequestEnvelopeV1 = serde_json::from_slice(&bytes).unwrap();
            let opened = agent.open_request(&envelope).unwrap().unwrap();
            let decision = match answer.as_str() {
                "approve" => agent.approve(&opened, "fixture"),
                "deny" => agent.deny(&opened, "fixture"),
                _ => panic!("unexpected package decision"),
            }
            .unwrap();
            (
                opened.request.request_id,
                Some(serde_json::to_vec(&decision).unwrap()),
            )
        } else {
            let envelope: AuthEnvelopeV1 = serde_json::from_slice(&bytes).unwrap();
            let opened = agent.open_auth_request(&envelope).unwrap().unwrap();
            // PAM cancellation acknowledges the request without an assertion.
            let decision = (answer == "approve").then(|| {
                let assertion = agent.authenticate(&opened, "simulated match").unwrap();
                serde_json::to_vec(&assertion).unwrap()
            });
            (opened.request.request_id, decision)
        };
        let alive = AliveV1::for_request(&id);
        socket
            .write_all(&encode_frame(&serde_json::to_vec(&alive).unwrap()).unwrap())
            .unwrap();
        fs::write("answered", &answer).unwrap();
        if let Some(payload) = response {
            socket.write_all(&encode_frame(&payload).unwrap()).unwrap();
        }
    }
}
