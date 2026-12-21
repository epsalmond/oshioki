//! Exercise the agent's real socket handler over an unnamed pair. No host
//! socket is opened, no identity is saved, and no command is executed.

use std::sync::Arc;
use std::time::Duration;

use oshioki_agent::Identity;
use oshioki_protocol::socket_v1::encode_frame;
use p256::{ecdsa::SigningKey, elliptic_curve::Generate as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

use super::{Decider, RequestAdmission, auth_envelope_bytes, auth_request_for_tests};
use crate::{handle_socket, native_decider};

fn software_identity() -> Arc<Identity> {
    let scalar = SigningKey::generate().to_bytes().into();
    let identity =
        Arc::new(Identity::from_material(scalar, rand::random(), rand::random()).unwrap());
    assert!(native_decider(&identity).is_none());
    identity
}

async fn exchange(identity: &Arc<Identity>, decider: &Decider, payload: &[u8]) -> UnixStream {
    let (mut hook, agent) = UnixStream::pair().unwrap();
    hook.write_all(&encode_frame(payload).unwrap())
        .await
        .unwrap();
    let permit = RequestAdmission::new().reserve().unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        handle_socket(agent, identity, decider, permit),
    )
    .await
    .expect("socket handler timed out")
    .unwrap();
    hook
}

/// Even when addressed to the right fingerprint, a contextual sudo request
/// must close before the acknowledgement. Auto cannot enable this lane.
#[tokio::test]
async fn a_software_key_never_acknowledges_an_authentication() {
    let identity = software_identity();
    let payload = auth_envelope_bytes(&identity, &auth_request_for_tests());
    let mut hook = exchange(&identity, &Decider::Auto(true), &payload).await;
    assert_eq!(hook.read(&mut [0; 1]).await.unwrap(), 0);
}

/// The command lane supports software keys. Only this test constructs the
/// Mac prompt directly for one. Its pinned assurance stays software.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn mac_command_prompt_replies_only_when_unlocked() {
    use super::{now, read_socket_frame, request_for_reason, sealed_envelope_bytes};
    use oshioki_agent::touchid::{ScreenLock, TouchIdPrompt};
    use oshioki_protocol::{AliveV1, DecisionV1, DeviceKindV1, verify_native_approval_v1};

    struct Screen(bool);
    impl ScreenLock for Screen {
        fn is_locked(&self) -> bool {
            self.0
        }
    }

    for locked in [false, true] {
        let identity = software_identity();
        let pin = identity.device_record("simulated command");
        assert_eq!(pin.kind, DeviceKindV1::Software);
        let prompt = TouchIdPrompt::new(
            Box::new(Screen(locked)),
            Arc::new(crate::mac::Canceller(Arc::clone(&identity))),
        );
        let mut request = request_for_reason();
        request.command = "/usr/bin/true".into();
        request.argv = vec!["true".into()];
        request.issued_at = now();
        request.expires_at = request.issued_at + if locked { 3 } else { 60 };
        let payload = sealed_envelope_bytes(&identity, &request);
        let mut hook = exchange(&identity, &Decider::TouchId(prompt), &payload).await;
        let alive: AliveV1 = serde_json::from_slice(&read_socket_frame(&mut hook).await).unwrap();
        alive.validate(&request.request_id).unwrap();
        if !locked {
            let decision: DecisionV1 =
                serde_json::from_slice(&read_socket_frame(&mut hook).await).unwrap();
            let DecisionV1::ApproveNative(approval) = decision else {
                panic!("expected a signed command approval")
            };
            assert_eq!(approval.request_id, request.request_id);
            verify_native_approval_v1(&approval, &request.raw_json().unwrap(), &pin).unwrap();
        }
        assert_eq!(hook.read(&mut [0; 1]).await.unwrap(), 0);
    }
}
