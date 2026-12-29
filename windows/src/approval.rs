//! Builds the signed request and decides whether an answer authorizes it.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::StreamExt as _;
use oshioki_protocol::{
    DecisionV1, DeviceKindV1, DevicePublicRecordV1, DeviceRegistryV1, RequestEnvelopeV1, RequestV1,
    VERSION_V1, seal_v1, v1::EnvEntryV1, verify_deny_v1, verify_native_approval_v1,
};
use oshioki_transport::{HookProgress, HookTransport};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};

/// How long the Mac has to answer.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(85);
const REQUEST_LIFETIME_SECS: i64 = 90;

/// Who is asking, as Windows reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub user: String,
    /// The account's relative ID, the closest thing to a Unix uid.
    pub rid: u32,
}

/// The same file format the Unix hook keeps.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Registry {
    #[serde(flatten)]
    pub devices: DeviceRegistryV1,
    #[serde(default)]
    pub revocation_epoch: u64,
}

impl Registry {
    pub fn load(directory: &Path) -> Result<Self> {
        let raw = std::fs::read(directory.join("devices.json")).context("read devices.json")?;
        let registry: Self = serde_json::from_slice(&raw).context("parse devices.json")?;
        registry.devices.validate()?;
        Ok(registry)
    }

    /// Only hardware keys may approve `osudo`. A software key is readable by
    /// whatever runs as its owner, and there is no password behind this lane.
    pub fn approvers(&self) -> Vec<DevicePublicRecordV1> {
        self.devices
            .devices
            .iter()
            .filter(|device| device.active && device.kind == DeviceKindV1::SecureEnclave)
            .cloned()
            .collect()
    }

    /// Active hardware keys eligible to approve Windows Desktop UAC prompts
    /// (`SecureEnclave` Macs and `WebAuthn` phones/browsers).
    pub fn uac_approvers(&self) -> Vec<DevicePublicRecordV1> {
        self.devices
            .devices
            .iter()
            .filter(|device| device.active && oshioki_protocol::is_uac_device(device))
            .cloned()
            .collect()
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        // A clock before 1970 makes every request look expired.
        .unwrap_or(i64::MAX)
}

fn session_label(value: Option<String>) -> Option<String> {
    let label: String = value?
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect();
    let label = label.trim().to_owned();
    (!label.is_empty()).then_some(label)
}

/// `argv[0]` must already be the resolved program.
pub fn build_request(
    host: &str,
    caller: &Caller,
    argv: Vec<String>,
    cwd: String,
    session: Option<String>,
    env: &[(String, String)],
    issued_at: i64,
) -> Result<RequestV1> {
    let mut nonce = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let request = RequestV1 {
        version: VERSION_V1,
        request_id: uuid::Uuid::new_v4().to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        host: host.to_owned(),
        user: caller.user.clone(),
        uid: caller.rid,
        // Zero is what the approver renders as root; SYSTEM is the equivalent.
        runas_uid: 0,
        execution: None,
        cwd,
        tty: None,
        command: argv.first().context("no program given")?.clone(),
        argv,
        pid_chain: Vec::new(),
        env: env
            .iter()
            .map(|(name, value)| EnvEntryV1 {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
        session: session_label(session),
        reason: None,
        origin: None,
        supports_filter_deny: false,
        issued_at,
        expires_at: issued_at.saturating_add(REQUEST_LIFETIME_SECS),
    };
    request.validate()?;
    Ok(request)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Approved(DevicePublicRecordV1),
    Denied,
    /// Not an authentic answer to this request. Anyone who can publish on the
    /// bus can send one, so it must not end the wait.
    Ignored(&'static str),
}

pub fn judge(
    decision: &DecisionV1,
    request: &RequestV1,
    raw_request: &[u8],
    approvers: &[DevicePublicRecordV1],
) -> Verdict {
    let pinned = |fingerprint: &str| {
        approvers.iter().find(|device| {
            device.active
                && device.kind == DeviceKindV1::SecureEnclave
                && device.fingerprint == fingerprint
        })
    };
    match decision {
        DecisionV1::ApproveNative(approval) => {
            if approval.request_id != request.request_id {
                return Verdict::Ignored("approval is for another request");
            }
            let Some(device) = pinned(&approval.device_fingerprint) else {
                return Verdict::Ignored("approval is not from a pinned hardware key");
            };
            if verify_native_approval_v1(approval, raw_request, device).is_err() {
                return Verdict::Ignored("approval signature does not verify");
            }
            Verdict::Approved(device.clone())
        }
        DecisionV1::Deny(denial) => {
            if denial.version != VERSION_V1 || denial.request_id != request.request_id {
                return Verdict::Ignored("denial is for another request");
            }
            let Some(device) = pinned(&denial.device_fingerprint) else {
                return Verdict::Ignored("denial is not from a pinned hardware key");
            };
            if denial.signature.is_none() || verify_deny_v1(denial, device).is_err() {
                return Verdict::Ignored("denial signature does not verify");
            }
            Verdict::Denied
        }
        DecisionV1::Approve(_) => Verdict::Ignored("browser approvals are not accepted here"),
        DecisionV1::FilterDeny(_) => {
            Verdict::Ignored("safety filter denials are not enabled on this requester")
        }
    }
}

/// The last check before running: the request is still live and the device was
/// not revoked while the approver was deciding.
pub fn authorize(
    before: &Registry,
    current: &Registry,
    device: &DevicePublicRecordV1,
    expires_at: i64,
    now: i64,
) -> Result<()> {
    if expires_at <= now {
        bail!("the request expired before its approval arrived");
    }
    if current.revocation_epoch != before.revocation_epoch
        || !current.approvers().iter().any(|stored| stored == device)
    {
        bail!("the approving device was revoked or changed while waiting");
    }
    Ok(())
}

/// The approval is only usable while its pin and revocation epoch still
/// match. Recheck after writing the last status to the caller.
pub struct Approval {
    registry: Registry,
    device: DevicePublicRecordV1,
    expires_at: i64,
}

impl Approval {
    pub fn recheck(&self, directory: &Path) -> Result<std::fs::File> {
        // Keep revocations and configuration changes out of the interval
        // between the final pin check and starting the child.
        let guard = crate::enrollment::execution_guard(directory)?;
        authorize(
            &self.registry,
            &Registry::load(directory)?,
            &self.device,
            self.expires_at,
            now(),
        )?;
        Ok(guard)
    }
}

/// Asks the pinned Mac and returns only when it approved this exact request.
pub async fn obtain(
    directory: &Path,
    transport: &dyn HookTransport,
    request: &RequestV1,
    status: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<Approval> {
    let registry = Registry::load(directory)?;
    let approvers = registry.approvers();
    if approvers.is_empty() {
        bail!("no active Touch ID device is pinned on this host");
    }
    request.validate_at(now())?;
    let raw = request.raw_json()?;
    status(format!(
        "asking to run {} as SYSTEM [#{}]",
        request.command,
        oshioki_protocol::v1::request_digest(&raw)
    ));
    let envelope = RequestEnvelopeV1 {
        version: VERSION_V1,
        request_id: request.request_id.clone(),
        host: request.host.clone(),
        user: request.user.clone(),
        issued_at: request.issued_at,
        expires_at: request.expires_at,
        sealed: approvers
            .iter()
            .map(|device| seal_v1(&raw, device))
            .collect::<Result<Vec<_>, _>>()?,
    };
    envelope.validate()?;
    let progress = Arc::new(move |event: HookProgress| {
        status(match event {
            HookProgress::TransportFailed(_) => "could not reach the approval bus".into(),
            HookProgress::DaemonNotResponding(_) => "Mac not responding".into(),
            HookProgress::RequestDelivered => "request delivered".into(),
            HookProgress::WaitingForApproval => "waiting for Touch ID on the Mac...".into(),
            HookProgress::ProtocolFailed(_) => "approval protocol error".into(),
        });
    });
    let mut decisions = transport
        .request_decision(
            &request.host,
            &request.request_id,
            serde_json::to_vec(&envelope)?,
            APPROVAL_TIMEOUT,
            false,
            progress,
        )
        .await
        .map_err(|_| anyhow::anyhow!("could not reach the Mac for approval"))?;
    while let Some(decision) = decisions.next().await {
        let decision =
            decision.map_err(|_| anyhow::anyhow!("approval timed out or the Mac disconnected"))?;
        match judge(&decision, request, &raw, &approvers) {
            Verdict::Approved(device) => {
                return Ok(Approval {
                    registry,
                    device,
                    expires_at: request.expires_at,
                });
            }
            Verdict::Denied => bail!("denied on the Mac"),
            Verdict::Ignored(_) => {}
        }
    }
    bail!("no valid approval arrived")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oshioki_protocol::{
        ApproveNativeV1, DenyV1,
        native_v1::native_credential_id,
        v1::{approve_challenge, deny_challenge, device_fingerprint},
    };
    use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};

    fn encode(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn device(key: &SigningKey, kind: DeviceKindV1) -> DevicePublicRecordV1 {
        let point = key.verifying_key().to_sec1_point(false);
        let public = point.as_bytes();
        let id = native_credential_id(public);
        let secret = x25519_dalek::StaticSecret::from([7; 32]);
        let box_public = x25519_dalek::PublicKey::from(&secret);
        let record = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind,
            fingerprint: device_fingerprint(&id, public, box_public.as_bytes()),
            credential_id: encode(&id),
            credential_public_key: encode(public),
            box_public_key: encode(box_public.as_bytes()),
            label: "mac".into(),
            api_token_hash: encode(&[1; 32]),
            sign_count: 0,
            active: true,
        };
        record.validate().unwrap();
        record
    }

    fn registry(devices: Vec<DevicePublicRecordV1>) -> Registry {
        Registry {
            devices: DeviceRegistryV1 {
                version: VERSION_V1,
                devices,
            },
            revocation_epoch: 0,
        }
    }

    fn request() -> RequestV1 {
        build_request(
            "windows-host",
            &Caller {
                user: "agent".into(),
                rid: 1001,
            },
            vec![r"C:\Windows\system32\sc.exe".into(), "query".into()],
            r"C:\Users\agent".into(),
            Some("  fix\u{7} runner ".into()),
            &[("PATH".into(), r"C:\Windows".into())],
            1_000,
        )
        .unwrap()
    }

    fn approve(key: &SigningKey, raw: &[u8], request: &RequestV1, fingerprint: &str) -> DecisionV1 {
        let signature: Signature = key.sign(&approve_challenge(raw));
        DecisionV1::ApproveNative(ApproveNativeV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            device_fingerprint: fingerprint.into(),
            signature: encode(signature.to_der().as_bytes()),
        })
    }

    #[test]
    fn request_names_the_real_caller_and_program() {
        let request = request();
        assert_eq!(request.command, r"C:\Windows\system32\sc.exe");
        assert_eq!((request.user.as_str(), request.uid), ("agent", 1001));
        assert_eq!(request.session.as_deref(), Some("fix runner"));
        assert_eq!(request.env.len(), 1);
        let raw: serde_json::Value = serde_json::from_slice(&request.raw_json().unwrap()).unwrap();
        assert_eq!(raw["version"], VERSION_V1);
        assert!(raw.get("execution").is_none());
    }

    #[test]
    fn a_pinned_hardware_signature_approves() {
        let device = device(&key(1), DeviceKindV1::SecureEnclave);
        let request = request();
        let raw = request.raw_json().unwrap();
        let decision = approve(&key(1), &raw, &request, &device.fingerprint);
        assert_eq!(
            judge(&decision, &request, &raw, std::slice::from_ref(&device)),
            Verdict::Approved(device)
        );
    }

    #[test]
    fn forged_replayed_and_unpinned_approvals_are_ignored() {
        let device = device(&key(1), DeviceKindV1::SecureEnclave);
        let pinned = [device.clone()];
        let request = request();
        let raw = request.raw_json().unwrap();
        let forged = approve(&key(2), &raw, &request, &device.fingerprint);
        assert!(matches!(
            judge(&forged, &request, &raw, &pinned),
            Verdict::Ignored(_)
        ));
        // A signature over a different command, relabelled with this request id.
        let mut other = request.clone();
        other.argv.push("other".into());
        let swapped = approve(
            &key(1),
            &other.raw_json().unwrap(),
            &request,
            &device.fingerprint,
        );
        assert!(matches!(
            judge(&swapped, &request, &raw, &pinned),
            Verdict::Ignored(_)
        ));
        let good = approve(&key(1), &raw, &request, &device.fingerprint);
        assert!(matches!(
            judge(&good, &request, &raw, &[]),
            Verdict::Ignored(_)
        ));
    }

    #[test]
    fn only_a_signed_denial_ends_the_wait() {
        let device = device(&key(1), DeviceKindV1::SecureEnclave);
        let request = request();
        let raw = request.raw_json().unwrap();
        let mut denial = DenyV1 {
            version: VERSION_V1,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        };
        let pinned = [device.clone()];
        let unsigned = DecisionV1::Deny(denial.clone());
        assert!(matches!(
            judge(&unsigned, &request, &raw, &pinned),
            Verdict::Ignored(_)
        ));
        let signature: Signature =
            key(1).sign(&deny_challenge(&request.request_id, &device.fingerprint));
        denial.signature = Some(encode(signature.to_der().as_bytes()));
        assert_eq!(
            judge(&DecisionV1::Deny(denial), &request, &raw, &pinned),
            Verdict::Denied
        );
    }

    #[test]
    fn software_and_inactive_keys_never_approve() {
        let mut inactive = device(&key(1), DeviceKindV1::SecureEnclave);
        inactive.active = false;
        let software = device(&key(2), DeviceKindV1::Software);
        assert!(registry(vec![inactive, software]).approvers().is_empty());
    }

    #[test]
    fn a_signature_cannot_override_a_software_or_inactive_pin() {
        let request = request();
        let raw = request.raw_json().unwrap();
        let mut inactive = device(&key(1), DeviceKindV1::SecureEnclave);
        inactive.active = false;
        for pin in [inactive, device(&key(1), DeviceKindV1::Software)] {
            let decision = approve(&key(1), &raw, &request, &pin.fingerprint);
            assert!(matches!(
                judge(&decision, &request, &raw, &[pin]),
                Verdict::Ignored(_)
            ));
        }
    }

    #[test]
    fn expiry_and_revocation_beat_a_valid_signature() {
        let device = device(&key(1), DeviceKindV1::SecureEnclave);
        let before = registry(vec![device.clone()]);
        authorize(&before, &before, &device, 100, 99).unwrap();
        assert!(authorize(&before, &before, &device, 100, 100).is_err());
        assert!(authorize(&before, &registry(vec![]), &device, 100, 99).is_err());
        // Revoked and re-pinned while waiting: same record, new epoch.
        let mut repinned = before.clone();
        repinned.revocation_epoch = 1;
        assert!(authorize(&before, &repinned, &device, 100, 99).is_err());
    }
}
