//! Shared protocol types and crypto for sudo approval.
//!
//! This crate defines the wire format between the approval hook, server, and
//! browser page. Everything here is pure and
//! deterministic so the hook's approve/deny decision and the server's relay
//! use the exact same logic.

#![forbid(unsafe_code)]

use sha2::{Digest as _, Sha256};

pub mod auth_v1;
pub mod direct_v1;
pub mod enrollment_v1;
pub mod error;
pub mod native_v1;
pub mod nats_policy;
pub mod socket_v1;
pub(crate) mod strict_json;
pub mod terminal;
pub mod tool_v1;
pub mod uac_v1;
pub mod v1;
pub mod webauthn_v1;

pub use auth_v1::{
    AUTH_ENVELOPE_TYPE, AUTH_NATIVE_DECISION_TYPE, AUTH_REQUEST_TYPE, AUTH_WEBAUTHN_DECISION_TYPE,
    AUTH_WIRE_VERSION, AuthApproveNativeV1, AuthApproveWebauthnV1, AuthDecisionV1, AuthEnvelopeV1,
    AuthInvocationV1, AuthRequestV1, OpenedAuthRequestV1, SubmittedAuthContextV1,
    TrustedAuthContextV1, auth_challenge, hardware_auth_recipients, is_hardware_auth_device,
    verify_native_authentication_v1, verify_webauthn_auth_assertion_v1,
    verify_webauthn_authentication_v1,
};
pub use direct_v1::{DirectControlV1, RequesterRecordV1};
pub use enrollment_v1::{
    enrollment_hmac, parse_attestation, parse_authenticator_data_sign_count,
    verify_enrollment_proof_assertion, verify_enrollment_v1,
};
pub use error::Error;
pub use native_v1::{
    native_credential_id, native_enrollment_proof, native_transcript_hmac_for_kind,
    sec1_p256_verifying_key, verify_native_approval_v1, verify_native_enrollment_v1,
    verify_software_native_enrollment_v1,
};
pub use nats_policy::{
    ALLOW_PLAINTEXT_NATS_ENV, allow_plaintext_nats, check_nats_url, nats_url_is_tls,
};
pub use socket_v1::{
    AliveV1, ControlMessageOutcome, ControlMessageV1, DeliveryV1, decode_control_message,
};
pub use terminal::escape_for_terminal;
pub use tool_v1::{
    TOOL_ACK_TYPE, TOOL_APPROVAL_SUBJECT, TOOL_APPROVE_TYPE, TOOL_DELIVERY_TYPE, TOOL_DENY_TYPE,
    TOOL_ENVELOPE_TYPE, TOOL_REQUEST_TYPE, TOOL_WIRE_VERSION, ToolAcknowledgementV1,
    ToolApprovalDecisionV1, ToolApprovalEnvelopeV1, ToolApprovalRequestV1, ToolApprovalWebauthnV1,
    ToolContextV1, ToolDecisionActionV1, ToolDeliveryV1, ToolHarnessV1, ToolSealedBodyV1,
    parse_tool_request_at, seal_tool_request_v1, tool_approval_challenge, unseal_tool_body_v1,
    verify_tool_decision_v1,
};
pub use uac_v1::{
    MAX_UAC_CALLER_CHAIN_LEN, ObservedUacTargetV1, OpenedUacRequestV1, SealedUacRequestV1,
    TrustedUacContextV1, UAC_DENY_TYPE, UAC_ENVELOPE_TYPE, UAC_NATIVE_APPROVE_TYPE,
    UAC_REQUEST_TYPE, UAC_WEBAUTHN_APPROVE_TYPE, UAC_WIRE_VERSION, UacApproveNativeV1,
    UacApproveWebauthnV1, UacBinaryInfoV1, UacDecisionV1, UacDenyKey, UacDenyV1, UacEnvelopeV1,
    UacProcessEntryV1, UacRequestKindV1, UacRequestV1, UacSignatureStatusV1, UacTargetV1,
    UacTrustStateV1, build_uac_deny_v1, is_uac_device, parse_uac_request_at, seal_uac_v1,
    uac_approve_challenge, uac_deny_mac, uac_recipients, verify_native_uac_approval_v1,
    verify_uac_deny_v1, verify_uac_webauthn_assertion_v1, verify_webauthn_uac_approval_v1,
};
pub use v1::{
    ActivationV1, ApproveNativeV1, ApproveV1, DecisionV1, DenyV1, DeviceKindV1,
    DevicePublicRecordV1, DeviceRegistryV1, EnrollmentIntentV1, EnrollmentStatusV1,
    EnrollmentSubmissionV1, EnvEntryV1, FilterDenyKey, FilterDenyV1, HookConfigV1,
    MAX_FILTER_FEEDBACK_CHARS, MAX_FILTER_NAME_LEN, MAX_ORIGIN_KIND_LEN, MAX_ORIGIN_TARGET_CHARS,
    MAX_REASON_CHARS, MAX_REQUEST_ISSUANCE_SKEW_SECS, MAX_REQUEST_LIFETIME_SECS,
    NativeEnrollmentSubmissionV1, OriginRefV1, OwnerSecret, PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION,
    RequestEnvelopeV1, RequestV1, RevocationV1, SealedDeviceBodyV1, VERSION_V1,
    WebauthnEnrollmentSubmissionV1, approve_challenge, build_filter_deny_v1, decode_base64url,
    deny_challenge, device_fingerprint, encode_base64url, filter_deny_mac, is_approval_env,
    normalize_reason, seal_v1, seal_v1_with_filter_key, unseal_v1, unseal_v1_with_filter_key,
    valid_origin_kind, valid_origin_target, valid_origin_target_for_kind, valid_rex_block_target,
    valid_sha256_hex, validate_reason, verify_deny_v1, verify_filter_deny_v1,
};
pub use webauthn_v1::{
    AssertionOutcomeV1, VerifiedAssertionV1, verify_approval_assertion_v1, verify_approval_v1,
    webauthn_assertion_hash,
};

const BROWSER_RELAY_CHALLENGE_DOMAIN: &[u8] = b"oshioki/browser-ceremony-approval/v1\0";
const BROWSER_RELAY_SIGNATURE_DOMAIN: &[u8] = b"oshioki/agent/browser-ceremony-approval/v1\0";

/// Build the account-bound challenge for one browser ceremony approval.
/// Every routing and freshness field is included so a signature cannot move
/// between lanes, attempts, receiver nonces, or Google accounts.
pub fn browser_relay_challenge(
    lane: &str,
    attempt: &str,
    expires: u64,
    nonce: &str,
    account: &str,
) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(BROWSER_RELAY_CHALLENGE_DOMAIN);
    for field in [
        lane.as_bytes(),
        attempt.as_bytes(),
        nonce.as_bytes(),
        account.as_bytes(),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.update(expires.to_be_bytes());
    hash.finalize().to_vec()
}

/// Add the agent-only domain before an enclave signs a relay challenge.
pub fn browser_relay_signature_payload(challenge: &[u8]) -> Vec<u8> {
    [BROWSER_RELAY_SIGNATURE_DOMAIN, challenge].concat()
}
