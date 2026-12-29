//! Version-six Windows UAC elevation approval protocol.
//!
//! Windows UAC elevation prompts run on a dedicated wire version, type tags,
//! and cryptographic domains separate from legacy command approval, contextual
//! sudo authentication, and tool approvals.
//!
//! Approvals require a hardware-backed [`DeviceKindV1::SecureEnclave`] or
//! [`DeviceKindV1::Webauthn`] signature over [`uac_approve_challenge`].
//! Denials authenticate with a per-request symmetric MAC key ([`UacDenyKey`])
//! derived from the request's X25519 shared secret under a separate HMAC
//! domain (`oshioki/uac/deny-key/v1\0`) without reusing the AEAD key.

use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac as _};
use p256::ecdsa::{Signature, signature::Verifier as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    Error,
    strict_json::strict_json_value,
    v1::{
        DeviceKindV1, DevicePublicRecordV1, DeviceRegistryV1, HookConfigV1,
        MAX_CREDENTIAL_ID_BYTES, MAX_DEVICES, MAX_ENVELOPE_BYTES, MAX_REQUEST_BYTES,
        MAX_REQUEST_ISSUANCE_SKEW_SECS, MAX_REQUEST_LIFETIME_SECS, MAX_SIGNATURE_BYTES,
        SealedDeviceBodyV1, decode_base64url, decode_exact, encode_base64url,
        seal_v1_with_derived_key, unseal_v1_with_derived_key, valid_fingerprint, valid_id,
        validate_request_timing,
    },
    webauthn_v1::{
        AssertionOutcomeV1, VerifiedAssertionV1, cose_p256_verifying_key,
        verify_webauthn_assertion_fields,
    },
};

/// Wire version reserved for Windows UAC elevation approvals.
pub const UAC_WIRE_VERSION: u8 = 6;
pub const UAC_ENVELOPE_TYPE: &str = "windows_uac_elevation";
pub const UAC_REQUEST_TYPE: &str = "windows_uac_elevation_request";
pub const UAC_NATIVE_APPROVE_TYPE: &str = "windows_uac_approve_native";
pub const UAC_WEBAUTHN_APPROVE_TYPE: &str = "windows_uac_approve_webauthn";
pub const UAC_DENY_TYPE: &str = "windows_uac_deny";

/// Maximum entries allowed in [`UacTargetV1::caller_chain`].
pub const MAX_UAC_CALLER_CHAIN_LEN: usize = 8;

const UAC_APPROVE_CHALLENGE_DOMAIN: &[u8] = b"oshioki/uac/approve/v1\0";
const UAC_DENY_KEY_DOMAIN: &[u8] = b"oshioki/uac/deny-key/v1\0";
const UAC_DENY_MAC_DOMAIN: &[u8] = b"oshioki/uac/deny/v1\0";

const MAX_HOST_BYTES: usize = 255;
const MAX_ACCOUNT_BYTES: usize = 256;
const MAX_SHORT_TEXT_BYTES: usize = 1024;
const MAX_URL_BYTES: usize = 8 * 1024;
const MAX_PATH_OR_CMD_BYTES: usize = 64 * 1024;
const MAX_CLSID_BYTES: usize = 128;
const MAX_THUMBPRINT_BYTES: usize = 128;

fn validate_no_control(value: &str, max_bytes: usize, label: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(Error::InvalidRequest(format!("invalid {label}")));
    }
    Ok(())
}

fn validate_opt_no_control(
    value: Option<&str>,
    max_bytes: usize,
    label: &str,
) -> Result<(), Error> {
    if let Some(value) = value {
        validate_no_control(value, max_bytes, label)?;
    }
    Ok(())
}

fn validate_opt_no_nul(value: Option<&str>, max_bytes: usize, label: &str) -> Result<(), Error> {
    if let Some(value) = value
        && (value.is_empty() || value.len() > max_bytes || value.contains('\0'))
    {
        return Err(Error::InvalidRequest(format!("invalid {label}")));
    }
    Ok(())
}

/// Host and session metadata captured by the trusted Windows credential
/// provider / service boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedUacContextV1 {
    pub host: String,
    pub session_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requesting_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requesting_sid: Option<String>,
    pub target_admin_account: String,
    pub secure_desktop: bool,
}

impl TrustedUacContextV1 {
    pub fn validate(&self) -> Result<(), Error> {
        validate_no_control(&self.host, MAX_HOST_BYTES, "UAC host")?;
        validate_opt_no_control(
            self.requesting_user.as_deref(),
            MAX_ACCOUNT_BYTES,
            "UAC requesting user",
        )?;
        validate_opt_no_control(
            self.requesting_sid.as_deref(),
            MAX_ACCOUNT_BYTES,
            "UAC requesting SID",
        )?;
        validate_no_control(
            &self.target_admin_account,
            MAX_ACCOUNT_BYTES,
            "UAC target admin account",
        )?;
        Ok(())
    }
}

/// Windows trust classification of the elevation target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UacTrustStateV1 {
    Trusted,
    Untrusted,
    Blocked,
    Unknown,
}

/// Authenticode signature verification outcome for an elevation binary or
/// installer package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UacSignatureStatusV1 {
    Verified {
        publisher: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thumbprint: Option<String>,
    },
    Unsigned,
    Invalid {
        reason: String,
    },
    Unavailable,
}

impl UacSignatureStatusV1 {
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Verified {
                publisher,
                issuer,
                thumbprint,
            } => {
                validate_no_control(publisher, MAX_SHORT_TEXT_BYTES, "signature publisher")?;
                validate_opt_no_control(
                    issuer.as_deref(),
                    MAX_SHORT_TEXT_BYTES,
                    "signature issuer",
                )?;
                validate_opt_no_control(
                    thumbprint.as_deref(),
                    MAX_THUMBPRINT_BYTES,
                    "signature thumbprint",
                )?;
            }
            Self::Invalid { reason } => {
                validate_no_control(reason, MAX_SHORT_TEXT_BYTES, "signature invalid reason")?;
            }
            Self::Unsigned | Self::Unavailable => {}
        }
        Ok(())
    }
}

/// Inspected metadata for a target executable or MSI package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacBinaryInfoV1 {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub signature: UacSignatureStatusV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referrer_url: Option<String>,
}

impl UacBinaryInfoV1 {
    pub fn validate(&self) -> Result<(), Error> {
        validate_no_control(&self.path, MAX_PATH_OR_CMD_BYTES, "UAC binary path")?;
        if let Some(sha256) = &self.sha256
            && (sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(Error::InvalidRequest(
                "UAC binary sha256 must be 64 ASCII hex characters".into(),
            ));
        }
        self.signature.validate()?;
        validate_opt_no_control(
            self.product_name.as_deref(),
            MAX_SHORT_TEXT_BYTES,
            "UAC binary product name",
        )?;
        validate_opt_no_control(
            self.file_description.as_deref(),
            MAX_SHORT_TEXT_BYTES,
            "UAC binary file description",
        )?;
        validate_opt_no_control(
            self.company_name.as_deref(),
            MAX_SHORT_TEXT_BYTES,
            "UAC binary company name",
        )?;
        validate_opt_no_control(
            self.file_version.as_deref(),
            MAX_SHORT_TEXT_BYTES,
            "UAC binary file version",
        )?;
        validate_opt_no_control(
            self.host_url.as_deref(),
            MAX_URL_BYTES,
            "UAC binary host URL",
        )?;
        validate_opt_no_control(
            self.referrer_url.as_deref(),
            MAX_URL_BYTES,
            "UAC binary referrer URL",
        )?;
        Ok(())
    }
}

/// One ancestor process in the observed caller chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacProcessEntryV1 {
    pub pid: u32,
    pub image: String,
}

impl UacProcessEntryV1 {
    pub fn validate(&self) -> Result<(), Error> {
        validate_no_control(&self.image, MAX_PATH_OR_CMD_BYTES, "UAC process image")
    }
}

/// UAC elevation target kind extracted from the Windows elevation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UacRequestKindV1 {
    Exe {
        application_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_line: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dll_param: Option<String>,
    },
    Msi {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        package_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        product_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        publisher: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    Com {
        clsid: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        friendly_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_binary: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requestor: Option<String>,
    },
    ActiveX {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_install_source: Option<String>,
    },
    PackagedApp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        application_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_line: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        package_family_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        application_id: Option<String>,
    },
}

impl UacRequestKindV1 {
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Exe {
                application_name,
                command_line,
                dll_param,
            } => {
                validate_no_control(
                    application_name,
                    MAX_PATH_OR_CMD_BYTES,
                    "UAC exe application name",
                )?;
                validate_opt_no_nul(
                    command_line.as_deref(),
                    MAX_PATH_OR_CMD_BYTES,
                    "UAC exe command line",
                )?;
                validate_opt_no_nul(
                    dll_param.as_deref(),
                    MAX_PATH_OR_CMD_BYTES,
                    "UAC exe dll parameter",
                )?;
            }
            Self::Msi {
                action,
                package_name,
                product_name,
                publisher,
                version,
                path,
            } => {
                for (value, label) in [
                    (action.as_deref(), "UAC MSI action"),
                    (package_name.as_deref(), "UAC MSI package name"),
                    (product_name.as_deref(), "UAC MSI product name"),
                    (publisher.as_deref(), "UAC MSI publisher"),
                    (version.as_deref(), "UAC MSI version"),
                ] {
                    validate_opt_no_control(value, MAX_SHORT_TEXT_BYTES, label)?;
                }
                validate_opt_no_control(path.as_deref(), MAX_PATH_OR_CMD_BYTES, "UAC MSI path")?;
            }
            Self::Com {
                clsid,
                friendly_name,
                server_binary,
                requestor,
            } => {
                validate_no_control(clsid, MAX_CLSID_BYTES, "UAC COM CLSID")?;
                validate_opt_no_control(
                    friendly_name.as_deref(),
                    MAX_SHORT_TEXT_BYTES,
                    "UAC COM friendly name",
                )?;
                validate_opt_no_control(
                    server_binary.as_deref(),
                    MAX_PATH_OR_CMD_BYTES,
                    "UAC COM server binary",
                )?;
                validate_opt_no_control(
                    requestor.as_deref(),
                    MAX_SHORT_TEXT_BYTES,
                    "UAC COM requestor",
                )?;
            }
            Self::ActiveX {
                local_install_source,
            } => {
                validate_opt_no_control(
                    local_install_source.as_deref(),
                    MAX_PATH_OR_CMD_BYTES,
                    "UAC ActiveX install source",
                )?;
            }
            Self::PackagedApp {
                application_name,
                command_line,
                package_family_name,
                application_id,
            } => {
                for (value, label) in [
                    (application_name.as_deref(), "UAC packaged app name"),
                    (
                        package_family_name.as_deref(),
                        "UAC packaged app family name",
                    ),
                    (application_id.as_deref(), "UAC packaged app id"),
                ] {
                    validate_opt_no_control(value, MAX_SHORT_TEXT_BYTES, label)?;
                }
                validate_opt_no_nul(
                    command_line.as_deref(),
                    MAX_PATH_OR_CMD_BYTES,
                    "UAC packaged app command line",
                )?;
            }
        }
        Ok(())
    }
}

/// Detailed target information observed for a Windows UAC elevation prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacTargetV1 {
    pub request_kind: UacRequestKindV1,
    pub trust_state: UacTrustStateV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<UacBinaryInfoV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msi_package: Option<UacBinaryInfoV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caller_chain: Vec<UacProcessEntryV1>,
    #[serde(default)]
    pub is_shell_or_interpreter: bool,
}

impl UacTargetV1 {
    pub fn validate(&self) -> Result<(), Error> {
        self.request_kind.validate()?;
        if let Some(binary) = &self.binary {
            binary.validate()?;
        }
        if let Some(msi_package) = &self.msi_package {
            msi_package.validate()?;
        }
        if self.caller_chain.len() > MAX_UAC_CALLER_CHAIN_LEN {
            return Err(Error::InvalidRequest(
                "UAC caller chain exceeds maximum length".into(),
            ));
        }
        for entry in &self.caller_chain {
            entry.validate()?;
        }
        Ok(())
    }
}

/// Whether full target inspection succeeded for the UAC elevation prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ObservedUacTargetV1 {
    Available(UacTargetV1),
    Unavailable {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl ObservedUacTargetV1 {
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Available(target) => target.validate(),
            Self::Unavailable { reason } => validate_opt_no_control(
                reason.as_deref(),
                MAX_SHORT_TEXT_BYTES,
                "UAC unavailable reason",
            ),
        }
    }
}

/// Exact inner request document sealed to each recipient device and
/// authenticated by the approving device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacRequestV1 {
    pub version: u8,
    #[serde(rename = "type")]
    pub request_type: String,
    pub request_id: String,
    pub nonce: String,
    pub trusted: TrustedUacContextV1,
    pub observed: ObservedUacTargetV1,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl UacRequestV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != UAC_WIRE_VERSION
            || self.request_type != UAC_REQUEST_TYPE
            || !valid_id(&self.request_id)
            || decode_exact(&self.nonce, 16).is_err()
            || self.expires_at <= self.issued_at
        {
            return Err(Error::InvalidRequest("invalid UAC request header".into()));
        }
        self.trusted.validate()?;
        self.observed.validate()?;
        Ok(())
    }

    pub fn validate_at(&self, now: i64) -> Result<(), Error> {
        self.validate()?;
        validate_request_timing(self.issued_at, self.expires_at, now)
    }

    pub fn raw_json(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let raw =
            serde_json::to_vec(self).map_err(|error| Error::InvalidRequest(error.to_string()))?;
        if raw.len() > MAX_REQUEST_BYTES {
            return Err(Error::InvalidRequest("UAC request exceeds 256 KiB".into()));
        }
        Ok(raw)
    }
}

/// Per-request symmetric key derived from the X25519 shared secret for
/// authenticating [`UacDenyV1`] replies without reusing the AEAD key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct UacDenyKey([u8; 32]);

impl std::fmt::Debug for UacDenyKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("UacDenyKey([redacted])")
    }
}

fn hmac_sha256(key: &[u8]) -> Hmac<Sha256> {
    type HmacSha256 = Hmac<Sha256>;
    <HmacSha256 as hmac::Mac>::new_from_slice(key).expect("HMAC accepts any key size")
}

impl UacDenyKey {
    /// Derives a domain-separated deny MAC key from a raw X25519 shared secret.
    pub fn derive_from_shared(shared_secret: &[u8; 32]) -> Self {
        let mut mac = hmac_sha256(UAC_DENY_KEY_DOMAIN);
        mac.update(shared_secret);
        let bytes: [u8; 32] = mac.finalize().into_bytes().into();
        Self(bytes)
    }

    /// Exposes the derived key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// An opened UAC elevation request retaining the exact decrypted bytes that an
/// approving device must sign, alongside the per-request [`UacDenyKey`].
#[derive(Debug, Clone)]
pub struct OpenedUacRequestV1 {
    pub raw_json: Vec<u8>,
    pub request: UacRequestV1,
    pub deny_key: UacDenyKey,
}

/// Result of sealing a [`UacRequestV1`] to a set of UAC-capable recipient
/// devices: the exact signed bytes, the transport envelope, and the per-device
/// [`UacDenyKey`] map keyed by device fingerprint.
#[derive(Debug, Clone)]
pub struct SealedUacRequestV1 {
    pub raw_json: Vec<u8>,
    pub envelope: UacEnvelopeV1,
    pub deny_keys: BTreeMap<String, UacDenyKey>,
}

/// Public envelope for the Windows UAC elevation approval transport lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacEnvelopeV1 {
    pub version: u8,
    #[serde(rename = "type")]
    pub envelope_type: String,
    pub request_id: String,
    pub host: String,
    pub user: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub sealed: Vec<SealedDeviceBodyV1>,
}

impl UacEnvelopeV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != UAC_WIRE_VERSION
            || self.envelope_type != UAC_ENVELOPE_TYPE
            || !valid_id(&self.request_id)
            || self.host.is_empty()
            || self.host.len() > MAX_HOST_BYTES
            || self.host.chars().any(char::is_control)
            || self.user.is_empty()
            || self.user.len() > MAX_ACCOUNT_BYTES
            || self.user.chars().any(char::is_control)
            || self.sealed.is_empty()
            || self.sealed.len() > MAX_DEVICES
            || self.expires_at <= self.issued_at
        {
            return Err(Error::InvalidRequest("invalid UAC envelope".into()));
        }
        let mut fingerprints = BTreeSet::new();
        for body in &self.sealed {
            if !valid_fingerprint(&body.device_fingerprint)
                || !fingerprints.insert(&body.device_fingerprint)
                || decode_exact(&body.ephemeral_pub, 32).is_err()
                || decode_exact(&body.nonce, 12).is_err()
                || decode_base64url(&body.ciphertext)?.len() < 16
            {
                return Err(Error::InvalidRequest("invalid UAC sealed body".into()));
            }
        }
        let bytes =
            serde_json::to_vec(self).map_err(|error| Error::InvalidRequest(error.to_string()))?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::InvalidRequest("UAC envelope exceeds 3 MiB".into()));
        }
        Ok(())
    }

    pub fn validate_at(&self, now: i64) -> Result<(), Error> {
        self.validate()?;
        validate_request_timing(self.issued_at, self.expires_at, now)
    }

    /// Seals `request` to every active hardware UAC recipient in `devices`,
    /// returning the exact inner bytes, the transport envelope, and the
    /// per-device [`UacDenyKey`] table.
    pub fn seal<D: Borrow<DevicePublicRecordV1>>(
        request: &UacRequestV1,
        devices: &[D],
    ) -> Result<SealedUacRequestV1, Error> {
        let raw_json = request.raw_json()?;
        if devices.is_empty() || devices.len() > MAX_DEVICES {
            return Err(Error::InvalidRequest("invalid UAC recipient count".into()));
        }
        let mut sealed = Vec::with_capacity(devices.len());
        let mut deny_keys = BTreeMap::new();
        for device in devices {
            let device = device.borrow();
            let (body, deny_key) = seal_uac_v1(&raw_json, device)?;
            if deny_keys
                .insert(device.fingerprint.clone(), deny_key)
                .is_some()
            {
                return Err(Error::InvalidRequest(
                    "duplicate UAC recipient device fingerprint".into(),
                ));
            }
            sealed.push(body);
        }
        let user = request
            .trusted
            .requesting_user
            .clone()
            .unwrap_or_else(|| request.trusted.target_admin_account.clone());
        let envelope = Self {
            version: UAC_WIRE_VERSION,
            envelope_type: UAC_ENVELOPE_TYPE.into(),
            request_id: request.request_id.clone(),
            host: request.trusted.host.clone(),
            user,
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            sealed,
        };
        envelope.validate()?;
        Ok(SealedUacRequestV1 {
            raw_json,
            envelope,
            deny_keys,
        })
    }

    /// Opens the body addressed to `device_fingerprint`, parses the inner JSON
    /// while rejecting duplicate object keys, validates timestamps at `now`,
    /// and verifies envelope-vs-inner consistency (`request_id`, `host`,
    /// `issued_at`, `expires_at`). Returns `Ok(None)` if this device is not a
    /// recipient.
    pub fn open_at(
        &self,
        device_fingerprint: &str,
        box_secret: &StaticSecret,
        now: i64,
    ) -> Result<Option<OpenedUacRequestV1>, Error> {
        self.validate_at(now)?;
        let Some(sealed) = self
            .sealed
            .iter()
            .find(|body| body.device_fingerprint == device_fingerprint)
        else {
            return Ok(None);
        };
        let (raw_json, deny_key) =
            unseal_v1_with_derived_key(sealed, box_secret, UacDenyKey::derive_from_shared)?;
        let request = parse_uac_request_at(&raw_json, now)?;
        if request.request_id != self.request_id
            || request.trusted.host != self.host
            || request.issued_at != self.issued_at
            || request.expires_at != self.expires_at
        {
            return Err(Error::InvalidRequest(
                "sealed UAC request does not match its envelope".into(),
            ));
        }
        Ok(Some(OpenedUacRequestV1 {
            raw_json,
            request,
            deny_key,
        }))
    }
}

/// Seals `raw_uac_request_json` to one active hardware UAC recipient device
/// (`SecureEnclave` or `WebAuthn`) using the shared X25519 + ChaCha20-Poly1305
/// primitive and returns the sealed body along with its derived [`UacDenyKey`].
pub fn seal_uac_v1(
    raw_uac_request_json: &[u8],
    device: &DevicePublicRecordV1,
) -> Result<(SealedDeviceBodyV1, UacDenyKey), Error> {
    if !device.active || !is_uac_device(device) {
        return Err(Error::InvalidRequest(
            "UAC recipients must be active hardware devices".into(),
        ));
    }
    seal_v1_with_derived_key(raw_uac_request_json, device, UacDenyKey::derive_from_shared)
}

/// Parses raw UAC request JSON while rejecting duplicate object keys at every
/// nesting depth, then validates both structure and ingress timestamps at `now`.
pub fn parse_uac_request_at(raw: &[u8], now: i64) -> Result<UacRequestV1, Error> {
    let request = parse_uac_request_strict(raw)?;
    request.validate_at(now)?;
    Ok(request)
}

fn parse_uac_request_strict(raw: &[u8]) -> Result<UacRequestV1, Error> {
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(Error::InvalidRequest("UAC request exceeds 256 KiB".into()));
    }
    let value = strict_json_value(raw)?;
    let request: UacRequestV1 = serde_json::from_value(value)
        .map_err(|error| Error::InvalidRequest(format!("decode UAC request: {error}")))?;
    request.validate()?;
    Ok(request)
}

fn validate_uac_decision_timing(issued_at: i64, expires_at: i64, now: i64) -> Result<(), Error> {
    if issued_at > now.saturating_add(MAX_REQUEST_ISSUANCE_SKEW_SECS) {
        return Err(Error::InvalidRequest(
            "request issuance time is outside clock skew".into(),
        ));
    }
    if expires_at <= now {
        return Err(Error::InvalidRequest("request has expired".into()));
    }
    let lifetime = expires_at
        .checked_sub(issued_at)
        .ok_or_else(|| Error::InvalidRequest("invalid request lifetime".into()))?;
    if lifetime <= 0 || lifetime > MAX_REQUEST_LIFETIME_SECS {
        return Err(Error::InvalidRequest(
            "request lifetime is outside the allowed range".into(),
        ));
    }
    Ok(())
}

/// A native Secure Enclave approval for a Windows UAC elevation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacApproveNativeV1 {
    pub version: u8,
    pub request_id: String,
    pub device_fingerprint: String,
    pub signature: String,
}

impl UacApproveNativeV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != UAC_WIRE_VERSION
            || !valid_id(&self.request_id)
            || !valid_fingerprint(&self.device_fingerprint)
            || !(8..=MAX_SIGNATURE_BYTES).contains(&decode_base64url(&self.signature)?.len())
        {
            return Err(Error::BadVerdict(
                "invalid native UAC approval shape".into(),
            ));
        }
        Ok(())
    }
}

/// A `WebAuthn` hardware-backed approval for a Windows UAC elevation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacApproveWebauthnV1 {
    pub version: u8,
    pub request_id: String,
    pub device_fingerprint: String,
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}

impl UacApproveWebauthnV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        let credential_id = decode_base64url(&self.credential_id)?;
        let authenticator_data = decode_base64url(&self.authenticator_data)?;
        let client_data = decode_base64url(&self.client_data_json)?;
        let signature = decode_base64url(&self.signature)?;
        if self.version != UAC_WIRE_VERSION
            || !valid_id(&self.request_id)
            || !valid_fingerprint(&self.device_fingerprint)
            || !(1..=MAX_CREDENTIAL_ID_BYTES).contains(&credential_id.len())
            || !(37..=1024).contains(&authenticator_data.len())
            || client_data.is_empty()
            || client_data.len() > 16 * 1024
            || !(8..=MAX_SIGNATURE_BYTES).contains(&signature.len())
        {
            return Err(Error::BadVerdict(
                "invalid WebAuthn UAC approval shape".into(),
            ));
        }
        Ok(())
    }
}

/// An authenticated denial of a Windows UAC elevation request, bound to the
/// exact request and device using the per-request [`UacDenyKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacDenyV1 {
    pub version: u8,
    pub request_id: String,
    pub device_fingerprint: String,
    /// Base64url 32-byte HMAC-SHA256 from [`uac_deny_mac`].
    pub mac: String,
}

impl UacDenyV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != UAC_WIRE_VERSION
            || !valid_id(&self.request_id)
            || !valid_fingerprint(&self.device_fingerprint)
            || decode_exact(&self.mac, 32).is_err()
        {
            return Err(Error::BadVerdict("invalid UAC denial shape".into()));
        }
        Ok(())
    }
}

/// Tagged decision enum for the Windows UAC elevation lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum UacDecisionV1 {
    #[serde(rename = "windows_uac_approve_native")]
    ApproveNative(UacApproveNativeV1),
    #[serde(rename = "windows_uac_approve_webauthn")]
    ApproveWebauthn(UacApproveWebauthnV1),
    #[serde(rename = "windows_uac_deny")]
    Deny(UacDenyV1),
}

impl UacDecisionV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        match self {
            Self::ApproveNative(approval) => approval.validate_shape(),
            Self::ApproveWebauthn(approval) => approval.validate_shape(),
            Self::Deny(denial) => denial.validate_shape(),
        }
    }

    pub fn request_id(&self) -> &str {
        match self {
            Self::ApproveNative(approval) => &approval.request_id,
            Self::ApproveWebauthn(approval) => &approval.request_id,
            Self::Deny(denial) => &denial.request_id,
        }
    }

    pub fn device_fingerprint(&self) -> &str {
        match self {
            Self::ApproveNative(approval) => &approval.device_fingerprint,
            Self::ApproveWebauthn(approval) => &approval.device_fingerprint,
            Self::Deny(denial) => &denial.device_fingerprint,
        }
    }
}

/// Domain-separated 32-byte challenge signed by a hardware device to approve
/// one exact serialized [`UacRequestV1`].
pub fn uac_approve_challenge(raw_uac_request_json: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(UAC_APPROVE_CHALLENGE_DOMAIN);
    hash.update(raw_uac_request_json);
    hash.finalize().into()
}

fn uac_deny_hmac(
    key: &UacDenyKey,
    raw_uac_request_json: &[u8],
    request_id: &str,
    device_fingerprint: &str,
) -> Hmac<Sha256> {
    let mut mac = hmac_sha256(&key.0);
    mac.update(UAC_DENY_MAC_DOMAIN);
    let request_hash = Sha256::digest(raw_uac_request_json);
    mac.update(&request_hash);
    for field in [request_id.as_bytes(), device_fingerprint.as_bytes()] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field);
    }
    mac
}

/// Computes the 32-byte HMAC-SHA256 authenticating a [`UacDenyV1`] for one
/// exact serialized request and device.
pub fn uac_deny_mac(
    key: &UacDenyKey,
    raw_uac_request_json: &[u8],
    request_id: &str,
    device_fingerprint: &str,
) -> [u8; 32] {
    uac_deny_hmac(key, raw_uac_request_json, request_id, device_fingerprint)
        .finalize()
        .into_bytes()
        .into()
}

/// Builds a validated, MAC-authenticated [`UacDenyV1`] for one request and
/// device.
pub fn build_uac_deny_v1(
    key: &UacDenyKey,
    raw_uac_request_json: &[u8],
    request_id: &str,
    device_fingerprint: &str,
) -> Result<UacDenyV1, Error> {
    let mac = uac_deny_mac(key, raw_uac_request_json, request_id, device_fingerprint);
    let denial = UacDenyV1 {
        version: UAC_WIRE_VERSION,
        request_id: request_id.to_owned(),
        device_fingerprint: device_fingerprint.to_owned(),
        mac: encode_base64url(&mac),
    };
    denial.validate_shape()?;
    Ok(denial)
}

/// Verifies a native Secure Enclave UAC approval against a pinned
/// [`DeviceKindV1::SecureEnclave`] device record.
pub fn verify_native_uac_approval_v1(
    approval: &UacApproveNativeV1,
    raw_uac_request_json: &[u8],
    device: &DevicePublicRecordV1,
    now: i64,
) -> Result<(), Error> {
    let request = parse_uac_request_strict(raw_uac_request_json)?;
    validate_uac_decision_timing(request.issued_at, request.expires_at, now)?;
    approval.validate_shape()?;
    device.validate()?;
    if device.kind != DeviceKindV1::SecureEnclave
        || approval.device_fingerprint != device.fingerprint
        || approval.request_id != request.request_id
    {
        return Err(Error::BadVerdict(
            "native UAC approval does not match a Secure Enclave device or request".into(),
        ));
    }
    let key = crate::native_v1::sec1_p256_verifying_key(&decode_base64url(
        &device.credential_public_key,
    )?)?;
    let signature = Signature::from_der(&decode_base64url(&approval.signature)?)
        .map_err(|_| Error::InvalidSignature)?;
    key.verify(&uac_approve_challenge(raw_uac_request_json), &signature)
        .map_err(|_| Error::InvalidSignature)
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    type_: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", alias = "cross_origin", default)]
    cross_origin: bool,
}

/// Verifies a `WebAuthn` hardware UAC approval against a pinned
/// [`DeviceKindV1::Webauthn`] device record.
pub fn verify_webauthn_uac_approval_v1(
    approval: &UacApproveWebauthnV1,
    raw_uac_request_json: &[u8],
    device: &DevicePublicRecordV1,
    config: &HookConfigV1,
    now: i64,
) -> Result<AssertionOutcomeV1, Error> {
    let request = parse_uac_request_strict(raw_uac_request_json)?;
    validate_uac_decision_timing(request.issued_at, request.expires_at, now)?;
    config.validate()?;
    approval.validate_shape()?;
    device.validate()?;
    if device.kind != DeviceKindV1::Webauthn
        || approval.device_fingerprint != device.fingerprint
        || approval.credential_id != device.credential_id
        || approval.request_id != request.request_id
    {
        return Err(Error::BadVerdict(
            "WebAuthn UAC approval does not match a pinned hardware device or request".into(),
        ));
    }

    let client_data_json = decode_base64url(&approval.client_data_json)?;
    let client_data: ClientData = serde_json::from_value(
        strict_json_value(&client_data_json).map_err(|_| Error::MalformedClientData)?,
    )
    .map_err(|_| Error::MalformedClientData)?;
    if client_data.type_ != "webauthn.get" {
        return Err(Error::UnexpectedCredentialType);
    }
    if client_data.origin != config.origin || client_data.cross_origin {
        return Err(Error::BadOrigin);
    }
    let expected_challenge = URL_SAFE_NO_PAD.encode(uac_approve_challenge(raw_uac_request_json));
    if client_data.challenge != expected_challenge {
        return Err(Error::BadChallenge);
    }

    let authenticator_data = decode_base64url(&approval.authenticator_data)?;
    if authenticator_data.len() < 37 {
        return Err(Error::MalformedAuthenticatorData);
    }
    let expected_rp_hash: [u8; 32] = Sha256::digest(config.rp_id.as_bytes()).into();
    if authenticator_data[..32] != expected_rp_hash {
        return Err(Error::BadRpId);
    }
    let flags = authenticator_data[32];
    if flags & 0x01 == 0 {
        return Err(Error::MissingUserPresence);
    }
    if flags & 0x04 == 0 {
        return Err(Error::MissingUserVerification);
    }

    let credential_public_key = decode_base64url(&device.credential_public_key)?;
    let verifying_key = cose_p256_verifying_key(&credential_public_key)?;
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data_json));
    let signature = Signature::from_der(&decode_base64url(&approval.signature)?)
        .map_err(|_| Error::InvalidSignature)?;
    verifying_key
        .verify(&signed, &signature)
        .map_err(|_| Error::InvalidSignature)?;

    let observed_sign_count = u32::from_be_bytes(
        authenticator_data[33..37]
            .try_into()
            .map_err(|_| Error::MalformedAuthenticatorData)?,
    );
    Ok(AssertionOutcomeV1 {
        observed_sign_count,
        counter_regressed: observed_sign_count > 0
            && device.sign_count > 0
            && observed_sign_count <= device.sign_count,
    })
}

/// Verifies a `WebAuthn` UAC approval assertion without knowing the sealed
/// request plaintext, checking device binding, origin, RP ID, UP+UV flags,
/// 32-byte base64url challenge format, and P-256 signature.
pub fn verify_uac_webauthn_assertion_v1(
    approval: &UacApproveWebauthnV1,
    device: &DevicePublicRecordV1,
    config: &HookConfigV1,
) -> Result<VerifiedAssertionV1, Error> {
    approval.validate_shape()?;
    let (outcome, assertion_hash) = verify_webauthn_assertion_fields(
        &approval.device_fingerprint,
        &approval.credential_id,
        &approval.authenticator_data,
        &approval.client_data_json,
        &approval.signature,
        None,
        device,
        config,
    )?;
    Ok(VerifiedAssertionV1 {
        sign_count: outcome.observed_sign_count,
        assertion_hash,
    })
}

/// Verifies a [`UacDenyV1`] using constant-time HMAC verification against the
/// per-request [`UacDenyKey`] retained by the host when sealing to `device`.
/// Only [`DeviceKindV1::SecureEnclave`] and [`DeviceKindV1::Webauthn`] devices
/// are accepted.
pub fn verify_uac_deny_v1(
    denial: &UacDenyV1,
    raw_uac_request_json: &[u8],
    request_id: &str,
    device: &DevicePublicRecordV1,
    key: &UacDenyKey,
) -> Result<(), Error> {
    device.validate()?;
    denial.validate_shape()?;
    if !is_uac_device(device)
        || denial.request_id != request_id
        || denial.device_fingerprint != device.fingerprint
    {
        return Err(Error::BadVerdict(
            "UAC denial does not match request or pinned hardware device".into(),
        ));
    }
    let received_mac = decode_exact(&denial.mac, 32)?;
    let verifier = uac_deny_hmac(
        key,
        raw_uac_request_json,
        &denial.request_id,
        &denial.device_fingerprint,
    );
    verifier
        .verify_slice(&received_mac)
        .map_err(|_| Error::InvalidSignature)
}

/// Returns whether a pinned device is eligible for Windows UAC elevation
/// approvals (`SecureEnclave` or `WebAuthn`). Software keys are excluded.
pub fn is_uac_device(device: &DevicePublicRecordV1) -> bool {
    matches!(
        device.kind,
        DeviceKindV1::Webauthn | DeviceKindV1::SecureEnclave
    )
}

/// Selects active hardware devices eligible to receive Windows UAC elevation
/// envelopes.
pub fn uac_recipients(registry: &DeviceRegistryV1) -> Vec<&DevicePublicRecordV1> {
    registry
        .devices
        .iter()
        .filter(|device| device.active && is_uac_device(device))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthDecisionV1, AuthEnvelopeV1, AuthRequestV1, DecisionV1, RequestEnvelopeV1, RequestV1,
        VERSION_V1, approve_challenge, auth_challenge, device_fingerprint, filter_deny_mac,
        seal_v1_with_filter_key, unseal_v1_with_filter_key,
    };
    use p256::{
        ecdsa::{SigningKey, signature::Signer as _},
        elliptic_curve::Generate as _,
    };

    const NOW: i64 = 10_000;

    fn signing_key() -> SigningKey {
        SigningKey::generate()
    }

    fn secure_enclave_device(key: &SigningKey, box_key: &[u8; 32]) -> DevicePublicRecordV1 {
        let point = key.verifying_key().to_sec1_point(false);
        let sec1 = point.as_bytes();
        let credential_id = crate::native_v1::native_credential_id(sec1);
        DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::SecureEnclave,
            fingerprint: device_fingerprint(&credential_id, sec1, box_key),
            credential_id: encode_base64url(&credential_id),
            credential_public_key: encode_base64url(sec1),
            box_public_key: encode_base64url(box_key),
            label: "enclave".into(),
            api_token_hash: encode_base64url(&[7; 32]),
            sign_count: 0,
            active: true,
        }
    }

    fn webauthn_fixture(
        key: &SigningKey,
        box_key: &[u8; 32],
    ) -> (DevicePublicRecordV1, HookConfigV1) {
        let point = key.verifying_key().to_sec1_point(false);
        let cose = crate::webauthn_v1::tests::cose_key(point.x().unwrap(), point.y().unwrap());
        let credential_id = vec![7; 32];
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::Webauthn,
            fingerprint: device_fingerprint(&credential_id, &cose, box_key),
            credential_id: encode_base64url(&credential_id),
            credential_public_key: encode_base64url(&cose),
            box_public_key: encode_base64url(box_key),
            label: "webauthn".into(),
            api_token_hash: encode_base64url(&[9; 32]),
            sign_count: 5,
            active: true,
        };
        let config = HookConfigV1 {
            version: VERSION_V1,
            origin: "https://sudo.example".into(),
            rp_id: "sudo.example".into(),
            server_base_url: "https://sudo.example".into(),
        };
        (device, config)
    }

    fn sample_binary() -> UacBinaryInfoV1 {
        UacBinaryInfoV1 {
            path: r"C:\Program Files\Example\installer.exe".into(),
            sha256: Some("0123456789abcdef".repeat(4)),
            signature: UacSignatureStatusV1::Verified {
                publisher: "Example Corp".into(),
                issuer: Some("Example Code Signing CA".into()),
                thumbprint: Some("ABCDEF0123456789ABCDEF0123456789ABCDEF01".into()),
            },
            product_name: Some("Example Installer".into()),
            file_description: Some("Installs Example".into()),
            company_name: Some("Example Corp".into()),
            file_version: Some("1.2.3.4".into()),
            zone_id: Some(3),
            host_url: Some("https://downloads.example/installer.exe".into()),
            referrer_url: Some("https://downloads.example/".into()),
        }
    }

    fn sample_uac_request() -> UacRequestV1 {
        UacRequestV1 {
            version: UAC_WIRE_VERSION,
            request_type: UAC_REQUEST_TYPE.into(),
            request_id: "uac-1".into(),
            nonce: encode_base64url(&[5; 16]),
            trusted: TrustedUacContextV1 {
                host: "win-host.example".into(),
                session_id: 1,
                requesting_user: Some(r"WORKGROUP\alice".into()),
                requesting_sid: Some("S-1-5-21-0-0-0-1001".into()),
                target_admin_account: r"BUILTIN\Administrator".into(),
                secure_desktop: true,
            },
            observed: ObservedUacTargetV1::Available(UacTargetV1 {
                request_kind: UacRequestKindV1::Exe {
                    application_name: r"C:\Program Files\Example\installer.exe".into(),
                    command_line: Some(r#""C:\Program Files\Example\installer.exe" /quiet"#.into()),
                    dll_param: None,
                },
                trust_state: UacTrustStateV1::Trusted,
                binary: Some(sample_binary()),
                msi_package: None,
                caller_pid: Some(4200),
                caller_chain: vec![UacProcessEntryV1 {
                    pid: 4200,
                    image: r"C:\Windows\explorer.exe".into(),
                }],
                is_shell_or_interpreter: false,
            }),
            issued_at: NOW,
            expires_at: NOW + 90,
        }
    }

    fn native_approval(
        key: &SigningKey,
        raw: &[u8],
        device: &DevicePublicRecordV1,
    ) -> UacApproveNativeV1 {
        let signature: Signature = key.sign(&uac_approve_challenge(raw));
        UacApproveNativeV1 {
            version: UAC_WIRE_VERSION,
            request_id: "uac-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: encode_base64url(signature.to_der().as_bytes()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn webauthn_approval(
        key: &SigningKey,
        device: &DevicePublicRecordV1,
        client_type: &str,
        challenge: [u8; 32],
        origin: &str,
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        cross_origin: bool,
    ) -> UacApproveWebauthnV1 {
        let client = format!(
            r#"{{"type":"{}","challenge":"{}","origin":"{}","crossOrigin":{}}}"#,
            client_type,
            URL_SAFE_NO_PAD.encode(challenge),
            origin,
            cross_origin,
        );
        let mut authenticator_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let signature: Signature = key.sign(&signed);
        UacApproveWebauthnV1 {
            version: UAC_WIRE_VERSION,
            request_id: "uac-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            credential_id: device.credential_id.clone(),
            authenticator_data: encode_base64url(&authenticator_data),
            client_data_json: encode_base64url(client.as_bytes()),
            signature: encode_base64url(signature.to_der().as_bytes()),
        }
    }

    #[test]
    fn seal_open_approve_and_deny_round_trip_for_hardware_devices() {
        let enclave_key = signing_key();
        let enclave_box = StaticSecret::from([11; 32]);
        let enclave_pub = x25519_dalek::PublicKey::from(&enclave_box).to_bytes();
        let enclave = secure_enclave_device(&enclave_key, &enclave_pub);

        let webauthn_key = signing_key();
        let webauthn_box = StaticSecret::from([12; 32]);
        let webauthn_pub = x25519_dalek::PublicKey::from(&webauthn_box).to_bytes();
        let (webauthn, config) = webauthn_fixture(&webauthn_key, &webauthn_pub);

        let request = sample_uac_request();
        let sealed = UacEnvelopeV1::seal(&request, &[&enclave, &webauthn]).unwrap();
        sealed.envelope.validate_at(NOW).unwrap();
        assert_eq!(sealed.envelope.user, r"WORKGROUP\alice");

        let opened_enclave = sealed
            .envelope
            .open_at(&enclave.fingerprint, &enclave_box, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(opened_enclave.raw_json, sealed.raw_json);
        assert_eq!(opened_enclave.request, request);
        assert_eq!(
            opened_enclave.deny_key.as_bytes(),
            sealed.deny_keys[&enclave.fingerprint].as_bytes()
        );
        assert_eq!(
            format!("{:?}", opened_enclave.deny_key),
            "UacDenyKey([redacted])"
        );

        let approval = native_approval(&enclave_key, &opened_enclave.raw_json, &enclave);
        verify_native_uac_approval_v1(&approval, &sealed.raw_json, &enclave, NOW).unwrap();
        // Decision remains valid after the 30s ingress skew window while still unexpired.
        verify_native_uac_approval_v1(&approval, &sealed.raw_json, &enclave, NOW + 60).unwrap();
        assert!(
            verify_native_uac_approval_v1(&approval, &sealed.raw_json, &enclave, NOW + 90).is_err()
        );

        let denial = build_uac_deny_v1(
            &opened_enclave.deny_key,
            &opened_enclave.raw_json,
            &request.request_id,
            &enclave.fingerprint,
        )
        .unwrap();
        verify_uac_deny_v1(
            &denial,
            &sealed.raw_json,
            &request.request_id,
            &enclave,
            &sealed.deny_keys[&enclave.fingerprint],
        )
        .unwrap();

        let opened_webauthn = sealed
            .envelope
            .open_at(&webauthn.fingerprint, &webauthn_box, NOW)
            .unwrap()
            .unwrap();
        let webauthn_decision = webauthn_approval(
            &webauthn_key,
            &webauthn,
            "webauthn.get",
            uac_approve_challenge(&opened_webauthn.raw_json),
            &config.origin,
            &config.rp_id,
            0x05,
            6,
            false,
        );
        let outcome = verify_webauthn_uac_approval_v1(
            &webauthn_decision,
            &sealed.raw_json,
            &webauthn,
            &config,
            NOW + 45,
        )
        .unwrap();
        assert_eq!(outcome.observed_sign_count, 6);
        assert!(!outcome.counter_regressed);

        let webauthn_denial = build_uac_deny_v1(
            &opened_webauthn.deny_key,
            &opened_webauthn.raw_json,
            &request.request_id,
            &webauthn.fingerprint,
        )
        .unwrap();
        verify_uac_deny_v1(
            &webauthn_denial,
            &sealed.raw_json,
            &request.request_id,
            &webauthn,
            &sealed.deny_keys[&webauthn.fingerprint],
        )
        .unwrap();
    }

    #[test]
    fn uac_wire_lane_is_isolated_from_command_and_auth_lanes() {
        let request = sample_uac_request();
        let raw = request.raw_json().unwrap();
        assert!(serde_json::from_slice::<RequestV1>(&raw).is_err());
        assert!(serde_json::from_slice::<AuthRequestV1>(&raw).is_err());

        let key = signing_key();
        let box_secret = StaticSecret::from([13; 32]);
        let box_pub = x25519_dalek::PublicKey::from(&box_secret).to_bytes();
        let device = secure_enclave_device(&key, &box_pub);
        let sealed = UacEnvelopeV1::seal(&request, &[&device]).unwrap();
        let env_bytes = serde_json::to_vec(&sealed.envelope).unwrap();
        let as_legacy_env: Result<RequestEnvelopeV1, _> = serde_json::from_slice(&env_bytes);
        assert!(as_legacy_env.is_err() || as_legacy_env.unwrap().validate().is_err());
        let as_auth_env: Result<AuthEnvelopeV1, _> = serde_json::from_slice(&env_bytes);
        assert!(as_auth_env.is_err() || as_auth_env.unwrap().validate().is_err());

        let decision = UacDecisionV1::ApproveNative(native_approval(&key, &raw, &device));
        let decision_bytes = serde_json::to_vec(&decision).unwrap();
        assert!(serde_json::from_slice::<DecisionV1>(&decision_bytes).is_err());
        assert!(serde_json::from_slice::<AuthDecisionV1>(&decision_bytes).is_err());

        // Cross-lane challenge separation.
        assert_ne!(uac_approve_challenge(&raw), approve_challenge(&raw));
        assert_ne!(uac_approve_challenge(&raw), auth_challenge(&raw));
        let old_sig: Signature = key.sign(&approve_challenge(&raw));
        let bad_approval = UacApproveNativeV1 {
            version: UAC_WIRE_VERSION,
            request_id: request.request_id.clone(),
            device_fingerprint: device.fingerprint.clone(),
            signature: encode_base64url(old_sig.to_der().as_bytes()),
        };
        assert!(matches!(
            verify_native_uac_approval_v1(&bad_approval, &raw, &device, NOW),
            Err(Error::InvalidSignature)
        ));

        // Deny key domain separation from FilterDenyKey on the same shared secret.
        let shared = [42_u8; 32];
        let uac_key = UacDenyKey::derive_from_shared(&shared);
        let (body, filter_key) = seal_v1_with_filter_key(&raw, &device).unwrap();
        let (_, opened_filter_key) = unseal_v1_with_filter_key(&body, &box_secret).unwrap();
        let filter_mac = filter_deny_mac(
            &filter_key,
            &raw,
            &request.request_id,
            &device.fingerprint,
            "filter",
            "reason",
        );
        let opened_filter_mac = filter_deny_mac(
            &opened_filter_key,
            &raw,
            &request.request_id,
            &device.fingerprint,
            "filter",
            "reason",
        );
        assert_eq!(filter_mac, opened_filter_mac);
        assert_ne!(uac_key.as_bytes(), &shared);
    }

    #[test]
    fn software_and_inactive_devices_are_excluded_everywhere() {
        let key = signing_key();
        let box_secret = StaticSecret::from([14; 32]);
        let box_pub = x25519_dalek::PublicKey::from(&box_secret).to_bytes();
        let mut software = secure_enclave_device(&key, &box_pub);
        software.kind = DeviceKindV1::Software;
        let mut inactive = secure_enclave_device(&key, &[15; 32]);
        inactive.active = false;
        let active_enclave = secure_enclave_device(&key, &[16; 32]);
        let (active_webauthn, _) = webauthn_fixture(&signing_key(), &[17; 32]);

        let registry = DeviceRegistryV1 {
            version: VERSION_V1,
            devices: vec![
                software.clone(),
                inactive.clone(),
                active_enclave,
                active_webauthn,
            ],
        };
        let recipients = uac_recipients(&registry);
        assert_eq!(recipients.len(), 2);
        assert!(recipients.iter().all(|device| is_uac_device(device)));

        let request = sample_uac_request();
        let raw = request.raw_json().unwrap();
        assert!(seal_uac_v1(&raw, &software).is_err());
        assert!(seal_uac_v1(&raw, &inactive).is_err());
        assert!(UacEnvelopeV1::seal(&request, &[&software]).is_err());
        assert!(UacEnvelopeV1::seal(&request, &[&inactive]).is_err());

        let approval = native_approval(&key, &raw, &software);
        assert!(verify_native_uac_approval_v1(&approval, &raw, &software, NOW).is_err());

        let deny_key = UacDenyKey::derive_from_shared(&[18; 32]);
        let denial =
            build_uac_deny_v1(&deny_key, &raw, &request.request_id, &software.fingerprint).unwrap();
        assert!(
            verify_uac_deny_v1(&denial, &raw, &request.request_id, &software, &deny_key).is_err()
        );
    }

    #[test]
    fn open_at_rejects_duplicate_json_keys_and_envelope_mismatches() {
        let key = signing_key();
        let box_secret = StaticSecret::from([19; 32]);
        let box_pub = x25519_dalek::PublicKey::from(&box_secret).to_bytes();
        let device = secure_enclave_device(&key, &box_pub);
        let request = sample_uac_request();

        // Duplicate key inside sealed request bytes must be rejected by open_at.
        let mut dup_json = String::from_utf8(request.raw_json().unwrap()).unwrap();
        dup_json = dup_json.replacen(
            r#""request_id":"uac-1""#,
            r#""request_id":"uac-1","request_id":"uac-1""#,
            1,
        );
        let (sealed_dup, _) = seal_uac_v1(dup_json.as_bytes(), &device).unwrap();
        let dup_envelope = UacEnvelopeV1 {
            version: UAC_WIRE_VERSION,
            envelope_type: UAC_ENVELOPE_TYPE.into(),
            request_id: "uac-1".into(),
            host: request.trusted.host.clone(),
            user: r"WORKGROUP\alice".into(),
            issued_at: NOW,
            expires_at: NOW + 90,
            sealed: vec![sealed_dup],
        };
        assert!(
            dup_envelope
                .open_at(&device.fingerprint, &box_secret, NOW)
                .is_err()
        );
        assert!(parse_uac_request_at(dup_json.as_bytes(), NOW).is_err());

        // Envelope vs inner consistency checks.
        let sealed = UacEnvelopeV1::seal(&request, &[&device]).unwrap();
        let mut bad_id = sealed.envelope.clone();
        bad_id.request_id = "uac-other".into();
        assert!(
            bad_id
                .open_at(&device.fingerprint, &box_secret, NOW)
                .is_err()
        );

        let mut bad_host = sealed.envelope.clone();
        bad_host.host = "other-host.example".into();
        assert!(
            bad_host
                .open_at(&device.fingerprint, &box_secret, NOW)
                .is_err()
        );

        let mut bad_times = sealed.envelope.clone();
        bad_times.issued_at += 1;
        assert!(
            bad_times
                .open_at(&device.fingerprint, &box_secret, NOW)
                .is_err()
        );

        let mut bad_expiry = sealed.envelope.clone();
        bad_expiry.expires_at -= 1;
        assert!(
            bad_expiry
                .open_at(&device.fingerprint, &box_secret, NOW)
                .is_err()
        );

        // Non-recipient returns Ok(None).
        let other_fp = encode_base64url(&[99; 16]);
        assert!(
            sealed
                .envelope
                .open_at(&other_fp, &box_secret, NOW)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn uac_deny_mac_binds_request_bytes_id_device_and_key() {
        let key = signing_key();
        let box_secret = StaticSecret::from([20; 32]);
        let box_pub = x25519_dalek::PublicKey::from(&box_secret).to_bytes();
        let device = secure_enclave_device(&key, &box_pub);
        let request = sample_uac_request();
        let sealed = UacEnvelopeV1::seal(&request, &[&device]).unwrap();
        let deny_key = &sealed.deny_keys[&device.fingerprint];

        let denial = build_uac_deny_v1(
            deny_key,
            &sealed.raw_json,
            &request.request_id,
            &device.fingerprint,
        )
        .unwrap();
        verify_uac_deny_v1(
            &denial,
            &sealed.raw_json,
            &request.request_id,
            &device,
            deny_key,
        )
        .unwrap();

        // Wrong request bytes.
        let mut modified_raw = sealed.raw_json.clone();
        modified_raw.push(b' ');
        assert!(matches!(
            verify_uac_deny_v1(
                &denial,
                &modified_raw,
                &request.request_id,
                &device,
                deny_key
            ),
            Err(Error::InvalidSignature)
        ));

        // Wrong key.
        let wrong_key = UacDenyKey::derive_from_shared(&[21; 32]);
        assert!(matches!(
            verify_uac_deny_v1(
                &denial,
                &sealed.raw_json,
                &request.request_id,
                &device,
                &wrong_key
            ),
            Err(Error::InvalidSignature)
        ));

        // Wrong request ID.
        assert!(matches!(
            verify_uac_deny_v1(&denial, &sealed.raw_json, "uac-other", &device, deny_key),
            Err(Error::BadVerdict(_))
        ));

        // Tampered MAC.
        let mut tampered = denial;
        tampered.mac = encode_base64url(&[0; 32]);
        assert!(matches!(
            verify_uac_deny_v1(
                &tampered,
                &sealed.raw_json,
                &request.request_id,
                &device,
                deny_key
            ),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn webauthn_uac_approval_enforces_origin_rp_challenge_uv_and_counter() {
        let key = signing_key();
        let (device, config) = webauthn_fixture(&key, &[22; 32]);
        let raw = sample_uac_request().raw_json().unwrap();

        // Counter regression reported when observed <= stored (device.sign_count == 5).
        let regressed = webauthn_approval(
            &key,
            &device,
            "webauthn.get",
            uac_approve_challenge(&raw),
            &config.origin,
            &config.rp_id,
            0x05,
            4,
            false,
        );
        let outcome =
            verify_webauthn_uac_approval_v1(&regressed, &raw, &device, &config, NOW).unwrap();
        assert!(outcome.counter_regressed);

        // Wrong challenge.
        let wrong_challenge = webauthn_approval(
            &key,
            &device,
            "webauthn.get",
            approve_challenge(&raw),
            &config.origin,
            &config.rp_id,
            0x05,
            6,
            false,
        );
        assert!(matches!(
            verify_webauthn_uac_approval_v1(&wrong_challenge, &raw, &device, &config, NOW),
            Err(Error::BadChallenge)
        ));

        // Cross-origin rejected.
        let cross_origin = webauthn_approval(
            &key,
            &device,
            "webauthn.get",
            uac_approve_challenge(&raw),
            &config.origin,
            &config.rp_id,
            0x05,
            6,
            true,
        );
        assert!(matches!(
            verify_webauthn_uac_approval_v1(&cross_origin, &raw, &device, &config, NOW),
            Err(Error::BadOrigin)
        ));

        // Wrong RP ID rejected.
        let wrong_rp = webauthn_approval(
            &key,
            &device,
            "webauthn.get",
            uac_approve_challenge(&raw),
            &config.origin,
            "evil.example",
            0x05,
            6,
            false,
        );
        assert!(matches!(
            verify_webauthn_uac_approval_v1(&wrong_rp, &raw, &device, &config, NOW),
            Err(Error::BadRpId)
        ));

        // Missing UV rejected.
        let no_uv = webauthn_approval(
            &key,
            &device,
            "webauthn.get",
            uac_approve_challenge(&raw),
            &config.origin,
            &config.rp_id,
            0x01,
            6,
            false,
        );
        assert!(matches!(
            verify_webauthn_uac_approval_v1(&no_uv, &raw, &device, &config, NOW),
            Err(Error::MissingUserVerification)
        ));
    }

    #[test]
    fn validation_enforces_sha256_and_caller_chain_bounds() {
        // Invalid sha256 lengths and non-hex rejected.
        for bad_hash in [
            "0123".to_owned(),
            "0".repeat(63),
            "0".repeat(65),
            "g".repeat(64),
        ] {
            let mut req = sample_uac_request();
            if let ObservedUacTargetV1::Available(ref mut target) = req.observed {
                target.binary.as_mut().unwrap().sha256 = Some(bad_hash);
            }
            assert!(req.validate().is_err());
        }

        // Uppercase hex sha256 accepted.
        let mut upper = sample_uac_request();
        if let ObservedUacTargetV1::Available(ref mut target) = upper.observed {
            target.binary.as_mut().unwrap().sha256 = Some("0123456789ABCDEF".repeat(4));
        }
        upper.validate().unwrap();

        // Caller chain capped at 8 entries.
        let mut chain_ok = sample_uac_request();
        if let ObservedUacTargetV1::Available(ref mut target) = chain_ok.observed {
            target.caller_chain = (0..8)
                .map(|pid| UacProcessEntryV1 {
                    pid,
                    image: format!(r"C:\Windows\proc{pid}.exe"),
                })
                .collect();
        }
        chain_ok.validate().unwrap();

        let mut chain_too_long = chain_ok;
        if let ObservedUacTargetV1::Available(ref mut target) = chain_too_long.observed {
            target.caller_chain.push(UacProcessEntryV1 {
                pid: 9,
                image: r"C:\Windows\proc9.exe".into(),
            });
        }
        assert!(chain_too_long.validate().is_err());
    }

    #[test]
    fn all_uac_variants_round_trip_and_ignore_unknown_fields() {
        let kinds = [
            UacRequestKindV1::Exe {
                application_name: r"C:\Windows\System32\cmd.exe".into(),
                command_line: Some("/c whoami".into()),
                dll_param: Some("shell32.dll".into()),
            },
            UacRequestKindV1::Msi {
                action: Some("install".into()),
                package_name: Some("app.msi".into()),
                product_name: Some("App".into()),
                publisher: Some("Publisher".into()),
                version: Some("2.0".into()),
                path: Some(r"C:\Temp\app.msi".into()),
            },
            UacRequestKindV1::Com {
                clsid: "{12345678-1234-1234-1234-1234567890AB}".into(),
                friendly_name: Some("Elevated Object".into()),
                server_binary: Some(r"C:\Windows\System32\comhost.dll".into()),
                requestor: Some("explorer.exe".into()),
            },
            UacRequestKindV1::ActiveX {
                local_install_source: Some(r"C:\Temp\control.cab".into()),
            },
            UacRequestKindV1::PackagedApp {
                application_name: Some("Terminal".into()),
                command_line: Some("wt.exe".into()),
                package_family_name: Some("Microsoft.WindowsTerminal_8wekyb3d8bbwe".into()),
                application_id: Some("App".into()),
            },
        ];
        for kind in kinds {
            let mut req = sample_uac_request();
            req.observed = ObservedUacTargetV1::Available(UacTargetV1 {
                request_kind: kind,
                trust_state: UacTrustStateV1::Untrusted,
                binary: Some(UacBinaryInfoV1 {
                    path: r"C:\Temp\target.bin".into(),
                    sha256: None,
                    signature: UacSignatureStatusV1::Invalid {
                        reason: "certificate expired".into(),
                    },
                    product_name: None,
                    file_description: None,
                    company_name: None,
                    file_version: None,
                    zone_id: None,
                    host_url: None,
                    referrer_url: None,
                }),
                msi_package: None,
                caller_pid: None,
                caller_chain: vec![],
                is_shell_or_interpreter: true,
            });
            let raw = req.raw_json().unwrap();
            let decoded = parse_uac_request_at(&raw, NOW).unwrap();
            assert_eq!(decoded, req);
        }

        // Observed::Unavailable variant round-trips and allows unknown fields (no deny_unknown_fields).
        let mut unavailable = sample_uac_request();
        unavailable.trusted.requesting_user = None;
        unavailable.observed = ObservedUacTargetV1::Unavailable {
            reason: Some("consent payload unavailable".into()),
        };
        let mut value = serde_json::to_value(&unavailable).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("future_field".into(), serde_json::json!(true));
        let raw_with_unknown = serde_json::to_vec(&value).unwrap();
        let parsed = parse_uac_request_at(&raw_with_unknown, NOW).unwrap();
        assert_eq!(parsed, unavailable);
    }

    #[test]
    fn uac_webauthn_shape_caps_credential_id_and_partial_verifier_enforces_assertion() {
        let key = signing_key();
        let (device, config) = webauthn_fixture(&key, &[5; 32]);
        let valid = webauthn_approval(
            &key,
            &device,
            "webauthn.get",
            [7; 32],
            &config.origin,
            &config.rp_id,
            0x05,
            3,
            false,
        );
        let verified = verify_uac_webauthn_assertion_v1(&valid, &device, &config).unwrap();
        assert_eq!(verified.sign_count, 3);
        assert!(crate::valid_sha256_hex(&verified.assertion_hash));

        // Credential ID capped at 1024 decoded bytes.
        let mut max_cred = valid.clone();
        max_cred.credential_id = encode_base64url(&vec![1; MAX_CREDENTIAL_ID_BYTES]);
        max_cred.validate_shape().unwrap();
        let mut oversized_cred = valid.clone();
        oversized_cred.credential_id = encode_base64url(&vec![1; MAX_CREDENTIAL_ID_BYTES + 1]);
        assert!(oversized_cred.validate_shape().is_err());

        // Forged signature is rejected.
        let mut bad_sig = valid.clone();
        bad_sig.signature = encode_base64url(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        assert!(matches!(
            verify_uac_webauthn_assertion_v1(&bad_sig, &device, &config),
            Err(Error::InvalidSignature)
        ));

        // Non-32-byte challenge is rejected.
        let short_challenge_client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
            URL_SAFE_NO_PAD.encode([1_u8; 16]),
            config.origin,
        );
        let mut auth_data = Sha256::digest(config.rp_id.as_bytes()).to_vec();
        auth_data.push(0x05);
        auth_data.extend_from_slice(&3_u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(short_challenge_client.as_bytes()));
        let sig: Signature = key.sign(&signed);
        let bad_challenge = UacApproveWebauthnV1 {
            authenticator_data: encode_base64url(&auth_data),
            client_data_json: encode_base64url(short_challenge_client.as_bytes()),
            signature: encode_base64url(sig.to_der().as_bytes()),
            ..valid
        };
        assert!(matches!(
            verify_uac_webauthn_assertion_v1(&bad_challenge, &device, &config),
            Err(Error::BadChallenge)
        ));
    }
}
