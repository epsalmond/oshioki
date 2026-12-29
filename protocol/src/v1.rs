//! Version-one wire types and cryptographic framing.
//!
//! Opaque bytes use unpadded base64url.  Validation happens at every trust
//! boundary; callers must not accept a merely deserializable message.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use hmac::{Hmac, Mac as _};
use p256::ecdsa::{Signature, signature::Verifier as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, native_v1::sec1_p256_verifying_key, webauthn_v1::cose_p256_verifying_key};

pub const VERSION_V1: u8 = 1;
/// Private framing version shared only by the root-owned sudo plugin and its
/// hook child. It is deliberately separate from the public `RequestV1` wire
/// version so an artifact mix cannot silently accept a partial context.
pub const PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION: u8 = 2;
pub const MAX_DEVICES: usize = 8;
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
pub const MAX_ENVELOPE_BYTES: usize = 3 * 1024 * 1024;
/// Maximum decoded byte length of a `WebAuthn` credential ID.
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1024;
/// Maximum decoded byte length of a DER ECDSA signature.
pub const MAX_SIGNATURE_BYTES: usize = 256;
/// Maximum number of effective environment entries in one request. Ordinary
/// shells can expose substantially more than the old 64-entry cap; the total
/// request byte bound and per-entry bounds remain the limiting factors.
pub const MAX_ENV_ENTRIES: usize = 4096;
/// The longest a request may be valid after it was issued. This is a
/// receiver policy rather than part of structural decoding, so old callers
/// that only need to inspect a request can keep using [`RequestV1::validate`].
pub const MAX_REQUEST_LIFETIME_SECS: i64 = 90;
/// The amount of clock skew receivers tolerate around their own wall clock
/// when checking a request's issuance time.
pub const MAX_REQUEST_ISSUANCE_SKEW_SECS: i64 = 30;
const CHALLENGE_DOMAIN: &[u8] = b"oshioki/approve/v1\0";
const DENY_DOMAIN: &[u8] = b"oshioki/deny/v1\0";
const FILTER_DENY_KEY_DOMAIN: &[u8] = b"oshioki/filter-deny-key/v1\0";
const FILTER_DENY_MAC_DOMAIN: &[u8] = b"oshioki/filter-deny/v1\0";
const FINGERPRINT_DOMAIN: &[u8] = b"oshioki/fingerprint/v1\0";

/// Maximum Unicode scalar values in a caller-supplied agent explanation.
pub const MAX_REASON_CHARS: usize = 512;
/// Maximum byte length of an origin kind identifier (`rex`, `wezterm`, etc.).
pub const MAX_ORIGIN_KIND_LEN: usize = 32;
/// Maximum Unicode scalar values of an origin target locator.
pub const MAX_ORIGIN_TARGET_CHARS: usize = 256;
/// Maximum byte length of a safety filter name in `FilterDenyV1`.
pub const MAX_FILTER_NAME_LEN: usize = 64;
/// Maximum Unicode scalar values of safety-filter feedback returned to the agent.
pub const MAX_FILTER_FEEDBACK_CHARS: usize = 512;

/// Identifies the terminal, multiplexer, or harness session that originated a
/// request so an approver with a matching opener can jump to it.
///
/// Both fields are untrusted display/routing hints captured from the caller's
/// environment; approvers must never pass them through a shell or open
/// unvalidated URI schemes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginRefV1 {
    pub kind: String,
    pub target: String,
}

impl OriginRefV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_origin_kind(&self.kind) || !valid_origin_target_for_kind(&self.kind, &self.target)
        {
            return Err(Error::InvalidRequest("invalid origin locator".into()));
        }
        Ok(())
    }
}

/// Validates an origin kind identifier: 1–32 ASCII lowercase alphanumerics,
/// `-`, or `_`, never starting with `-`.
pub fn valid_origin_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= MAX_ORIGIN_KIND_LEN
        && !kind.starts_with('-')
        && kind.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// Validates an origin target locator: 1–256 non-control characters, trimmed,
/// never starting with `-` (preventing flag injection into opener CLIs).
pub fn valid_origin_target(target: &str) -> bool {
    !target.is_empty()
        && target == target.trim()
        && !target.starts_with('-')
        && target.chars().count() <= MAX_ORIGIN_TARGET_CHARS
        && !target.chars().any(char::is_control)
}

/// Validates a strict Rex block target (`block:<hex-or-hyphen>`, 1..=64 chars).
/// Rejects arbitrary Rex session labels, window indices, or ID suffixes.
pub fn valid_rex_block_target(target: &str) -> bool {
    let Some(id) = target.strip_prefix("block:") else {
        return false;
    };
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

/// Validates `target` with kind-specific constraints (e.g. `kind == "rex"`
/// strictly requires `block:<hex-or-hyphen>`).
pub fn valid_origin_target_for_kind(kind: &str, target: &str) -> bool {
    if kind == "rex" {
        valid_rex_block_target(target)
    } else {
        valid_origin_target(target)
    }
}

/// Validates a caller-supplied reason string: 1–512 printable non-control
/// characters.
pub fn validate_reason(reason: &str) -> Result<(), Error> {
    if reason.is_empty()
        || reason.chars().count() > MAX_REASON_CHARS
        || reason.chars().any(char::is_control)
    {
        return Err(Error::InvalidRequest("invalid agent reason".into()));
    }
    Ok(())
}

/// Normalizes a candidate caller-supplied reason: folds `\r`, `\n`, and `\t`
/// into single spaces, trims whitespace, and rejects other control characters,
/// empty strings, or values longer than [`MAX_REASON_CHARS`].
pub fn normalize_reason(raw: &str) -> Option<String> {
    let mut folded = String::with_capacity(raw.len());
    let mut last_was_space = false;
    for ch in raw.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            if !last_was_space {
                folded.push(' ');
                last_was_space = true;
            }
        } else if ch.is_control() {
            return None;
        } else {
            last_was_space = ch == ' ';
            folded.push(ch);
        }
    }
    let trimmed = folded.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_REASON_CHARS {
        return None;
    }
    Some(trimmed.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvEntryV1 {
    pub name: String,
    pub value: String,
}

/// Environment variable names that deserve emphasis in an approval display.
/// This is deliberately a finite classification, not an authentication
/// allowlist: [`RequestV1::env`] carries every effective environment entry.
/// A command-specific variable can change execution just as surely as one of
/// these well-known names.
pub fn is_approval_env(name: &str) -> bool {
    matches!(
        name,
        "BASH_ENV"
            | "CLASSPATH"
            | "DYLD_FALLBACK_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "EDITOR"
            | "ENV"
            | "GCONV_PATH"
            | "HOSTALIASES"
            | "JAVA_TOOL_OPTIONS"
            | "JDK_JAVA_OPTIONS"
            | "LD_AUDIT"
            | "LD_CONFIG"
            | "LD_LIBRARY_PATH"
            | "LD_PRELOAD"
            | "LD_PROFILE"
            | "LOCPATH"
            | "LUA_CPATH"
            | "LUA_PATH"
            | "MANPAGER"
            | "NLSPATH"
            | "NODE_OPTIONS"
            | "NODE_PATH"
            | "PAGER"
            | "PATH"
            | "PERL5LIB"
            | "PERLLIB"
            | "PYTHONHOME"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "RES_OPTIONS"
            | "RUBYLIB"
            | "RUBYOPT"
            | "SHELLOPTS"
            | "SSL_CERT_DIR"
            | "SSL_CERT_FILE"
            | "SUDO_EDITOR"
            | "SYSTEMD_EDITOR"
            | "SYSTEMD_PAGER"
            | "VISUAL"
            | "_JAVA_OPTIONS"
    )
}

/// Only the sealed command body changes version. Earlier approvers must
/// decline a purpose they cannot display, even though they ignore new keys.
pub const EXECUTION_VERSION: u8 = 4;

/// Sealed command body version for `sudoedit` requests. Earlier approvers must
/// decline edit requests they cannot distinguish from running a program as the
/// target account.
pub const EDIT_VERSION: u8 = 5;

/// Target files and unprivileged editor details for a `sudoedit` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditContext {
    /// Target paths sudo will copy back as the target account.
    pub files: Vec<String>,
    /// Editor executable and arguments run as the invoking user.
    pub editor_argv: Vec<String>,
    /// True when sudoers sets `sudoedit_follow=true`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub follow_symlinks: bool,
}

/// Differences from the target account's usual execution context. An empty
/// supplementary vector explicitly clears groups, unlike an absent vector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_cwd: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cwd_optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runas_euid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runas_gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runas_egid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runas_groups: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preserve_groups: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chroot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selinux_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selinux_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apparmor_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit: Option<EditContext>,
}

impl ExecutionContext {
    /// Short, trusted labels shared by the submitting terminal and the sheet.
    /// Group lists, paths and profile names appear in the full review.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        for (label, id) in [
            ("euid", self.runas_euid),
            ("gid", self.runas_gid),
            ("egid", self.runas_egid),
        ] {
            if let Some(id) = id {
                parts.push(format!("{label} {id}"));
            }
        }
        if self.chroot.is_some() {
            parts.push("chroot".into());
        }
        if self.preserve_groups {
            parts.push("groups preserved".into());
        } else if self.runas_groups.is_some() {
            parts.push("groups changed".into());
        }
        if self.selinux_role.is_some() || self.selinux_type.is_some() {
            parts.push("SELinux".into());
        }
        if self.apparmor_profile.is_some() {
            parts.push("AppArmor".into());
        }
        if self.edit.as_ref().is_some_and(|edit| edit.follow_symlinks) {
            parts.push("follow symlinks".into());
        }
        parts.join(", ")
    }

    /// Previous readers already show the intended working folder. Credentials
    /// and isolation settings require version 4; `sudoedit` requires version 5.
    pub fn request_version(context: Option<&Self>) -> u8 {
        let Some(context) = context else {
            return VERSION_V1;
        };
        if context.edit.is_some() {
            EDIT_VERSION
        } else if context.runas_euid.is_some()
            || context.runas_gid.is_some()
            || context.runas_egid.is_some()
            || context.runas_groups.is_some()
            || context.preserve_groups
            || context.chroot.is_some()
            || context.selinux_role.is_some()
            || context.selinux_type.is_some()
            || context.apparmor_profile.is_some()
        {
            EXECUTION_VERSION
        } else {
            VERSION_V1
        }
    }
}

/// Short comparison code for the exact bytes retained by the signer and hook.
pub fn request_digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))[..12].to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestV1 {
    pub version: u8,
    pub request_id: String,
    pub nonce: String,
    pub host: String,
    pub user: String,
    pub uid: u32,
    pub runas_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionContext>,
    pub cwd: String,
    pub tty: Option<String>,
    pub command: String,
    pub argv: Vec<String>,
    pub pid_chain: Vec<String>,
    /// Complete effective execution environment, in the order supplied to
    /// `execve`. Duplicate names are retained because their order can affect
    /// which value a program observes. Every entry is signed as part of the
    /// raw request bytes, so an omitted or reordered entry cannot share an
    /// approval. Empty environments serialize to nothing, so requests written
    /// before this field existed remain byte-identical to new ones without
    /// it, and old signatures keep verifying.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<EnvEntryV1>,
    /// The caller's session label, resolved on the host (e.g. from
    /// `OSHIOKI_SESSION` or a Claude Code session file) rather than trusted
    /// from the requesting process's own claim about itself beyond that. At
    /// most 64 printable, non-control characters; trimmed. Absent when no
    /// resolver matched. Serializes to nothing when absent, so requests
    /// built before this field existed remain byte-identical and their
    /// signatures keep verifying; a peer that does not know this field
    /// simply ignores it when decoding (no `deny_unknown_fields` anywhere in
    /// this protocol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Optional untrusted explanation supplied by the requesting agent
    /// (`OSHIOKI_REASON` from `submit_envp`). Shown separately from the signed
    /// command as an unverified claim. Absent when omitted so older payloads
    /// stay byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional origin session locator (e.g. `{ kind: "rex", target: "block:..." }`)
    /// so an approver with a matching local opener can jump to the originating
    /// terminal or harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<OriginRefV1>,
    /// Advertises that the requesting host understands [`DecisionV1::FilterDeny`].
    /// When false/absent (older requesters), approvers downgrade `auto_deny` to
    /// `annotate` so the request never hangs for 90s waiting on an unrecognized
    /// decision variant.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supports_filter_deny: bool,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl RequestV1 {
    pub fn validate(&self) -> Result<(), Error> {
        let version = ExecutionContext::request_version(self.execution.as_ref());
        if self.version != version || !valid_id(&self.request_id) {
            return Err(Error::InvalidRequest(
                "unsupported version or request id".into(),
            ));
        }
        if decode_base64url(&self.nonce)?.len() != 16 || self.expires_at <= self.issued_at {
            return Err(Error::InvalidRequest("invalid nonce or expiry".into()));
        }
        if let Some(context) = &self.execution {
            if (context.preserve_groups && context.runas_groups.is_some())
                || [
                    &context.caller_cwd,
                    &context.chroot,
                    &context.selinux_role,
                    &context.selinux_type,
                    &context.apparmor_profile,
                ]
                .into_iter()
                .flatten()
                .any(|s| s.is_empty() || s.len() > 64 * 1024 || s.contains('\0'))
            {
                return Err(Error::InvalidRequest("invalid execution context".into()));
            }
            if let Some(edit) = &context.edit {
                let valid_entry = |value: &String| {
                    !value.is_empty()
                        && value.len() <= 64 * 1024
                        && !value.contains(['\0', '\r', '\n'])
                };
                let expected_len = edit
                    .editor_argv
                    .len()
                    .checked_add(1)
                    .and_then(|len| len.checked_add(edit.files.len()));
                if edit.files.is_empty()
                    || edit.editor_argv.is_empty()
                    || !valid_entry(&self.command)
                    || !edit.files.iter().all(valid_entry)
                    || !edit.editor_argv.iter().all(valid_entry)
                    || expected_len != Some(self.argv.len())
                    || self.argv[..edit.editor_argv.len()] != edit.editor_argv[..]
                    || self.argv[edit.editor_argv.len()] != "--"
                    || self.argv[edit.editor_argv.len() + 1..] != edit.files[..]
                {
                    return Err(Error::InvalidRequest("invalid edit context".into()));
                }
            }
        }
        if self.host.is_empty()
            || self.host.len() > 255
            || self.user.is_empty()
            || self.user.len() > 256
            || self.cwd.len() > 64 * 1024
            || self.command.is_empty()
            || self.command.len() > 64 * 1024
            || self.argv.len() > 4096
            || self.pid_chain.len() > 5
            || self.pid_chain.iter().any(|entry| entry.len() > 512)
            || self.env.len() > MAX_ENV_ENTRIES
            || self
                .env
                .iter()
                .any(|entry| entry.name.len() > 256 || entry.value.len() > 32768)
            || self
                .session
                .as_ref()
                .is_some_and(|session| session.is_empty() || session.chars().count() > 64)
        {
            return Err(Error::InvalidRequest("invalid request field size".into()));
        }
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.chars().any(char::is_control))
        {
            return Err(Error::InvalidRequest(
                "session label contains control characters".into(),
            ));
        }
        if let Some(reason) = &self.reason {
            validate_reason(reason)?;
        }
        if let Some(origin) = &self.origin {
            origin.validate()?;
        }
        Ok(())
    }

    /// Validates the request's timestamps against a receiver-local clock.
    /// Structural validation intentionally remains separate: timestamps are
    /// meaningful only at a trust boundary that has a current clock.
    pub fn validate_at(&self, now: i64) -> Result<(), Error> {
        self.validate()?;
        validate_request_timing(self.issued_at, self.expires_at, now)
    }

    pub fn raw_json(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let raw = serde_json::to_vec(self).map_err(|e| Error::InvalidRequest(e.to_string()))?;
        if raw.len() > MAX_REQUEST_BYTES {
            return Err(Error::InvalidRequest("request exceeds 256 KiB".into()));
        }
        Ok(raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedDeviceBodyV1 {
    pub device_fingerprint: String,
    pub ephemeral_pub: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelopeV1 {
    pub version: u8,
    pub request_id: String,
    pub host: String,
    pub user: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub sealed: Vec<SealedDeviceBodyV1>,
}

impl RequestEnvelopeV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !valid_id(&self.request_id)
            || self.host.is_empty()
            || self.host.len() > 255
            || self.user.is_empty()
            || self.user.len() > 256
            || self.sealed.is_empty()
            || self.sealed.len() > MAX_DEVICES
            || self.expires_at <= self.issued_at
        {
            return Err(Error::InvalidRequest("invalid request envelope".into()));
        }
        for body in &self.sealed {
            if !valid_fingerprint(&body.device_fingerprint)
                || decode_exact(&body.ephemeral_pub, 32).is_err()
                || decode_exact(&body.nonce, 12).is_err()
                || decode_base64url(&body.ciphertext)?.len() < 16
            {
                return Err(Error::InvalidRequest("invalid sealed body".into()));
            }
        }
        let bytes = serde_json::to_vec(self).map_err(|e| Error::InvalidRequest(e.to_string()))?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::InvalidRequest("envelope exceeds 3 MiB".into()));
        }
        Ok(())
    }

    /// Validates the envelope's timestamps against a receiver-local clock.
    /// The opened request is checked independently by the agent because the
    /// envelope timestamps are not authenticated until its sealed body opens.
    pub fn validate_at(&self, now: i64) -> Result<(), Error> {
        self.validate()?;
        validate_request_timing(self.issued_at, self.expires_at, now)
    }
}

pub(crate) fn validate_request_timing(
    issued_at: i64,
    expires_at: i64,
    now: i64,
) -> Result<(), Error> {
    let oldest_issued_at = now.saturating_sub(MAX_REQUEST_ISSUANCE_SKEW_SECS);
    let newest_issued_at = now.saturating_add(MAX_REQUEST_ISSUANCE_SKEW_SECS);
    if issued_at < oldest_issued_at || issued_at > newest_issued_at {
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
    if lifetime > MAX_REQUEST_LIFETIME_SECS {
        return Err(Error::InvalidRequest(
            "request lifetime exceeds maximum".into(),
        ));
    }
    Ok(())
}

/// How a device proves an approval.
///
/// `webauthn` devices sign `WebAuthn` assertions from a browser. Native
/// devices sign the challenge directly with a P-256 key. `secure-enclave` is
/// reserved for a key backed by the Mac Secure Enclave; `software` is the
/// explicitly non-hardware-backed native signer used on Linux and in tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKindV1 {
    #[default]
    #[serde(rename = "webauthn")]
    Webauthn,
    /// A native P-256 key held in software. This kind must never be used to
    /// grant passwordless sudo: the enrolling account can read the key.
    #[serde(rename = "software")]
    Software,
    #[serde(rename = "secure-enclave")]
    SecureEnclave,
}

impl DeviceKindV1 {
    /// The wire spelling of the kind, identical to its serde tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webauthn => "webauthn",
            Self::Software => "software",
            Self::SecureEnclave => "secure-enclave",
        }
    }
}

impl std::fmt::Display for DeviceKindV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A pinned approval device.
///
/// For native records (`software` and `secure-enclave`) `credential_public_key`
/// is the 65-byte SEC1 uncompressed P-256 point, `credential_id` is the
/// SHA-256 of that point, and `sign_count` is always zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePublicRecordV1 {
    pub version: u8,
    /// Absent from records written before native devices existed; those are
    /// `WebAuthn`, so the field defaults rather than failing the load.
    #[serde(default)]
    pub kind: DeviceKindV1,
    pub fingerprint: String,
    pub credential_id: String,
    pub credential_public_key: String,
    pub box_public_key: String,
    pub label: String,
    pub api_token_hash: String,
    pub sign_count: u32,
    pub active: bool,
}

impl DevicePublicRecordV1 {
    pub fn validate(&self) -> Result<(), Error> {
        let credential_id = decode_base64url(&self.credential_id)?;
        let public_key = decode_base64url(&self.credential_public_key)?;
        if self.version != VERSION_V1
            || !valid_fingerprint(&self.fingerprint)
            || !(1..=MAX_CREDENTIAL_ID_BYTES).contains(&credential_id.len())
            || public_key.is_empty()
            || decode_exact(&self.box_public_key, 32).is_err()
            || decode_exact(&self.api_token_hash, 32).is_err()
            || self.label.is_empty()
            || self.label.len() > 128
        {
            return Err(Error::InvalidRequest("invalid device record".into()));
        }
        match self.kind {
            DeviceKindV1::Webauthn => {
                crate::webauthn_v1::cose_p256_verifying_key(&public_key)?;
            }
            DeviceKindV1::Software | DeviceKindV1::SecureEnclave => {
                crate::native_v1::sec1_p256_verifying_key(&public_key)?;
                if credential_id != crate::native_v1::native_credential_id(&public_key)
                    || self.sign_count != 0
                {
                    return Err(Error::InvalidRequest("invalid native device record".into()));
                }
            }
        }
        let expected = device_fingerprint(
            &credential_id,
            &public_key,
            &decode_exact(&self.box_public_key, 32)?,
        );
        if self.fingerprint != expected {
            return Err(Error::InvalidRequest("device fingerprint mismatch".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegistryV1 {
    pub version: u8,
    pub devices: Vec<DevicePublicRecordV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookConfigV1 {
    pub version: u8,
    pub origin: String,
    pub rp_id: String,
    pub server_base_url: String,
}

impl HookConfigV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !self.origin.starts_with("https://")
            || self.origin.ends_with('/')
            || self.rp_id.is_empty()
            || self.rp_id.contains('/')
            || self.server_base_url != self.origin
        {
            return Err(Error::InvalidRequest("invalid hook configuration".into()));
        }
        Ok(())
    }
}

/// Private 32-byte secret used for host record ownership and per-enrollment
/// activation. Never include this in device records or public responses.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerSecret(pub [u8; 32]);

impl OwnerSecret {
    /// Generates a fresh random 32-byte secret.
    pub fn generate() -> Self {
        let mut bytes = [0_u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Lowercase hex-encoded SHA-256 digest of the secret bytes.
    pub fn sha256_hex(&self) -> String {
        format!("{:x}", Sha256::digest(self.0))
    }
}

impl std::fmt::Debug for OwnerSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Serialize, Deserialize)]
pub struct RevocationV1 {
    pub owner_secret: OwnerSecret,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentIntentV1 {
    pub version: u8,
    pub enrollment_id: String,
    pub secret_hash: String,
    pub expires_at: i64,
    pub reply_subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_secret: Option<OwnerSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_secret_hash: Option<String>,
}

impl EnrollmentIntentV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !valid_id(&self.enrollment_id)
            || decode_exact(&self.secret_hash, 32).is_err()
            || self.reply_subject != format!("oshioki.enrollment.submission.{}", self.enrollment_id)
            || self
                .activation_secret_hash
                .as_deref()
                .is_some_and(|hash| !valid_sha256_hex(hash))
        {
            return Err(Error::InvalidRequest("invalid enrollment intent".into()));
        }
        Ok(())
    }
}

pub fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// An enrollment submission, tagged by device kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind")]
pub enum EnrollmentSubmissionV1 {
    #[serde(rename = "webauthn")]
    Webauthn(WebauthnEnrollmentSubmissionV1),
    /// Native software identities are carried separately from an enclave
    /// submission so the host never upgrades a readable key to hardware
    /// assurance based on a caller-provided label.
    #[serde(rename = "software")]
    Software(NativeEnrollmentSubmissionV1),
    #[serde(rename = "secure-enclave")]
    SecureEnclave(NativeEnrollmentSubmissionV1),
}

/// Deserialization also accepts the untagged shape browsers sent before
/// native devices existed: a submission with no `kind` is a `WebAuthn` one,
/// so a cached page still gets the 202 or 409 it expects rather than a raw
/// deserialization failure.
///
/// The `kind` field decides which variant is parsed and nothing falls back to
/// the other: a submission tagged `secure-enclave` that carries `WebAuthn`
/// fields is an error, not a `WebAuthn` enrollment. Parsing the chosen variant
/// on its own also keeps serde's own message ("missing field
/// `proof_signature`"), which an untagged enum would replace with "data did
/// not match any variant".
impl<'de> Deserialize<'de> for EnrollmentSubmissionV1 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let value = serde_json::Value::deserialize(deserializer)?;
        let kind = match value.get("kind") {
            None | Some(serde_json::Value::Null) => DeviceKindV1::Webauthn,
            Some(serde_json::Value::String(tag)) if tag == DeviceKindV1::Webauthn.as_str() => {
                DeviceKindV1::Webauthn
            }
            Some(serde_json::Value::String(tag)) if tag == DeviceKindV1::Software.as_str() => {
                DeviceKindV1::Software
            }
            Some(serde_json::Value::String(tag)) if tag == DeviceKindV1::SecureEnclave.as_str() => {
                DeviceKindV1::SecureEnclave
            }
            Some(tag) => {
                // The tag is whatever the peer sent, and this message ends up
                // in a log or on an operator's terminal.
                let rendered: String = crate::escape_for_terminal(&tag.to_string())
                    .chars()
                    .take(64)
                    .collect();
                return Err(D::Error::custom(format!(
                    "unknown enrollment submission kind {rendered}"
                )));
            }
        };
        match kind {
            DeviceKindV1::Webauthn => serde_json::from_value(value)
                .map(Self::Webauthn)
                .map_err(D::Error::custom),
            DeviceKindV1::Software => serde_json::from_value(value)
                .map(Self::Software)
                .map_err(D::Error::custom),
            DeviceKindV1::SecureEnclave => serde_json::from_value(value)
                .map(Self::SecureEnclave)
                .map_err(D::Error::custom),
        }
    }
}

impl EnrollmentSubmissionV1 {
    pub fn enrollment_id(&self) -> &str {
        match self {
            Self::Webauthn(submission) => &submission.enrollment_id,
            Self::Software(submission) | Self::SecureEnclave(submission) => {
                &submission.enrollment_id
            }
        }
    }
    pub fn kind(&self) -> DeviceKindV1 {
        match self {
            Self::Webauthn(_) => DeviceKindV1::Webauthn,
            Self::Software(_) => DeviceKindV1::Software,
            Self::SecureEnclave(_) => DeviceKindV1::SecureEnclave,
        }
    }
    pub fn validate_shape(&self) -> Result<(), Error> {
        match self {
            Self::Webauthn(submission) => submission.validate_shape(),
            Self::Software(submission) | Self::SecureEnclave(submission) => {
                submission.validate_shape()
            }
        }
    }
}

/// Native enrollment: a P-256 public key plus an immediate proof signature.
///
/// `proof_signature` is DER ECDSA P-256 over the proof message from
/// [`crate::native_v1::native_enrollment_proof`]. `credential_id` is not
/// carried; it is derived from the public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeEnrollmentSubmissionV1 {
    pub version: u8,
    pub enrollment_id: String,
    pub credential_public_key: String,
    pub box_public_key: String,
    pub api_token_hash: String,
    pub label: String,
    pub proof_signature: String,
    pub transcript_hmac: String,
}

impl NativeEnrollmentSubmissionV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !valid_id(&self.enrollment_id)
            || decode_exact(&self.credential_public_key, 65).is_err()
            || decode_exact(&self.box_public_key, 32).is_err()
            || decode_exact(&self.api_token_hash, 32).is_err()
            || self.label.is_empty()
            || self.label.len() > 128
            || !(8..=256).contains(&decode_base64url(&self.proof_signature)?.len())
            || decode_exact(&self.transcript_hmac, 32).is_err()
        {
            return Err(Error::InvalidRequest(
                "invalid native enrollment submission shape".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebauthnEnrollmentSubmissionV1 {
    pub version: u8,
    pub enrollment_id: String,
    pub registration_client_data_json: String,
    pub attestation_object: String,
    pub proof_authenticator_data: String,
    pub proof_client_data_json: String,
    pub proof_signature: String,
    pub credential_id: String,
    pub box_public_key: String,
    pub api_token_hash: String,
    pub label: String,
    pub transcript_hmac: String,
}

impl WebauthnEnrollmentSubmissionV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !valid_id(&self.enrollment_id)
            || decode_base64url(&self.registration_client_data_json)?.len() > 16 * 1024
            || decode_base64url(&self.attestation_object)?.len() > 128 * 1024
            || decode_base64url(&self.proof_authenticator_data)?.len() > 1024
            || decode_base64url(&self.proof_client_data_json)?.len() > 16 * 1024
            || decode_base64url(&self.proof_signature)?.len() > MAX_SIGNATURE_BYTES
            || !(1..=MAX_CREDENTIAL_ID_BYTES)
                .contains(&decode_base64url(&self.credential_id)?.len())
            || decode_exact(&self.box_public_key, 32).is_err()
            || decode_exact(&self.api_token_hash, 32).is_err()
            || self.label.is_empty()
            || self.label.len() > 128
            || decode_exact(&self.transcript_hmac, 32).is_err()
        {
            return Err(Error::InvalidRequest(
                "invalid enrollment submission shape".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationV1 {
    pub version: u8,
    pub enrollment_id: String,
    pub device: DevicePublicRecordV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_secret: Option<OwnerSecret>,
}

impl std::fmt::Debug for ActivationV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivationV1")
            .field("version", &self.version)
            .field("enrollment_id", &self.enrollment_id)
            .field("device", &self.device)
            .field(
                "activation_secret",
                &self.activation_secret.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentStatusV1 {
    Pending,
    Active,
    Expired,
    Rejected,
}

impl DeviceRegistryV1 {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION_V1 || self.devices.len() > MAX_DEVICES {
            return Err(Error::InvalidRequest("invalid device registry".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut credentials = std::collections::BTreeSet::new();
        for device in &self.devices {
            device.validate()?;
            if !seen.insert(&device.fingerprint) {
                return Err(Error::InvalidRequest("duplicate device fingerprint".into()));
            }
            if !credentials.insert(&device.credential_id) {
                return Err(Error::InvalidRequest("duplicate credential id".into()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DecisionV1 {
    Approve(ApproveV1),
    ApproveNative(ApproveNativeV1),
    Deny(DenyV1),
    FilterDeny(FilterDenyV1),
}

/// An unattended denial emitted by a configured approver-side safety filter.
///
/// Authenticated with a per-request MAC key derived from the request's X25519
/// ECDH shared secret (`oshioki/filter-deny-key/v1\0`) rather than a biometric
/// Secure Enclave signature. It can only ever reject a request and deliver
/// actionable feedback to the requesting terminal; it can never authorize a
/// command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterDenyV1 {
    pub version: u8,
    pub request_id: String,
    pub device_fingerprint: String,
    pub filter_name: String,
    pub feedback: String,
    /// Base64url 32-byte HMAC-SHA256 over [`filter_deny_mac`].
    pub mac: String,
}

impl FilterDenyV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !valid_id(&self.request_id)
            || !valid_fingerprint(&self.device_fingerprint)
            || self.filter_name.is_empty()
            || self.filter_name.len() > MAX_FILTER_NAME_LEN
            || self.filter_name.chars().any(char::is_control)
            || self.feedback.is_empty()
            || self.feedback.chars().count() > MAX_FILTER_FEEDBACK_CHARS
            || self.feedback.chars().any(char::is_control)
            || decode_exact(&self.mac, 32).is_err()
        {
            return Err(Error::BadVerdict("invalid filter denial shape".into()));
        }
        Ok(())
    }
}

/// Per-request symmetric key derived from the X25519 shared secret for
/// authenticating [`FilterDenyV1`] replies without reusing the AEAD key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FilterDenyKey([u8; 32]);

impl std::fmt::Debug for FilterDenyKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FilterDenyKey([redacted])")
    }
}

impl FilterDenyKey {
    fn derive(shared_secret: &[u8; 32]) -> Self {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = <HmacSha256 as hmac::Mac>::new_from_slice(FILTER_DENY_KEY_DOMAIN)
            .expect("HMAC accepts any key size");
        mac.update(shared_secret);
        let bytes: [u8; 32] = mac.finalize().into_bytes().into();
        Self(bytes)
    }
}

fn filter_deny_hmac(
    key: &FilterDenyKey,
    raw_request_json: &[u8],
    request_id: &str,
    device_fingerprint: &str,
    filter_name: &str,
    feedback: &str,
) -> Hmac<Sha256> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac =
        <HmacSha256 as hmac::Mac>::new_from_slice(&key.0).expect("HMAC accepts any key size");
    mac.update(FILTER_DENY_MAC_DOMAIN);
    let request_hash = Sha256::digest(raw_request_json);
    mac.update(&request_hash);
    for field in [
        request_id.as_bytes(),
        device_fingerprint.as_bytes(),
        filter_name.as_bytes(),
        feedback.as_bytes(),
    ] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field);
    }
    mac
}

/// Computes the 32-byte MAC authenticating a [`FilterDenyV1`] for one exact
/// request and device.
pub fn filter_deny_mac(
    key: &FilterDenyKey,
    raw_request_json: &[u8],
    request_id: &str,
    device_fingerprint: &str,
    filter_name: &str,
    feedback: &str,
) -> [u8; 32] {
    filter_deny_hmac(
        key,
        raw_request_json,
        request_id,
        device_fingerprint,
        filter_name,
        feedback,
    )
    .finalize()
    .into_bytes()
    .into()
}

/// Constructs a validated, authenticated [`FilterDenyV1`].
pub fn build_filter_deny_v1(
    key: &FilterDenyKey,
    raw_request_json: &[u8],
    request_id: &str,
    device_fingerprint: &str,
    filter_name: &str,
    feedback: &str,
) -> Result<FilterDenyV1, Error> {
    let mac = filter_deny_mac(
        key,
        raw_request_json,
        request_id,
        device_fingerprint,
        filter_name,
        feedback,
    );
    let denial = FilterDenyV1 {
        version: VERSION_V1,
        request_id: request_id.to_owned(),
        device_fingerprint: device_fingerprint.to_owned(),
        filter_name: filter_name.to_owned(),
        feedback: feedback.to_owned(),
        mac: encode_base64url(&mac),
    };
    denial.validate_shape()?;
    Ok(denial)
}

/// Verifies a [`FilterDenyV1`] using constant-time HMAC verification against
/// the per-request key retained by the host when sealing to `device`.
pub fn verify_filter_deny_v1(
    denial: &FilterDenyV1,
    raw_request_json: &[u8],
    request_id: &str,
    device: &DevicePublicRecordV1,
    key: &FilterDenyKey,
) -> Result<(), Error> {
    device.validate()?;
    denial.validate_shape()?;
    if denial.request_id != request_id || denial.device_fingerprint != device.fingerprint {
        return Err(Error::BadVerdict(
            "filter denial does not match request or pinned device".into(),
        ));
    }
    let received_mac = decode_exact(&denial.mac, 32)?;
    let verifier = filter_deny_hmac(
        key,
        raw_request_json,
        &denial.request_id,
        &denial.device_fingerprint,
        &denial.filter_name,
        &denial.feedback,
    );
    verifier
        .verify_slice(&received_mac)
        .map_err(|_| Error::InvalidSignature)
}

/// A native approval: DER ECDSA P-256 over the 32 challenge bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveNativeV1 {
    pub version: u8,
    pub request_id: String,
    pub device_fingerprint: String,
    pub signature: String,
}

impl ApproveNativeV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !valid_id(&self.request_id)
            || !valid_fingerprint(&self.device_fingerprint)
            || !(8..=256).contains(&decode_base64url(&self.signature)?.len())
        {
            return Err(Error::BadVerdict("invalid native approval shape".into()));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveV1 {
    pub version: u8,
    pub request_id: String,
    pub device_fingerprint: String,
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenyV1 {
    pub version: u8,
    pub request_id: String,
    pub device_fingerprint: String,
    /// Base64url DER ECDSA P-256 over [`deny_challenge`], present on native
    /// (NATS) verdicts where the device key signs. Absent on browser
    /// verdicts: the authenticator key never leaves its hardware, so those
    /// authenticate at the API with the device token and the hook confirms
    /// them against the server's record instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl ApproveV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        let credential_id = decode_base64url(&self.credential_id)?;
        let authenticator_data = decode_base64url(&self.authenticator_data)?;
        let client_data = decode_base64url(&self.client_data_json)?;
        let signature = decode_base64url(&self.signature)?;
        if self.version != VERSION_V1
            || !valid_id(&self.request_id)
            || !valid_fingerprint(&self.device_fingerprint)
            || !(1..=MAX_CREDENTIAL_ID_BYTES).contains(&credential_id.len())
            || !(37..=1024).contains(&authenticator_data.len())
            || client_data.is_empty()
            || client_data.len() > 16 * 1024
            || !(8..=MAX_SIGNATURE_BYTES).contains(&signature.len())
        {
            return Err(Error::BadVerdict("invalid approval shape".into()));
        }
        Ok(())
    }
}

impl DenyV1 {
    pub fn validate_shape(&self) -> Result<(), Error> {
        if self.version != VERSION_V1
            || !valid_id(&self.request_id)
            || !valid_fingerprint(&self.device_fingerprint)
        {
            return Err(Error::BadVerdict("invalid denial shape".into()));
        }
        if let Some(signature) = &self.signature {
            let decoded = decode_base64url(signature)?;
            if !(1..=MAX_SIGNATURE_BYTES).contains(&decoded.len()) {
                return Err(Error::BadVerdict("invalid denial signature".into()));
            }
        }
        Ok(())
    }
}

/// The 32 bytes a device signs to deny: domain-separated over the request id
/// and its own fingerprint, so a denial authenticates exactly one request
/// from exactly one device. Replays across requests or devices challenge
/// differently and fail verification. Separate domain from approvals, so a
/// denial signature is never a valid approval signature and vice versa.
pub fn deny_challenge(request_id: &str, device_fingerprint: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DENY_DOMAIN);
    hash.update(request_id.as_bytes());
    hash.update([0]);
    hash.update(device_fingerprint.as_bytes());
    hash.finalize().into()
}

/// Verifies a device-signed denial against its pinned record. The credential
/// key parses according to the device kind; browser and native devices all
/// ultimately verify a DER ECDSA P-256 signature.
pub fn verify_deny_v1(denial: &DenyV1, device: &DevicePublicRecordV1) -> Result<(), Error> {
    device.validate()?;
    denial.validate_shape()?;
    if denial.request_id.is_empty() || denial.device_fingerprint != device.fingerprint {
        return Err(Error::BadVerdict(
            "denial does not match pinned device".into(),
        ));
    }
    let signature = denial
        .signature
        .as_deref()
        .ok_or_else(|| Error::BadVerdict("denial is unsigned".into()))?;
    let key = match device.kind {
        DeviceKindV1::Webauthn => {
            cose_p256_verifying_key(&decode_base64url(&device.credential_public_key)?)?
        }
        DeviceKindV1::Software | DeviceKindV1::SecureEnclave => {
            sec1_p256_verifying_key(&decode_base64url(&device.credential_public_key)?)?
        }
    };
    let signature =
        Signature::from_der(&decode_base64url(signature)?).map_err(|_| Error::InvalidSignature)?;
    key.verify(
        &deny_challenge(&denial.request_id, &denial.device_fingerprint),
        &signature,
    )
    .map_err(|_| Error::InvalidSignature)
}

pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn decode_base64url(value: &str) -> Result<Vec<u8>, Error> {
    if value.contains('=') {
        return Err(Error::Decode("padded base64url is forbidden".into()));
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Error::Decode("invalid base64url".into()))
}

pub fn approve_challenge(raw_request_json: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CHALLENGE_DOMAIN);
    hash.update(raw_request_json);
    hash.finalize().into()
}
pub fn device_fingerprint(
    credential_id: &[u8],
    credential_public_key: &[u8],
    box_public_key: &[u8],
) -> String {
    let mut hash = Sha256::new();
    hash.update(FINGERPRINT_DOMAIN);
    hash.update((credential_id.len() as u64).to_be_bytes());
    hash.update(credential_id);
    hash.update((credential_public_key.len() as u64).to_be_bytes());
    hash.update(credential_public_key);
    hash.update(box_public_key);
    encode_base64url(&hash.finalize()[..16])
}

pub fn seal_v1(
    raw_request_json: &[u8],
    device: &DevicePublicRecordV1,
) -> Result<SealedDeviceBodyV1, Error> {
    seal_v1_with_filter_key(raw_request_json, device).map(|(body, _)| body)
}

/// Seals `raw_request_json` to `device` and also returns the derived
/// per-request [`FilterDenyKey`] so the requester can verify an unattended
/// [`FilterDenyV1`] reply from that device without reusing the AEAD key.
pub fn seal_v1_with_filter_key(
    raw_request_json: &[u8],
    device: &DevicePublicRecordV1,
) -> Result<(SealedDeviceBodyV1, FilterDenyKey), Error> {
    seal_v1_with_derived_key(raw_request_json, device, FilterDenyKey::derive)
}

/// Seals `raw_request_json` to `device` with X25519 + ChaCha20-Poly1305 and
/// derives an auxiliary per-request key from the raw X25519 shared secret
/// without exposing the raw secret outside the AEAD helper.
pub(crate) fn seal_v1_with_derived_key<K>(
    raw_request_json: &[u8],
    device: &DevicePublicRecordV1,
    derive_key: impl FnOnce(&[u8; 32]) -> K,
) -> Result<(SealedDeviceBodyV1, K), Error> {
    if raw_request_json.len() > MAX_REQUEST_BYTES {
        return Err(Error::InvalidRequest("request exceeds 256 KiB".into()));
    }
    device.validate()?;
    let secret = StaticSecret::from(rand::random::<[u8; 32]>());
    let mut nonce = [0_u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    seal_v1_with_material_and_derived_key(raw_request_json, device, &secret, nonce, derive_key)
}

#[cfg(test)]
fn seal_v1_with_material(
    raw_request_json: &[u8],
    device: &DevicePublicRecordV1,
    secret: &StaticSecret,
    nonce: [u8; 12],
) -> Result<SealedDeviceBodyV1, Error> {
    seal_v1_with_material_and_derived_key(
        raw_request_json,
        device,
        secret,
        nonce,
        FilterDenyKey::derive,
    )
    .map(|(body, _)| body)
}

fn seal_v1_with_material_and_derived_key<K>(
    raw_request_json: &[u8],
    device: &DevicePublicRecordV1,
    secret: &StaticSecret,
    nonce: [u8; 12],
    derive_key: impl FnOnce(&[u8; 32]) -> K,
) -> Result<(SealedDeviceBodyV1, K), Error> {
    let peer: [u8; 32] = decode_exact(&device.box_public_key, 32)?
        .try_into()
        .map_err(|_| Error::Decode("box key length".into()))?;
    let public = PublicKey::from(secret);
    let shared = secret.diffie_hellman(&PublicKey::from(peer));
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(Error::InvalidRequest(
            "all-zero X25519 shared secret".into(),
        ));
    }
    let aux_key = derive_key(shared.as_bytes());
    let cipher = ChaCha20Poly1305::new(shared.as_bytes().into());
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), raw_request_json)
        .map_err(|_| Error::InvalidRequest("seal encryption failed".into()))?;
    Ok((
        SealedDeviceBodyV1 {
            device_fingerprint: device.fingerprint.clone(),
            ephemeral_pub: encode_base64url(public.as_bytes()),
            nonce: encode_base64url(&nonce),
            ciphertext: encode_base64url(&ciphertext),
        },
        aux_key,
    ))
}

/// Opens a sealed body with the device's X25519 secret and returns the raw
/// request bytes. The caller must still parse and validate them.
pub fn unseal_v1(sealed: &SealedDeviceBodyV1, box_secret: &StaticSecret) -> Result<Vec<u8>, Error> {
    unseal_v1_with_filter_key(sealed, box_secret).map(|(raw, _)| raw)
}

/// Opens a sealed body and returns both the raw request bytes and the
/// per-request [`FilterDenyKey`] derived from the same X25519 shared secret.
pub fn unseal_v1_with_filter_key(
    sealed: &SealedDeviceBodyV1,
    box_secret: &StaticSecret,
) -> Result<(Vec<u8>, FilterDenyKey), Error> {
    unseal_v1_with_derived_key(sealed, box_secret, FilterDenyKey::derive)
}

/// Opens a sealed body with the device's X25519 secret and derives an
/// auxiliary per-request key from the raw X25519 shared secret.
pub(crate) fn unseal_v1_with_derived_key<K>(
    sealed: &SealedDeviceBodyV1,
    box_secret: &StaticSecret,
    derive_key: impl FnOnce(&[u8; 32]) -> K,
) -> Result<(Vec<u8>, K), Error> {
    let ephemeral: [u8; 32] = decode_exact(&sealed.ephemeral_pub, 32)?
        .try_into()
        .map_err(|_| Error::Decode("ephemeral key length".into()))?;
    let nonce = decode_exact(&sealed.nonce, 12)?;
    let ciphertext = decode_base64url(&sealed.ciphertext)?;
    let shared = box_secret.diffie_hellman(&PublicKey::from(ephemeral));
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(Error::InvalidRequest(
            "all-zero X25519 shared secret".into(),
        ));
    }
    let aux_key = derive_key(shared.as_bytes());
    let cipher = ChaCha20Poly1305::new(shared.as_bytes().into());
    let raw = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
        .map_err(|_| Error::Decode("sealed body does not open".into()))?;
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(Error::InvalidRequest("request exceeds 256 KiB".into()));
    }
    Ok((raw, aux_key))
}

pub(crate) fn decode_exact(value: &str, length: usize) -> Result<Vec<u8>, Error> {
    let decoded = decode_base64url(value)?;
    if decoded.len() == length {
        Ok(decoded)
    } else {
        Err(Error::Decode("invalid byte length".into()))
    }
}
pub(crate) fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
pub(crate) fn valid_fingerprint(value: &str) -> bool {
    decode_base64url(value).is_ok_and(|bytes| bytes.len() == 16)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn challenge_binds_exact_raw_bytes() {
        assert_ne!(
            approve_challenge(br#"{\"a\":1}"#),
            approve_challenge(br#"{ \"a\": 1 }"#)
        );
    }
    #[test]
    fn rejects_padded_base64url() {
        assert!(decode_base64url("AA==").is_err());
    }

    fn minimal_request() -> RequestV1 {
        RequestV1 {
            version: VERSION_V1,
            request_id: "req-1".into(),
            nonce: encode_base64url(&[1; 16]),
            host: "host.example".into(),
            user: "eric".into(),
            uid: 1000,
            runas_uid: 0,
            execution: None,
            cwd: "/home/eric".into(),
            tty: None,
            command: "/usr/bin/apt".into(),
            argv: vec!["apt".into()],
            pid_chain: vec![],
            env: vec![],
            session: None,
            reason: None,
            origin: None,
            supports_filter_deny: false,
            issued_at: 1_000,
            expires_at: 1_090,
        }
    }

    #[test]
    fn receiver_timing_is_bounded_without_changing_structural_validation() {
        let now = 1_000;
        let mut request = minimal_request();
        request.issued_at = now;
        request.expires_at = now + MAX_REQUEST_LIFETIME_SECS;
        request.validate().unwrap();
        request.validate_at(now).unwrap();

        request.expires_at += 1;
        request.validate().unwrap();
        assert!(request.validate_at(now).is_err());

        request.expires_at = now + 90;
        request.issued_at = now + MAX_REQUEST_ISSUANCE_SKEW_SECS + 1;
        assert!(request.validate_at(now).is_err());

        request.issued_at = now - MAX_REQUEST_ISSUANCE_SKEW_SECS - 1;
        assert!(request.validate_at(now).is_err());

        request.issued_at = now - 1;
        request.expires_at = now;
        assert!(request.validate_at(now).is_err());
    }

    /// The classification identifies behavior-shaping variables for display
    /// emphasis. It does not determine authentication coverage: all effective
    /// environment entries are retained in the request, including unknown
    /// application-specific variables.
    #[test]
    fn approval_env_list_covers_the_dangerous_and_little_else() {
        for name in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "PATH",
            "PYTHONPATH",
            "BASH_ENV",
            "PAGER",
            "SSL_CERT_FILE",
            "SUDO_EDITOR",
        ] {
            assert!(is_approval_env(name), "{name}");
        }
        for name in [
            "HOME",
            "LANG",
            "TERM",
            "USER",
            "AWS_SECRET_ACCESS_KEY",
            "path",
            "Ld_PreLoad",
            "",
        ] {
            assert!(!is_approval_env(name), "{name}");
        }
    }

    /// An empty environment serializes to nothing: a new request without
    /// env is byte-identical to one written before the field existed, and
    /// an old payload loads with an empty environment. Old hooks and old
    /// signatures keep working in both directions.
    #[test]
    fn pre_env_requests_load_with_empty_env() {
        let mut request = minimal_request();
        let json = serde_json::to_string(&request).unwrap();
        assert!(!json.contains("\"env\""), "{json}");
        let loaded: RequestV1 = serde_json::from_str(&json).unwrap();
        assert!(loaded.env.is_empty());
        loaded.validate().unwrap();
        request.env = vec![EnvEntryV1 {
            name: "PATH".into(),
            value: "/usr/bin".into(),
        }];
        let with_env = serde_json::to_string(&request).unwrap();
        assert!(with_env.contains("\"env\""), "{with_env}");
        let round_tripped: RequestV1 = serde_json::from_str(&with_env).unwrap();
        assert_eq!(round_tripped.env, request.env);
        round_tripped.validate().unwrap();
    }

    /// An absent session label serializes to nothing, same as env before
    /// it: a request without one is byte-identical to one built before the
    /// field existed, and a present label round-trips exactly.
    #[test]
    fn session_round_trips_and_is_absent_by_default() {
        let mut request = minimal_request();
        let json = serde_json::to_string(&request).unwrap();
        assert!(!json.contains("\"session\""), "{json}");
        let loaded: RequestV1 = serde_json::from_str(&json).unwrap();
        assert!(loaded.session.is_none());
        loaded.validate().unwrap();

        request.session = Some("claude".into());
        let with_session = serde_json::to_string(&request).unwrap();
        assert!(with_session.contains("\"session\""), "{with_session}");
        let round_tripped: RequestV1 = serde_json::from_str(&with_session).unwrap();
        assert_eq!(round_tripped.session, request.session);
        round_tripped.validate().unwrap();
    }

    /// A peer that does not know about `session` (a 0.1.4 decoder) still
    /// loads a request carrying it: serde ignores unknown fields by
    /// default, and nothing in this protocol sets
    /// `#[serde(deny_unknown_fields)]`.
    #[test]
    fn unknown_session_field_does_not_break_older_decoders() {
        #[derive(Debug, serde::Deserialize)]
        struct PreSessionRequestV1 {
            version: u8,
            request_id: String,
        }
        let mut request = minimal_request();
        request.session = Some("claude".into());
        let json = serde_json::to_string(&request).unwrap();
        let decoded: PreSessionRequestV1 = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.version, VERSION_V1);
        assert_eq!(decoded.request_id, "req-1");
    }

    #[test]
    fn session_label_has_bounds() {
        let mut request = minimal_request();
        request.session = Some(String::new());
        assert!(request.validate().is_err());
        request.session = Some("x".repeat(65));
        assert!(request.validate().is_err());
        request.session = Some("x".repeat(64));
        request.validate().unwrap();
        request.session = Some("claude\u{0007}".into());
        assert!(request.validate().is_err());
    }

    #[test]
    fn env_entries_have_size_bounds() {
        let mut request = minimal_request();
        request.env = vec![
            EnvEntryV1 {
                name: "PATH".into(),
                value: "/usr/bin".into(),
            };
            MAX_ENV_ENTRIES + 1
        ];
        assert!(request.validate().is_err());
        request.env.truncate(1);
        request.env[0].name = "x".repeat(257);
        assert!(request.validate().is_err());
        request.env[0].name = "PATH".into();
        request.env[0].value = "x".repeat(32769);
        assert!(request.validate().is_err());
    }

    /// A normal process environment can exceed 64 entries. The protocol
    /// accepts a large entry count while retaining the 256 KiB request cap.
    #[test]
    fn ordinary_large_environment_builds_successfully() {
        let mut request = minimal_request();
        request.env = (0..65)
            .map(|index| EnvEntryV1 {
                name: format!("APP_VAR_{index}"),
                value: format!("value-{index}"),
            })
            .collect();
        request.validate().unwrap();
        assert!(!request.raw_json().unwrap().is_empty());
    }

    /// The approval signs the raw request bytes, so requests that differ only
    /// in an environment entry — including its order or duplicate placement —
    /// sign differently. Two materially different environments can never
    /// share an approval payload.
    #[test]
    fn different_environments_never_share_an_approval() {
        let bare = minimal_request();
        let mut one = bare.clone();
        one.env = vec![EnvEntryV1 {
            name: "LD_PRELOAD".into(),
            value: "/tmp/evil.so".into(),
        }];
        let mut other = bare.clone();
        other.env = vec![EnvEntryV1 {
            name: "LD_PRELOAD".into(),
            value: "/tmp/other.so".into(),
        }];
        let raw_bare = bare.raw_json().unwrap();
        let raw_one = one.raw_json().unwrap();
        let raw_other = other.raw_json().unwrap();
        assert_ne!(raw_bare, raw_one);
        assert_ne!(raw_one, raw_other);
        assert_ne!(approve_challenge(&raw_bare), approve_challenge(&raw_one));
        assert_ne!(approve_challenge(&raw_one), approve_challenge(&raw_other));
    }

    /// A record written before the `kind` field existed must still load, as
    /// `WebAuthn`. Both the host's `devices.json` and the server's
    /// `public_record_json` column hold exactly this shape.
    #[test]
    fn pre_kind_device_record_loads_as_webauthn() {
        use p256::ecdsa::SigningKey;
        let signing = SigningKey::from_slice(&[0x33; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let cose = crate::webauthn_v1::tests::cose_key(point.x().unwrap(), point.y().unwrap());
        let credential_id = [7; 32];
        let box_key = [8; 32];
        let record_json = format!(
            r#"{{"version":1,"fingerprint":"{}","credential_id":"{}","credential_public_key":"{}","box_public_key":"{}","label":"laptop","api_token_hash":"{}","sign_count":4,"active":true}}"#,
            device_fingerprint(&credential_id, &cose, &box_key),
            encode_base64url(&credential_id),
            encode_base64url(&cose),
            encode_base64url(&box_key),
            encode_base64url(&[9; 32]),
        );
        let device: DevicePublicRecordV1 = serde_json::from_str(&record_json).unwrap();
        assert_eq!(device.kind, DeviceKindV1::Webauthn);
        device.validate().unwrap();

        let registry: DeviceRegistryV1 =
            serde_json::from_str(&format!(r#"{{"version":1,"devices":[{record_json}]}}"#)).unwrap();
        registry.validate().unwrap();
        assert_eq!(registry.devices[0].kind, DeviceKindV1::Webauthn);
    }

    /// `as_str` is the serde tag: the transcript HMAC and the device list
    /// both depend on the two staying the same string.
    #[test]
    fn kind_renders_as_its_serde_tag() {
        for kind in [
            DeviceKindV1::Webauthn,
            DeviceKindV1::Software,
            DeviceKindV1::SecureEnclave,
        ] {
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{kind}\""));
            assert_eq!(kind.to_string(), kind.as_str());
        }
    }

    /// Browser pages cached before the `kind` tag existed post a
    /// bare `WebAuthn` submission; it must still parse as one.
    #[test]
    fn enrollment_submission_without_kind_is_webauthn() {
        let untagged = r#"{"version":1,"enrollment_id":"e1","registration_client_data_json":"AA","attestation_object":"AQ","proof_authenticator_data":"Ag","proof_client_data_json":"Aw","proof_signature":"BA","credential_id":"BQ","box_public_key":"Bg","api_token_hash":"Bw","label":"laptop","transcript_hmac":"CA"}"#;
        let submission: EnrollmentSubmissionV1 = serde_json::from_str(untagged).unwrap();
        assert_eq!(submission.kind(), DeviceKindV1::Webauthn);
        assert_eq!(submission.enrollment_id(), "e1");

        let tagged = serde_json::to_string(&submission).unwrap();
        assert!(tagged.contains(r#""kind":"webauthn""#));
        assert_eq!(
            serde_json::from_str::<EnrollmentSubmissionV1>(&tagged).unwrap(),
            submission
        );

        let native = r#"{"kind":"secure-enclave","version":1,"enrollment_id":"e1","credential_public_key":"AA","box_public_key":"AQ","api_token_hash":"Ag","label":"mac","proof_signature":"Aw","transcript_hmac":"BA"}"#;
        let native: EnrollmentSubmissionV1 = serde_json::from_str(native).unwrap();
        assert_eq!(native.kind(), DeviceKindV1::SecureEnclave);

        let software = r#"{"kind":"software","version":1,"enrollment_id":"e1","credential_public_key":"AA","box_public_key":"AQ","api_token_hash":"Ag","label":"linux","proof_signature":"Aw","transcript_hmac":"BA"}"#;
        let software: EnrollmentSubmissionV1 = serde_json::from_str(software).unwrap();
        assert_eq!(software.kind(), DeviceKindV1::Software);
    }

    /// A malformed submission must say which field is wrong. An untagged
    /// enum answers "data did not match any variant" instead, which names
    /// nothing an operator can act on.
    #[test]
    fn malformed_native_submission_names_the_missing_field() {
        let native = r#"{"kind":"secure-enclave","version":1,"enrollment_id":"e1","credential_public_key":"AA","box_public_key":"AQ","api_token_hash":"Ag","label":"mac","transcript_hmac":"BA"}"#;
        let error = serde_json::from_str::<EnrollmentSubmissionV1>(native).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("missing field `proof_signature`"),
            "{error}"
        );
    }

    /// The tag decides the variant. A submission that claims to be native
    /// but carries `WebAuthn` fields is rejected rather than parsed as the
    /// other kind.
    #[test]
    fn kind_is_authoritative_over_the_fields() {
        let mislabelled = r#"{"kind":"secure-enclave","version":1,"enrollment_id":"e1","registration_client_data_json":"AA","attestation_object":"AQ","proof_authenticator_data":"Ag","proof_client_data_json":"Aw","proof_signature":"BA","credential_id":"BQ","box_public_key":"Bg","api_token_hash":"Bw","label":"laptop","transcript_hmac":"CA"}"#;
        let error = serde_json::from_str::<EnrollmentSubmissionV1>(mislabelled).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("missing field `credential_public_key`"),
            "{error}"
        );
    }

    #[test]
    fn unknown_kind_is_rejected() {
        let unknown = r#"{"kind":"totp","version":1,"enrollment_id":"e1"}"#;
        let error = serde_json::from_str::<EnrollmentSubmissionV1>(unknown).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(r#"unknown enrollment submission kind "totp""#),
            "{error}"
        );
        // A tag that is not a string is unknown too.
        let not_a_string =
            serde_json::from_str::<EnrollmentSubmissionV1>(r#"{"kind":7,"version":1}"#)
                .unwrap_err();
        assert!(
            not_a_string
                .to_string()
                .contains("unknown enrollment submission kind 7"),
            "{not_a_string}"
        );
        // An escape sequence in the tag does not reach the terminal raw.
        let escaped = serde_json::from_str::<EnrollmentSubmissionV1>(
            "{\"kind\":\"a\\u001b[2Kb\",\"version\":1}",
        )
        .unwrap_err();
        assert!(escaped.to_string().contains(r"a\\u001b[2Kb"), "{escaped}");
    }

    #[test]
    fn fixed_seal_vector() {
        let recipient_secret = StaticSecret::from([7; 32]);
        let recipient_public = PublicKey::from(&recipient_secret);
        let credential_id = [1; 16];
        let credential_key = [2; 32];
        let fingerprint =
            device_fingerprint(&credential_id, &credential_key, recipient_public.as_bytes());
        let device = DevicePublicRecordV1 {
            version: 1,
            kind: DeviceKindV1::Webauthn,
            fingerprint,
            credential_id: encode_base64url(&credential_id),
            credential_public_key: encode_base64url(&credential_key),
            box_public_key: encode_base64url(recipient_public.as_bytes()),
            label: "vector".into(),
            api_token_hash: encode_base64url(&[3; 32]),
            sign_count: 0,
            active: true,
        };
        let raw = br#"{"version":1,"request_id":"vector-1"}"#;
        let sealed =
            seal_v1_with_material(raw, &device, &StaticSecret::from([9; 32]), [11; 12]).unwrap();
        assert_eq!(
            encode_base64url(recipient_public.as_bytes()),
            "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20"
        );
        assert_eq!(
            sealed.ephemeral_pub,
            "V9tLNZ8jrl4Ubk4lEgVnBHIlBjSMFQwUdT0Mkz0E1CE"
        );
        assert_eq!(sealed.nonce, "CwsLCwsLCwsLCwsL");
        assert_eq!(
            sealed.ciphertext,
            "WGPFmg8nyJM8A4tNZfX1esd_ehYPrFuiMKhs5FTOL35DUvX_DGXi6B03BbDA8HPF5zbxCGE"
        );
        assert_eq!(
            encode_base64url(&approve_challenge(raw)),
            "mTBOp81bPTi4PmjpqFmNPFz3vFWCzk1yBKBHmHEkWV4"
        );
        assert_eq!(unseal_v1(&sealed, &recipient_secret).unwrap(), raw);
        assert!(unseal_v1(&sealed, &StaticSecret::from([8; 32])).is_err());
        let mut tampered = sealed.clone();
        tampered.ciphertext = encode_base64url(&[0; 32]);
        assert!(unseal_v1(&tampered, &recipient_secret).is_err());
    }

    /// One pinned device with a real key, in either credential encoding, for
    /// denial round trips.
    fn deny_fixture(kind: DeviceKindV1) -> (DevicePublicRecordV1, p256::ecdsa::SigningKey) {
        use p256::ecdsa::SigningKey;
        let signing = SigningKey::from_slice(&[11; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let public = point.as_bytes().to_vec();
        let (credential_id, credential_public_key) = match kind {
            DeviceKindV1::Software | DeviceKindV1::SecureEnclave => (
                encode_base64url(&crate::native_v1::native_credential_id(&public)),
                encode_base64url(&public),
            ),
            DeviceKindV1::Webauthn => {
                let cose =
                    crate::webauthn_v1::tests::cose_key(point.x().unwrap(), point.y().unwrap());
                (encode_base64url(&[9; 16]), encode_base64url(&cose))
            }
        };
        let credential_public_key_bytes = decode_base64url(&credential_public_key).unwrap();
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind,
            fingerprint: device_fingerprint(
                &decode_base64url(&credential_id).unwrap(),
                &credential_public_key_bytes,
                &[7; 32],
            ),
            credential_id,
            credential_public_key,
            box_public_key: encode_base64url(&[7; 32]),
            label: "laptop".into(),
            api_token_hash: encode_base64url(&[8; 32]),
            sign_count: 0,
            active: true,
        };
        device.validate().unwrap();
        (device, signing)
    }

    fn signed_denial(
        signing: &p256::ecdsa::SigningKey,
        request_id: &str,
        device: &DevicePublicRecordV1,
    ) -> DenyV1 {
        use p256::ecdsa::signature::Signer as _;
        let challenge = deny_challenge(request_id, &device.fingerprint);
        let signature: p256::ecdsa::Signature = signing.sign(&challenge);
        DenyV1 {
            version: VERSION_V1,
            request_id: request_id.into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: Some(encode_base64url(signature.to_der().as_bytes())),
        }
    }

    /// A device-signed denial verifies against its pinned record in both
    /// credential encodings, and the challenge is input-sensitive.
    #[test]
    fn signed_denials_verify_per_device_kind() {
        for kind in [
            DeviceKindV1::Webauthn,
            DeviceKindV1::Software,
            DeviceKindV1::SecureEnclave,
        ] {
            let (device, signing) = deny_fixture(kind);
            let denial = signed_denial(&signing, "req-1", &device);
            denial.validate_shape().unwrap();
            verify_deny_v1(&denial, &device).unwrap();
        }
        assert_ne!(deny_challenge("req-1", "fp"), deny_challenge("req-2", "fp"));
        assert_ne!(
            deny_challenge("req-1", "fp-a"),
            deny_challenge("req-1", "fp-b")
        );
    }

    /// Forged, cross-device, cross-request, tampered, and unsigned denials
    /// all fail: the hook can pin exactly one meaning to one signature.
    #[test]
    fn denial_forgeries_do_not_verify() {
        use p256::ecdsa::signature::Signer as _;
        let (device, signing) = deny_fixture(DeviceKindV1::SecureEnclave);
        let denial = signed_denial(&signing, "req-1", &device);
        let other_signing = p256::ecdsa::SigningKey::from_slice(&[12; 32]).unwrap();
        let other_signature: p256::ecdsa::Signature =
            other_signing.sign(&deny_challenge("req-1", &device.fingerprint));
        let mut forged = denial.clone();
        forged.signature = Some(encode_base64url(other_signature.to_der().as_bytes()));
        assert!(verify_deny_v1(&forged, &device).is_err());
        let mut crossed = denial.clone();
        crossed.device_fingerprint = encode_base64url(&[8; 16]);
        assert!(verify_deny_v1(&crossed, &device).is_err());
        let mut replayed = denial.clone();
        replayed.request_id = "req-2".into();
        assert!(verify_deny_v1(&replayed, &device).is_err());
        let mut tampered = denial.clone();
        tampered.request_id = "req-1-tampered".into();
        assert!(verify_deny_v1(&tampered, &device).is_err());
        let mut unsigned = denial.clone();
        unsigned.signature = None;
        assert!(verify_deny_v1(&unsigned, &device).is_err());
        let mut empty = denial.clone();
        empty.signature = Some(String::new());
        assert!(empty.validate_shape().is_err());
    }

    /// A denial written without a signature — the browser shape — still
    /// parses, with the signature absent rather than empty.
    #[test]
    fn unsigned_denials_parse_for_the_browser_path() {
        let denial: DenyV1 = serde_json::from_str(
            r#"{"version":1,"request_id":"req-1","device_fingerprint":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
        )
        .unwrap();
        assert_eq!(denial.signature, None);
        denial.validate_shape().unwrap();
        let round_tripped: DenyV1 =
            serde_json::from_str(&serde_json::to_string(&denial).unwrap()).unwrap();
        assert_eq!(round_tripped.signature, None);
    }

    #[test]
    fn sudoedit_accepts_resolved_command_differing_from_editor_argv0() {
        let mut request = minimal_request();
        request.version = EDIT_VERSION;
        request.command = "/usr/bin/vim".into();
        request.argv = vec![
            "vim".into(),
            "-u".into(),
            "NONE".into(),
            "--".into(),
            "/etc/hosts".into(),
        ];
        request.execution = Some(ExecutionContext {
            edit: Some(EditContext {
                files: vec!["/etc/hosts".into()],
                editor_argv: vec!["vim".into(), "-u".into(), "NONE".into()],
                follow_symlinks: false,
            }),
            ..ExecutionContext::default()
        });
        request.validate().unwrap();

        for bad in ["", "/usr/bin/\0vim", "/usr/bin/\rvim", "/usr/bin/\nvim"] {
            let mut invalid = request.clone();
            invalid.command = bad.into();
            assert!(invalid.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reason_and_origin_round_trip_and_validate() {
        let mut request = minimal_request();
        let plain = serde_json::to_string(&request).unwrap();
        assert!(!plain.contains("\"reason\""), "{plain}");
        assert!(!plain.contains("\"origin\""), "{plain}");
        assert!(!plain.contains("\"supports_filter_deny\""), "{plain}");

        request.reason = normalize_reason("  Reload caddy\n\tafter TLS fix  ");
        assert_eq!(
            request.reason.as_deref(),
            Some("Reload caddy after TLS fix")
        );
        request.origin = Some(OriginRefV1 {
            kind: "rex".into(),
            target: "block:01a2ba93-8f93-77e0-8247-54575521644e".into(),
        });
        request.supports_filter_deny = true;
        request.validate().unwrap();
        let raw = request.raw_json().unwrap();
        let decoded: RequestV1 = serde_json::from_slice(&raw).unwrap();
        assert_eq!(decoded, request);

        // Reject control characters and overlong reasons.
        let mut bad = request.clone();
        bad.reason = Some("line1\nline2".into());
        assert!(bad.validate().is_err());
        bad.reason = Some("x".repeat(MAX_REASON_CHARS + 1));
        assert!(bad.validate().is_err());

        // Reject flag-injection leading '-', uppercase kinds, and non-block Rex targets.
        let mut bad_origin = request.clone();
        bad_origin.origin = Some(OriginRefV1 {
            kind: "rex".into(),
            target: "-S=evil.example".into(),
        });
        assert!(bad_origin.validate().is_err());
        bad_origin.origin = Some(OriginRefV1 {
            kind: "rex".into(),
            target: "my-benign-session".into(),
        });
        assert!(bad_origin.validate().is_err());
        bad_origin.origin = Some(OriginRefV1 {
            kind: "Rex".into(),
            target: "block:123".into(),
        });
        assert!(bad_origin.validate().is_err());
        assert_eq!(normalize_reason("bad\u{0007}bell"), None);
    }

    #[test]
    fn filter_deny_verifies_with_derived_ecdh_key_and_rejects_forgeries() {
        let box_secret = StaticSecret::from([42; 32]);
        let box_public = PublicKey::from(&box_secret).to_bytes();
        let (mut device, _) = deny_fixture(DeviceKindV1::SecureEnclave);
        device.box_public_key = encode_base64url(&box_public);
        device.fingerprint = device_fingerprint(
            &decode_base64url(&device.credential_id).unwrap(),
            &decode_base64url(&device.credential_public_key).unwrap(),
            &box_public,
        );

        let mut request = minimal_request();
        request.supports_filter_deny = true;
        let raw = request.raw_json().unwrap();
        let (sealed, host_key) = seal_v1_with_filter_key(&raw, &device).unwrap();
        let (opened_raw, agent_key) = unseal_v1_with_filter_key(&sealed, &box_secret).unwrap();
        assert_eq!(opened_raw, raw);

        let denial = build_filter_deny_v1(
            &agent_key,
            &opened_raw,
            &request.request_id,
            &device.fingerprint,
            "jev",
            "Target directory is the live database.",
        )
        .unwrap();
        verify_filter_deny_v1(&denial, &raw, &request.request_id, &device, &host_key).unwrap();

        // Tampered feedback, filter_name, request_id, raw bytes, or wrong key must fail.
        let mut tampered = denial.clone();
        tampered.feedback.push('!');
        assert!(
            verify_filter_deny_v1(&tampered, &raw, &request.request_id, &device, &host_key)
                .is_err()
        );
        let mut wrong_filter = denial.clone();
        wrong_filter.filter_name = "other".into();
        assert!(
            verify_filter_deny_v1(&wrong_filter, &raw, &request.request_id, &device, &host_key)
                .is_err()
        );
        let mut other_raw = raw.clone();
        other_raw.push(b' ');
        assert!(
            verify_filter_deny_v1(&denial, &other_raw, &request.request_id, &device, &host_key)
                .is_err()
        );
        let wrong_key = FilterDenyKey([9; 32]);
        assert!(
            verify_filter_deny_v1(&denial, &raw, &request.request_id, &device, &wrong_key).is_err()
        );
    }

    #[test]
    fn credential_id_and_deny_signature_lengths_are_bounded() {
        let (mut device, _) = deny_fixture(DeviceKindV1::Webauthn);
        let max_cred = vec![3; MAX_CREDENTIAL_ID_BYTES];
        let pub_bytes = decode_base64url(&device.credential_public_key).unwrap();
        let box_bytes = decode_base64url(&device.box_public_key).unwrap();
        device.credential_id = encode_base64url(&max_cred);
        device.fingerprint = device_fingerprint(&max_cred, &pub_bytes, &box_bytes);
        device.validate().unwrap();

        let over_cred = vec![3; MAX_CREDENTIAL_ID_BYTES + 1];
        device.credential_id = encode_base64url(&over_cred);
        device.fingerprint = device_fingerprint(&over_cred, &pub_bytes, &box_bytes);
        assert!(device.validate().is_err());

        let approval = ApproveV1 {
            version: VERSION_V1,
            request_id: "req-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            credential_id: encode_base64url(&max_cred),
            authenticator_data: encode_base64url(&[0; 37]),
            client_data_json: encode_base64url(b"{}"),
            signature: encode_base64url(&[0; 64]),
        };
        approval.validate_shape().unwrap();
        let mut over_approval = approval;
        over_approval.credential_id = encode_base64url(&over_cred);
        assert!(over_approval.validate_shape().is_err());

        let mut denial = DenyV1 {
            version: VERSION_V1,
            request_id: "req-1".into(),
            device_fingerprint: device.fingerprint,
            signature: Some(encode_base64url(&vec![9; MAX_SIGNATURE_BYTES])),
        };
        denial.validate_shape().unwrap();
        denial.signature = Some(encode_base64url(&vec![9; MAX_SIGNATURE_BYTES + 1]));
        assert!(denial.validate_shape().is_err());
    }
}
