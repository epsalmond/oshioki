//! Native approval agent library: device identity, request opening, and
//! decision construction.
//!
//! The agent holds a P-256 signing key and an X25519 box key. The signing
//! key sits behind the [`Signer`] trait so the software backend used here
//! and in tests can be swapped for a Secure Enclave key on macOS. The box
//! key is always a software key; the enclave cannot hold X25519.

#![forbid(unsafe_code)]

pub mod approval_view;
pub mod ledger;
pub mod ledger_gate;
pub mod ledger_terminal;
pub mod ledger_ui;
pub mod ledger_view;
#[cfg(target_os = "macos")]
pub mod ledger_window;
pub mod openers;
pub mod prompt_lock;
pub mod safety_filter;
pub mod secret_store;
pub mod touchid;

use std::{
    fmt, fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer as _, Verifier as _},
};
use p256::elliptic_curve::Generate as _;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use oshioki_protocol::{
    AUTH_WIRE_VERSION, ApproveNativeV1, AuthApproveNativeV1, AuthDecisionV1, AuthEnvelopeV1,
    DecisionV1, DenyV1, DeviceKindV1, DevicePublicRecordV1, FilterDenyKey,
    NativeEnrollmentSubmissionV1, OpenedAuthRequestV1, RequestEnvelopeV1, RequestV1,
    UAC_WIRE_VERSION, UacApproveNativeV1, UacDecisionV1, UacDenyKey, UacEnvelopeV1, UacRequestV1,
    VERSION_V1, approve_challenge, auth_challenge, build_filter_deny_v1, build_uac_deny_v1,
    decode_base64url, deny_challenge, device_fingerprint, encode_base64url, native_credential_id,
    native_enrollment_proof, native_transcript_hmac_for_kind, uac_approve_challenge,
    unseal_v1_with_filter_key,
};

/// What the enrollment proof signature approves, for a backend that asks.
const ENROLL_REASON: &str = "enroll this device with a host";

/// Domain separator for signing local agent settings (`safety-filter.json` and
/// `openers.json`). Strictly distinct from every protocol signing domain so a
/// settings signature can never verify as an approval, denial, auth, or
/// enrollment proof.
const CONFIG_SIGN_DOMAIN: &[u8] = b"oshioki/agent-config/v1\0";

/// Sidecar signature covering `safety-filter.json` and `openers.json` in the
/// agent state directory.
pub const SETTINGS_SIG_FILE_NAME: &str = "agent-settings.sig";

/// What the agent asks Touch ID when persisting signed settings.
const SETTINGS_SIGN_REASON: &str = "save Oshioki safety filter and opener settings";

/// Integrity status of the local agent settings files (`safety-filter.json`
/// and `openers.json`) against this device's signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTrust {
    /// Neither config file exists, no signature file exists, and no previous
    /// signed generation is recorded.
    Unconfigured,
    /// The files match a valid signature at or above the generation floor.
    Verified,
    /// Software identity with no signature file present yet (allowed for
    /// non-enclave setups where the signing key itself sits in `agent.json`).
    UnsignedSoftware,
    /// Signature is missing (on a Secure Enclave identity or after a prior
    /// signed generation existed), rolled back, or does not match the on-disk
    /// contents.
    Untrusted,
}

/// Verified raw bytes of `safety-filter.json` and `openers.json` captured in
/// the exact read that was hashed and checked against `agent-settings.sig`,
/// eliminating any verify-then-load TOCTOU window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSettingsBytes {
    pub filter_bytes: Option<Vec<u8>>,
    pub openers_bytes: Option<Vec<u8>>,
    pub generation: u64,
}

/// Result of reading and verifying local agent settings in a single pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadedSettings {
    Unconfigured,
    Verified(VerifiedSettingsBytes),
    UnsignedSoftware(VerifiedSettingsBytes),
    Untrusted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SettingsSignatureV1 {
    version: u8,
    generation: u64,
    signature: String,
}

#[cfg(target_os = "macos")]
const SETTINGS_GEN_KEYCHAIN_SERVICE: &str = "dev.oshioki.agent.settings-gen";

/// Reads the persisted minimum signed-settings generation for `fingerprint`
/// from the macOS login keychain (0 when absent or unavailable).
#[cfg(target_os = "macos")]
pub fn read_settings_generation_floor(fingerprint: &str) -> u64 {
    match security_framework::passwords::get_generic_password(
        SETTINGS_GEN_KEYCHAIN_SERVICE,
        fingerprint,
    ) {
        Ok(bytes) => String::from_utf8(bytes)
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
            .unwrap_or(0),
        Err(_) => 0,
    }
}

#[cfg(not(target_os = "macos"))]
pub fn read_settings_generation_floor(_fingerprint: &str) -> u64 {
    0
}

/// Persists the monotonic signed-settings generation high-water mark in the
/// macOS login keychain as defense-in-depth across restarts against plain file
/// deletion or rollback (a same-user adversary with login-keychain access can
/// still clear the keychain item before restarting the agent).
#[cfg(target_os = "macos")]
pub fn write_settings_generation_floor(fingerprint: &str, generation: u64) {
    let _ = security_framework::passwords::set_generic_password(
        SETTINGS_GEN_KEYCHAIN_SERVICE,
        fingerprint,
        generation.to_string().as_bytes(),
    );
}

#[cfg(not(target_os = "macos"))]
pub fn write_settings_generation_floor(_fingerprint: &str, _generation: u64) {}

/// Display and lifecycle options for one Mac approval.
#[cfg(target_os = "macos")]
pub struct MacApproval<'a> {
    pub view: approval_view::ApprovalView,
    pub sheet_reason: &'a str,
    pub expires_at: i64,
    pub attempt: u64,
    pub on_open_origin: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    pub on_session_ready: Option<std::sync::Arc<dyn Fn(u64) + Send + Sync>>,
}

/// Signs approval challenges and enrollment proofs. DER ECDSA P-256 with
/// SHA-256 as the message hash.
pub trait Signer {
    /// The 65-byte SEC1 uncompressed public point.
    fn public_key_sec1(&self) -> Vec<u8>;

    /// Signs `message`. `reason` says what the signature approves, in the
    /// second person: a backend that asks the operator shows it, and one that
    /// does not ignores it.
    fn sign_der(&self, message: &[u8], reason: &str) -> Result<Vec<u8>>;

    /// Signs `message` with a standalone context independent of the approval
    /// prompt canceller, so a prior cancelled or expired approval cannot
    /// cancel settings persistence.
    fn sign_der_standalone(&self, message: &[u8], reason: &str) -> Result<Vec<u8>> {
        self.sign_der(message, reason)
    }

    /// Backends without a native prompt keep their existing signing behavior
    /// and their existing assurance level.
    #[cfg(target_os = "macos")]
    fn sign_mac_approval(&self, message: &[u8], prompt: MacApproval<'_>) -> Result<Vec<u8>> {
        self.sign_der(message, prompt.sheet_reason)
    }

    /// Starts a prompt attempt and returns its number. A backend that shows
    /// nothing has nothing to number.
    fn begin_prompt(&self) -> u64 {
        0
    }

    /// Dismisses that attempt's prompt, and only that attempt's. A number
    /// from an attempt that is already over does nothing.
    fn cancel_prompt(&self, _attempt: u64) {}
}

/// A P-256 key held in process memory.
pub struct SoftwareSigner(SigningKey);

impl Signer for SoftwareSigner {
    fn public_key_sec1(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }
    fn sign_der(&self, message: &[u8], _reason: &str) -> Result<Vec<u8>> {
        let signature: Signature = self.0.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

/// A P-256 key in this Mac's Secure Enclave, used only after Touch ID.
#[cfg(target_os = "macos")]
struct EnclaveBackend(oshioki_enclave::EnclaveSigner);

#[cfg(target_os = "macos")]
impl Signer for EnclaveBackend {
    fn public_key_sec1(&self) -> Vec<u8> {
        self.0.public_key_sec1().to_vec()
    }
    fn sign_der(&self, message: &[u8], reason: &str) -> Result<Vec<u8>> {
        // The variant survives into the caller's anyhow chain, which is how
        // the prompt tells a dismissed sheet from an unusable key.
        self.0.sign_der(message, reason).map_err(anyhow::Error::new)
    }
    fn sign_der_standalone(&self, message: &[u8], reason: &str) -> Result<Vec<u8>> {
        self.0
            .sign_der_standalone(message, reason)
            .map_err(anyhow::Error::new)
    }
    fn sign_mac_approval(&self, message: &[u8], prompt: MacApproval<'_>) -> Result<Vec<u8>> {
        use oshioki_enclave::{ApprovalSignError, SignError};

        if std::env::var_os("OSHIOKI_APPROVAL_UI").as_deref() != Some("sheet".as_ref()) {
            match self.0.sign_review_with_hooks(
                message,
                &prompt.view.into(),
                prompt.expires_at,
                prompt.attempt,
                prompt.on_open_origin.as_ref(),
                prompt.on_session_ready.as_ref(),
            ) {
                Ok(signature) => return Ok(signature),
                Err(ApprovalSignError::Denied) => return Err(SignError::Canceled.into()),
                Err(ApprovalSignError::ExplicitlyDenied) => {
                    return Err(SignError::ExplicitlyDenied.into());
                }
                Err(ApprovalSignError::Expired) => return Err(SignError::Expired.into()),
                Err(ApprovalSignError::Failed(error)) => {
                    return Err(SignError::Failed(error).into());
                }
                Err(ApprovalSignError::Unavailable(error)) => {
                    tracing::warn!(%error, "approval window unavailable, using the Touch ID sheet");
                }
            }
        }
        if remaining_until(prompt.expires_at).is_none() {
            return Err(SignError::Expired.into());
        }
        self.0
            .sign_sheet_for_attempt(message, prompt.sheet_reason, prompt.attempt)
            .map_err(anyhow::Error::new)
    }

    fn begin_prompt(&self) -> u64 {
        self.0.canceller().begin()
    }
    fn cancel_prompt(&self, attempt: u64) {
        self.0.canceller().cancel(attempt);
    }
}

/// Which backend holds the signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKind {
    /// A P-256 key in the identity file, readable by anything that reads the
    /// file. The only kind outside macOS.
    Software,
    /// A P-256 key in the Mac's Secure Enclave, behind Touch ID.
    Enclave,
}

/// Secure Enclave signing backend for browser-relay approvals. It loads only
/// the signing blob from an identity file; the agent box secret and its
/// Keychain entry are intentionally not touched.
pub struct BrowserRelaySigner {
    signer: Box<dyn Signer + Send + Sync>,
    identity_path: std::path::PathBuf,
}

impl BrowserRelaySigner {
    pub fn load(path: &Path) -> Result<Self> {
        let file: IdentityFileV1 = serde_json::from_slice(
            &fs::read(path).with_context(|| format!("read {}", path.display()))?,
        )
        .context("decode identity file")?;
        ensure!(
            file.version == VERSION_V1,
            "unsupported identity file version"
        );
        ensure!(
            matches!(file.signing, SigningFileV1::Enclave { .. }),
            "browser relay approval requires a Secure Enclave identity"
        );
        Ok(Self {
            signer: signer_from_file(&file.signing)?,
            identity_path: path.to_owned(),
        })
    }

    pub fn identity_path(&self) -> &Path {
        &self.identity_path
    }

    pub fn begin_prompt(&self) -> u64 {
        self.signer.begin_prompt()
    }

    pub fn cancel_prompt(&self, attempt: u64) {
        self.signer.cancel_prompt(attempt);
    }

    pub fn sign_browser_relay(&self, challenge: &[u8], reason: &str) -> Result<Vec<u8>> {
        self.signer.sign_der(
            &oshioki_protocol::browser_relay_signature_payload(challenge),
            reason,
        )
    }
}

impl fmt::Display for SignerKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Software => "software",
            Self::Enclave => "enclave",
        })
    }
}

/// The signing key as the identity file stores it.
///
/// The software key is the secret scalar. The enclave key is the
/// enclave-encrypted blob, which is useless anywhere but the Mac that made it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum SigningFileV1 {
    Software { key: String },
    Enclave { blob: String },
}

impl SigningFileV1 {
    fn kind(&self) -> SignerKind {
        match self {
            Self::Software { .. } => SignerKind::Software,
            Self::Enclave { .. } => SignerKind::Enclave,
        }
    }
}

/// On-disk form of the identity. Mode 0600.
///
/// The box secret takes one of two forms. Legacy files carry it inline in
/// `box_secret`; current macOS files keep it in the login keychain and carry
/// only its account name in `box_secret_ref`. A file with both, or with
/// neither, is corrupt.
#[derive(Serialize, Deserialize)]
struct IdentityFileV1 {
    version: u8,
    signing: SigningFileV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    box_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    box_secret_ref: Option<String>,
    api_token_hash: String,
}

/// The agent's device identity: signer, box key, and API token hash.
///
/// The box key is always a software key: the enclave holds P-256 and nothing
/// else, so X25519 has nowhere else to live. On macOS the secret itself sits
/// in the login keychain and the file keeps only its account name; anywhere
/// else the file carries it inline.
pub struct Identity {
    signer: Box<dyn Signer + Send + Sync>,
    signing: SigningFileV1,
    box_secret: StaticSecret,
    box_secret_ref: Option<String>,
    api_token_hash: [u8; 32],
}

impl Identity {
    /// Builds a software identity from fixed material, for tests and vectors.
    pub fn from_material(
        signing: [u8; 32],
        box_secret: [u8; 32],
        api_token_hash: [u8; 32],
    ) -> Result<Self> {
        Ok(Self {
            signer: Box::new(SoftwareSigner(
                SigningKey::from_slice(&signing).context("invalid signing scalar")?,
            )),
            signing: SigningFileV1::Software {
                key: encode_base64url(&signing),
            },
            box_secret: StaticSecret::from(box_secret),
            box_secret_ref: None,
            api_token_hash,
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        #[cfg(target_os = "macos")]
        return Self::load_with(path, &secret_store::KeychainStore::oshioki());
        #[cfg(not(target_os = "macos"))]
        return Self::load_embedded(path);
    }

    /// Loads the identity through an explicit secret store. Production on
    /// macOS passes the login keychain; tests pass a memory store so no test
    /// run touches a real keychain.
    pub fn load_with(path: &Path, store: &dyn secret_store::SecretStore) -> Result<Self> {
        let original = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let file: IdentityFileV1 =
            serde_json::from_slice(&original).context("decode identity file")?;
        if file.version != VERSION_V1 {
            bail!("unsupported identity file version");
        }
        let IdentityFileV1 {
            signing,
            box_secret,
            box_secret_ref,
            api_token_hash,
            ..
        } = file;
        let (secret, secret_ref) = match (box_secret, box_secret_ref) {
            (Some(_), Some(_)) => bail!(
                "identity file {} carries both an embedded secret and a keychain reference",
                path.display()
            ),
            (Some(secret), None) => {
                // Legacy file: persist the original bytes, then move the
                // secret into the store before the file is rewritten without
                // it. A crash after the store write leaves the old live file
                // intact and `agent.json.prev` already in place.
                persist_identity_prev(path, &original)?;
                let bytes = exact_32(&secret)?;
                let reference = new_secret_ref();
                store
                    .put(&reference, &bytes)
                    .context("move the box secret into the secret store")?;
                let stripped = IdentityFileV1 {
                    version: VERSION_V1,
                    signing: signing.clone(),
                    box_secret: None,
                    box_secret_ref: Some(reference.clone()),
                    api_token_hash: api_token_hash.clone(),
                };
                write_identity_file(path, &stripped, false)?;
                let stored = store
                    .get(&reference)
                    .with_context(|| format!("verify the box secret for {}", path.display()))?
                    .with_context(|| {
                        format!(
                            "the secret store holds nothing for {} after migration; \
                             restore {} if it exists, or re-pair with --force",
                            path.display(),
                            identity_prev_path(path).display()
                        )
                    })?;
                if stored != bytes {
                    bail!(
                        "the secret store returned a different box secret for {}",
                        path.display()
                    );
                }
                (bytes, Some(reference))
            }
            (None, Some(reference)) => {
                let bytes = store
                    .get(&reference)
                    .with_context(|| format!("read the box secret for {}", path.display()))?
                    .with_context(|| {
                        format!(
                            "the secret store holds nothing for {}; restore {} if it exists, \
                             or re-pair with --force",
                            path.display(),
                            identity_prev_path(path).display()
                        )
                    })?;
                (bytes, Some(reference))
            }
            (None, None) => bail!(
                "identity file {} has no box secret and no keychain reference",
                path.display()
            ),
        };
        Ok(Self {
            signer: signer_from_file(&signing)?,
            signing,
            box_secret: StaticSecret::from(secret),
            box_secret_ref: secret_ref,
            api_token_hash: exact_32(&api_token_hash)?,
        })
    }

    /// Loads a file that carries its box secret inline. The only form outside
    /// macOS; on macOS it exists for files the keychain cannot serve.
    #[cfg(not(target_os = "macos"))]
    fn load_embedded(path: &Path) -> Result<Self> {
        let file: IdentityFileV1 = serde_json::from_slice(
            &fs::read(path).with_context(|| format!("read {}", path.display()))?,
        )
        .context("decode identity file")?;
        if file.version != VERSION_V1 {
            bail!("unsupported identity file version");
        }
        if file.box_secret_ref.is_some() {
            bail!(
                "identity file {} points at a keychain this platform has no store for",
                path.display()
            );
        }
        let Some(secret) = file.box_secret else {
            bail!("identity file {} has no box secret", path.display());
        };
        Ok(Self {
            signer: signer_from_file(&file.signing)?,
            signing: file.signing,
            box_secret: StaticSecret::from(exact_32(&secret)?),
            box_secret_ref: None,
            api_token_hash: exact_32(&file.api_token_hash)?,
        })
    }

    /// Writes the identity with mode 0600. Fails if the file exists.
    pub fn save_new(&self, path: &Path) -> Result<()> {
        #[cfg(target_os = "macos")]
        return self.save_new_with(path, &secret_store::KeychainStore::oshioki());
        #[cfg(not(target_os = "macos"))]
        return self.save_embedded(path);
    }

    /// Persists through an explicit secret store. See [`Self::load_with`].
    pub fn save_new_with(&self, path: &Path, store: &dyn secret_store::SecretStore) -> Result<()> {
        let reference = new_secret_ref();
        store
            .put(&reference, self.box_secret.as_bytes())
            .context("store the box secret")?;
        let file = IdentityFileV1 {
            version: VERSION_V1,
            signing: match &self.signing {
                SigningFileV1::Software { key } => SigningFileV1::Software { key: key.clone() },
                SigningFileV1::Enclave { blob } => SigningFileV1::Enclave { blob: blob.clone() },
            },
            box_secret: None,
            box_secret_ref: Some(reference.clone()),
            api_token_hash: encode_base64url(&self.api_token_hash),
        };
        if let Err(error) = write_identity_file(path, &file, true) {
            return match store.remove(&reference) {
                Ok(()) => Err(error).context(
                    "identity file write failed; stored box secret was rolled back",
                ),
                Err(cleanup_error) => Err(error).context(format!(
                    "identity file failed and removing the box secret also failed: {cleanup_error:#}"
                )),
            };
        }
        Ok(())
    }

    /// Persists with the box secret inline. The only form outside macOS.
    #[cfg(not(target_os = "macos"))]
    fn save_embedded(&self, path: &Path) -> Result<()> {
        let file = IdentityFileV1 {
            version: VERSION_V1,
            signing: match &self.signing {
                SigningFileV1::Software { key } => SigningFileV1::Software { key: key.clone() },
                SigningFileV1::Enclave { blob } => SigningFileV1::Enclave { blob: blob.clone() },
            },
            box_secret: Some(encode_base64url(self.box_secret.as_bytes())),
            box_secret_ref: None,
            api_token_hash: encode_base64url(&self.api_token_hash),
        };
        write_identity_file(path, &file, true)
    }

    /// The keychain account holding this identity's box secret, if the file
    /// keeps only a reference. Lets `--force` re-pair clean up the old entry.
    pub fn secret_ref(&self) -> Option<&str> {
        self.box_secret_ref.as_deref()
    }

    /// Generates a key of the requested kind and persists it in one step.
    ///
    /// Creating an enclave key shows no Touch ID sheet: the access control is
    /// checked when the key signs, not when it is made.
    pub fn generate_to(path: &Path, kind: SignerKind) -> Result<Self> {
        #[cfg(target_os = "macos")]
        return Self::generate_to_with(path, kind, &secret_store::KeychainStore::oshioki());
        #[cfg(not(target_os = "macos"))]
        return Self::generate_embedded(path, kind);
    }

    /// Generates through an explicit secret store. See [`Self::load_with`].
    pub fn generate_to_with(
        path: &Path,
        kind: SignerKind,
        store: &dyn secret_store::SecretStore,
    ) -> Result<Self> {
        let token = rand::random::<[u8; 32]>();
        let (signer, signing) = new_signer(kind)?;
        let identity = Self {
            signer,
            signing,
            box_secret: StaticSecret::from(rand::random::<[u8; 32]>()),
            box_secret_ref: None,
            api_token_hash: Sha256::digest(token).into(),
        };
        identity.save_new_with(path, store)?;
        Ok(identity)
    }

    /// Generates with the box secret inline. The only form outside macOS.
    #[cfg(not(target_os = "macos"))]
    fn generate_embedded(path: &Path, kind: SignerKind) -> Result<Self> {
        let token = rand::random::<[u8; 32]>();
        let (signer, signing) = new_signer(kind)?;
        let identity = Self {
            signer,
            signing,
            box_secret: StaticSecret::from(rand::random::<[u8; 32]>()),
            box_secret_ref: None,
            api_token_hash: Sha256::digest(token).into(),
        };
        identity.save_embedded(path)?;
        Ok(identity)
    }

    /// Which backend holds the signing key.
    pub fn signer_kind(&self) -> SignerKind {
        self.signing.kind()
    }

    /// Starts a prompt attempt on the signing backend and returns its number.
    pub fn begin_prompt(&self) -> u64 {
        self.signer.begin_prompt()
    }

    /// Dismisses that attempt's prompt. See [`Signer::cancel_prompt`].
    pub fn cancel_prompt(&self, attempt: u64) {
        self.signer.cancel_prompt(attempt);
    }

    /// Signs candidate serialized `safety-filter.json` and `openers.json`
    /// bytes at `next_generation = max(current_sig_gen, min_generation) + 1`
    /// BEFORE writing any file to disk, then writes the files and
    /// `agent-settings.sig` atomically (mode `0600`).
    ///
    /// If Touch ID is dismissed or fails, nothing on disk is modified.
    pub fn save_signed_settings(
        &self,
        state_dir: &Path,
        filter_bytes: Option<&[u8]>,
        openers_bytes: Option<&[u8]>,
        min_generation: u64,
    ) -> Result<u64> {
        fs::create_dir_all(state_dir).with_context(|| format!("create {}", state_dir.display()))?;
        // Only trust an existing on-disk generation counter if its signature
        // actually verifies against this device's key; otherwise rely solely
        // on `min_generation` so a forged `u64::MAX - 1` cannot saturate the counter.
        let verified_disk_gen = match self.load_verified_settings(state_dir, min_generation) {
            LoadedSettings::Verified(verified) => verified.generation,
            LoadedSettings::Unconfigured
            | LoadedSettings::UnsignedSoftware(_)
            | LoadedSettings::Untrusted => 0,
        };
        let next_generation = verified_disk_gen
            .max(min_generation)
            .checked_add(1)
            .context("signed settings generation counter exhausted")?;
        let payload =
            settings_manifest_payload_from_bytes(filter_bytes, openers_bytes, next_generation);
        let signature = self
            .signer
            .sign_der_standalone(&payload, SETTINGS_SIGN_REASON)?;
        let record = SettingsSignatureV1 {
            version: VERSION_V1,
            generation: next_generation,
            signature: encode_base64url(&signature),
        };
        let mut sig_bytes = serde_json::to_vec_pretty(&record)?;
        sig_bytes.push(b'\n');

        if let Some(bytes) = filter_bytes {
            write_private_settings_file(state_dir, safety_filter::SAFETY_FILTER_FILE_NAME, bytes)?;
        }
        if let Some(bytes) = openers_bytes {
            write_private_settings_file(state_dir, openers::OPENERS_FILE_NAME, bytes)?;
        }
        write_private_settings_file(state_dir, SETTINGS_SIG_FILE_NAME, &sig_bytes)?;
        Ok(next_generation)
    }

    /// Reads `safety-filter.json`, `openers.json`, and `agent-settings.sig`
    /// once (refusing symlinks), verifies the P-256 signature and monotonic
    /// `generation >= min_generation` over those exact bytes, and returns the
    /// verified bytes directly so callers never re-read from disk.
    pub fn load_verified_settings(&self, state_dir: &Path, min_generation: u64) -> LoadedSettings {
        let Ok(filter_bytes) =
            read_optional_regular_file(&state_dir.join(safety_filter::SAFETY_FILTER_FILE_NAME))
        else {
            return LoadedSettings::Untrusted;
        };
        let Ok(openers_bytes) =
            read_optional_regular_file(&state_dir.join(openers::OPENERS_FILE_NAME))
        else {
            return LoadedSettings::Untrusted;
        };
        let sig_path = state_dir.join(SETTINGS_SIG_FILE_NAME);
        let sig_bytes = match read_optional_regular_file(&sig_path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                if min_generation > 0 {
                    return LoadedSettings::Untrusted;
                }
                if filter_bytes.is_none() && openers_bytes.is_none() {
                    return LoadedSettings::Unconfigured;
                }
                return match self.signer_kind() {
                    SignerKind::Enclave => LoadedSettings::Untrusted,
                    SignerKind::Software => {
                        LoadedSettings::UnsignedSoftware(VerifiedSettingsBytes {
                            filter_bytes,
                            openers_bytes,
                            generation: 0,
                        })
                    }
                };
            }
            Err(_) => return LoadedSettings::Untrusted,
        };
        let Ok(record): Result<SettingsSignatureV1, _> = serde_json::from_slice(&sig_bytes) else {
            return LoadedSettings::Untrusted;
        };
        if record.version != VERSION_V1
            || record.generation == 0
            || record.generation < min_generation
        {
            return LoadedSettings::Untrusted;
        }
        let Ok(raw_sig) = decode_base64url(record.signature.trim()) else {
            return LoadedSettings::Untrusted;
        };
        let Ok(signature) = Signature::from_der(&raw_sig) else {
            return LoadedSettings::Untrusted;
        };
        let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&self.public_key_sec1()) else {
            return LoadedSettings::Untrusted;
        };
        let payload = settings_manifest_payload_from_bytes(
            filter_bytes.as_deref(),
            openers_bytes.as_deref(),
            record.generation,
        );
        if verifying_key.verify(&payload, &signature).is_ok() {
            LoadedSettings::Verified(VerifiedSettingsBytes {
                filter_bytes,
                openers_bytes,
                generation: record.generation,
            })
        } else {
            LoadedSettings::Untrusted
        }
    }

    /// Convenience trust check wrapping [`Self::load_verified_settings`].
    pub fn verify_settings_manifest(&self, state_dir: &Path, min_generation: u64) -> SettingsTrust {
        match self.load_verified_settings(state_dir, min_generation) {
            LoadedSettings::Unconfigured => SettingsTrust::Unconfigured,
            LoadedSettings::Verified(_) => SettingsTrust::Verified,
            LoadedSettings::UnsignedSoftware(_) => SettingsTrust::UnsignedSoftware,
            LoadedSettings::Untrusted => SettingsTrust::Untrusted,
        }
    }

    /// Signs a relay-specific, already domain-separated challenge. This is
    /// distinct from command approval and contextual sudo authentication.
    /// Only the Secure Enclave identity may answer it.
    pub fn sign_browser_relay(&self, challenge: &[u8], reason: &str) -> Result<Vec<u8>> {
        if self.device_kind() != DeviceKindV1::SecureEnclave {
            bail!("a software identity cannot approve a browser relay ceremony");
        }
        self.signer.sign_der(
            &oshioki_protocol::browser_relay_signature_payload(challenge),
            reason,
        )
    }

    pub fn public_key_sec1(&self) -> Vec<u8> {
        self.signer.public_key_sec1()
    }
    pub fn box_public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.box_secret).to_bytes()
    }
    /// The key every paired host already pins, for the direct listener. Using
    /// it there is what makes a host's existing pairing enough.
    pub fn direct_secret(&self) -> oshioki_transport::direct::Secret {
        oshioki_transport::direct::Secret::from_bytes(self.box_secret.to_bytes())
    }
    pub fn credential_id(&self) -> Vec<u8> {
        native_credential_id(&self.public_key_sec1())
    }
    pub fn fingerprint(&self) -> String {
        device_fingerprint(
            &self.credential_id(),
            &self.public_key_sec1(),
            &self.box_public_key(),
        )
    }

    /// The record the host pins after a successful enrollment.
    ///
    /// The assurance kind is derived from the signer backend, rather than
    /// being a caller-supplied label. A software key must never be serialized
    /// as `secure-enclave`, because the host uses this distinction when
    /// deciding whether passwordless sudo is safe.
    pub fn device_record(&self, label: &str) -> DevicePublicRecordV1 {
        let kind = self.device_kind();
        DevicePublicRecordV1 {
            version: VERSION_V1,
            kind,
            fingerprint: self.fingerprint(),
            credential_id: encode_base64url(&self.credential_id()),
            credential_public_key: encode_base64url(&self.public_key_sec1()),
            box_public_key: encode_base64url(&self.box_public_key()),
            label: label.to_owned(),
            api_token_hash: encode_base64url(&self.api_token_hash),
            sign_count: 0,
            active: true,
        }
    }

    /// Builds a native enrollment submission bound to the enrollment secret.
    pub fn enrollment_submission(
        &self,
        enrollment_id: &str,
        secret: &[u8; 32],
        label: &str,
    ) -> Result<NativeEnrollmentSubmissionV1> {
        let public = self.public_key_sec1();
        let box_public = self.box_public_key();
        let proof =
            native_enrollment_proof(secret, &public, &box_public, &self.api_token_hash, label);
        let mut submission = NativeEnrollmentSubmissionV1 {
            version: VERSION_V1,
            enrollment_id: enrollment_id.to_owned(),
            credential_public_key: encode_base64url(&public),
            box_public_key: encode_base64url(&box_public),
            api_token_hash: encode_base64url(&self.api_token_hash),
            label: label.to_owned(),
            proof_signature: encode_base64url(&self.signer.sign_der(&proof, ENROLL_REASON)?),
            transcript_hmac: String::new(),
        };
        submission.transcript_hmac = encode_base64url(
            &native_transcript_hmac_for_kind(secret, &submission, self.device_kind())
                .context("transcript")?,
        );
        submission.validate_shape().context("submission shape")?;
        Ok(submission)
    }

    /// Finds this device's sealed body in an envelope and opens it. Returns
    /// `None` when the envelope carries nothing for this device, which is
    /// the normal case for a host this device never enrolled with.
    pub fn open_request(&self, envelope: &RequestEnvelopeV1) -> Result<Option<OpenedRequest>> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        self.open_request_at(envelope, now)
    }

    /// Finds and opens this device's body using a receiver-local timestamp.
    /// The explicit clock keeps tests deterministic and makes it impossible
    /// for the envelope and opened request to be checked against different
    /// seconds at a boundary.
    pub fn open_request_at(
        &self,
        envelope: &RequestEnvelopeV1,
        now: i64,
    ) -> Result<Option<OpenedRequest>> {
        envelope.validate_at(now).context("envelope")?;
        let fingerprint = self.fingerprint();
        let Some(sealed) = envelope
            .sealed
            .iter()
            .find(|body| body.device_fingerprint == fingerprint)
        else {
            return Ok(None);
        };
        let (raw, filter_key) =
            unseal_v1_with_filter_key(sealed, &self.box_secret).context("open sealed body")?;
        let request: RequestV1 = serde_json::from_slice(&raw).context("decode request")?;
        request.validate_at(now).context("request")?;
        if request.request_id != envelope.request_id
            || request.host != envelope.host
            || request.user != envelope.user
            || request.issued_at != envelope.issued_at
            || request.expires_at != envelope.expires_at
        {
            bail!("sealed request does not match its envelope");
        }
        Ok(Some(OpenedRequest {
            request,
            raw,
            recipients: envelope
                .sealed
                .iter()
                .map(|body| body.device_fingerprint.clone())
                .collect(),
            filter_key: Some(filter_key),
        }))
    }

    /// Signs an approval over the retained raw bytes of an opened request.
    ///
    /// `reason` is what a backend that asks the operator puts on screen. With
    /// the enclave backend this call blocks for the whole Touch ID interaction,
    /// so callers keep it off the async runtime.
    pub fn approve(&self, opened: &OpenedRequest, reason: &str) -> Result<DecisionV1> {
        self.approve_with(opened, |message| self.signer.sign_der(message, reason))
    }

    #[cfg(target_os = "macos")]
    pub fn approve_mac(
        &self,
        opened: &OpenedRequest,
        prompt: MacApproval<'_>,
    ) -> Result<DecisionV1> {
        self.approve_with(opened, |message| {
            self.signer.sign_mac_approval(message, prompt)
        })
    }

    fn approve_with(
        &self,
        opened: &OpenedRequest,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<DecisionV1> {
        let signature = sign(&approve_challenge(&opened.raw))?;
        Ok(DecisionV1::ApproveNative(ApproveNativeV1 {
            version: VERSION_V1,
            request_id: opened.request.request_id.clone(),
            device_fingerprint: self.fingerprint(),
            signature: encode_base64url(&signature),
        }))
    }

    /// Refuses a request with a device-signed denial: only this device's key
    /// can produce the signature, so no NATS credential suffices to deny
    /// for it. `reason` is shown by backends that ask the operator (like an
    /// approval reason) and ignored by backends that do not.
    pub fn deny(&self, opened: &OpenedRequest, reason: &str) -> Result<DecisionV1> {
        let challenge = deny_challenge(&opened.request.request_id, &self.fingerprint());
        let signature = self.signer.sign_der(&challenge, reason)?;
        Ok(DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: opened.request.request_id.clone(),
            device_fingerprint: self.fingerprint(),
            signature: Some(encode_base64url(&signature)),
        }))
    }

    /// Builds an ECDH-authenticated safety-filter denial without touching the
    /// Secure Enclave or prompting Touch ID. Only valid when `opened` carries
    /// the per-request derived [`FilterDenyKey`].
    pub fn filter_deny(
        &self,
        opened: &OpenedRequest,
        filter_name: &str,
        feedback: &str,
    ) -> Result<DecisionV1> {
        let key = opened
            .filter_key
            .as_ref()
            .context("opened request has no per-request filter deny key")?;
        let denial = build_filter_deny_v1(
            key,
            &opened.raw,
            &opened.request.request_id,
            &self.fingerprint(),
            filter_name,
            feedback,
        )?;
        Ok(DecisionV1::FilterDeny(denial))
    }

    /// Finds this device's sealed body in a contextual sudo authentication
    /// envelope and opens it. `None` when the envelope carries nothing for
    /// this device, which is the normal case on a host it never enrolled
    /// with. The exact decrypted bytes are retained: they, and nothing
    /// rebuilt from them, are what [`Identity::authenticate`] signs.
    pub fn open_auth_request(
        &self,
        envelope: &AuthEnvelopeV1,
    ) -> Result<Option<OpenedAuthRequestV1>> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        self.open_auth_request_at(envelope, now)
    }

    /// Opens this device's authentication body against a receiver-local
    /// timestamp, so the envelope and its sealed request are never checked
    /// against different seconds at a boundary.
    ///
    /// A software identity refuses here rather than at signing time: an
    /// authentication request is a hardware-assurance question, and opening
    /// one for a key that may never answer it would only invite a caller to
    /// build a decision that no verifier can accept.
    pub fn open_auth_request_at(
        &self,
        envelope: &AuthEnvelopeV1,
        now: i64,
    ) -> Result<Option<OpenedAuthRequestV1>> {
        if self.device_kind() != DeviceKindV1::SecureEnclave {
            bail!("a software identity cannot answer a sudo authentication request");
        }
        envelope
            .open_for_device(&self.fingerprint(), &self.box_secret, now)
            .context("open sealed authentication body")
    }

    /// Signs a sudo authentication assertion over the retained raw bytes of
    /// an opened authentication request.
    ///
    /// The challenge is domain-separated from command approval, so neither
    /// lane's signature can ever satisfy the other's verifier. There is no
    /// denial counterpart: cancelling means signing nothing, and the hook
    /// falls back to the password path at its deadline.
    ///
    /// The native assertion carries no signature counter — unlike a
    /// `WebAuthn` authenticator, the enclave exposes none, and
    /// `AuthApproveNativeV1` has no field for one — so there is nothing to
    /// maintain here.
    pub fn authenticate(
        &self,
        opened: &OpenedAuthRequestV1,
        reason: &str,
    ) -> Result<AuthDecisionV1> {
        self.authenticate_with(opened, |message| self.signer.sign_der(message, reason))
    }

    #[cfg(target_os = "macos")]
    pub fn authenticate_mac(
        &self,
        opened: &OpenedAuthRequestV1,
        prompt: MacApproval<'_>,
    ) -> Result<AuthDecisionV1> {
        self.authenticate_with(opened, |message| {
            self.signer.sign_mac_approval(message, prompt)
        })
    }

    fn authenticate_with(
        &self,
        opened: &OpenedAuthRequestV1,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<AuthDecisionV1> {
        if self.device_kind() != DeviceKindV1::SecureEnclave {
            bail!("a software identity cannot answer a sudo authentication request");
        }
        let signature = sign(&auth_challenge(&opened.raw))?;
        Ok(AuthDecisionV1::AuthenticateNative(AuthApproveNativeV1 {
            version: AUTH_WIRE_VERSION,
            request_id: opened.request.request_id.clone(),
            device_fingerprint: self.fingerprint(),
            signature: encode_base64url(&signature),
        }))
    }

    /// Finds this device's sealed body in a Windows UAC elevation envelope and
    /// opens it against the current wall clock.
    pub fn open_uac_request(&self, envelope: &UacEnvelopeV1) -> Result<Option<OpenedUacRequest>> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        self.open_uac_request_at(envelope, now)
    }

    /// Opens this device's Windows UAC elevation body against a receiver-local
    /// timestamp. Software identities are refused up front because Windows UAC
    /// approvals require hardware assurance (`SecureEnclave` or `WebAuthn`).
    pub fn open_uac_request_at(
        &self,
        envelope: &UacEnvelopeV1,
        now: i64,
    ) -> Result<Option<OpenedUacRequest>> {
        if self.device_kind() != DeviceKindV1::SecureEnclave {
            bail!("a software identity cannot answer a Windows UAC elevation request");
        }
        let Some(opened) = envelope
            .open_at(&self.fingerprint(), &self.box_secret, now)
            .context("open sealed Windows UAC body")?
        else {
            return Ok(None);
        };
        Ok(Some(OpenedUacRequest {
            request: opened.request,
            raw: opened.raw_json,
            deny_key: opened.deny_key,
            recipients: envelope
                .sealed
                .iter()
                .map(|body| body.device_fingerprint.clone())
                .collect(),
        }))
    }

    /// Signs a native Windows UAC approval over the retained raw bytes of an
    /// opened request using [`uac_approve_challenge`].
    pub fn approve_uac(&self, opened: &OpenedUacRequest, reason: &str) -> Result<UacDecisionV1> {
        self.approve_uac_with(opened, |message| self.signer.sign_der(message, reason))
    }

    #[cfg(target_os = "macos")]
    pub fn approve_uac_mac(
        &self,
        opened: &OpenedUacRequest,
        prompt: MacApproval<'_>,
    ) -> Result<UacDecisionV1> {
        self.approve_uac_with(opened, |message| {
            self.signer.sign_mac_approval(message, prompt)
        })
    }

    fn approve_uac_with(
        &self,
        opened: &OpenedUacRequest,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<UacDecisionV1> {
        if self.device_kind() != DeviceKindV1::SecureEnclave {
            bail!("a software identity cannot answer a Windows UAC elevation request");
        }
        let signature = sign(&uac_approve_challenge(&opened.raw))?;
        Ok(UacDecisionV1::ApproveNative(UacApproveNativeV1 {
            version: UAC_WIRE_VERSION,
            request_id: opened.request.request_id.clone(),
            device_fingerprint: self.fingerprint(),
            signature: encode_base64url(&signature),
        }))
    }

    /// Builds an ECDH-MAC-authenticated Windows UAC denial using the per-request
    /// [`UacDenyKey`] derived during unseal. Does not invoke Touch ID.
    pub fn build_uac_deny(&self, opened: &OpenedUacRequest) -> Result<UacDecisionV1> {
        if self.device_kind() != DeviceKindV1::SecureEnclave {
            bail!("a software identity cannot answer a Windows UAC elevation request");
        }
        let denial = build_uac_deny_v1(
            &opened.deny_key,
            &opened.raw,
            &opened.request.request_id,
            &self.fingerprint(),
        )?;
        Ok(UacDecisionV1::Deny(denial))
    }

    /// The protocol assurance kind corresponding to this identity's signer.
    pub fn device_kind(&self) -> DeviceKindV1 {
        match self.signer_kind() {
            SignerKind::Software => DeviceKindV1::Software,
            SignerKind::Enclave => DeviceKindV1::SecureEnclave,
        }
    }
}

/// A request this device may decide on, with the exact bytes to sign.
#[derive(Clone)]
pub struct OpenedRequest {
    pub request: RequestV1,
    pub raw: Vec<u8>,
    /// Fingerprint of every device the envelope was sealed to, this one
    /// included. Unsigned routing data: a record of what the host sent.
    pub recipients: Vec<String>,
    /// Per-request symmetric key derived during `unseal_v1_with_filter_key`
    /// for authenticating unattended [`DecisionV1::FilterDeny`] replies.
    pub filter_key: Option<FilterDenyKey>,
}

/// A Windows UAC elevation request this device may decide on, with the exact
/// decrypted bytes to sign, the per-request ECDH-derived deny MAC key, and the
/// unsigned recipient list for Ledger connections.
#[derive(Clone)]
pub struct OpenedUacRequest {
    pub request: UacRequestV1,
    pub raw: Vec<u8>,
    pub deny_key: UacDenyKey,
    pub recipients: Vec<String>,
}

/// Builds the domain-separated manifest payload covering `generation`,
/// `safety-filter.json`, and `openers.json`.
fn settings_manifest_payload_from_bytes(
    filter_bytes: Option<&[u8]>,
    openers_bytes: Option<&[u8]>,
    generation: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CONFIG_SIGN_DOMAIN.len() + 140);
    payload.extend_from_slice(CONFIG_SIGN_DOMAIN);
    payload.extend_from_slice(&generation.to_be_bytes());
    for (file_name, bytes) in [
        (safety_filter::SAFETY_FILTER_FILE_NAME, filter_bytes),
        (openers::OPENERS_FILE_NAME, openers_bytes),
    ] {
        let name_bytes = file_name.as_bytes();
        payload.extend_from_slice(
            &u32::try_from(name_bytes.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        payload.extend_from_slice(name_bytes);
        match bytes {
            None => payload.push(0x00),
            Some(content) => {
                payload.push(0x01);
                payload.extend_from_slice(&Sha256::digest(content));
            }
        }
    }
    payload
}

fn read_optional_regular_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("stat {}", path.display())),
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing symlinked settings file at {}", path.display());
        }
        Ok(_) => fs::read(path)
            .with_context(|| format!("read {}", path.display()))
            .map(Some),
    }
}

/// Replaces one owner-only file in the state directory.
pub fn write_private_settings_file(state_dir: &Path, file_name: &str, bytes: &[u8]) -> Result<()> {
    let path = state_dir.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        bail!("refusing to overwrite symlinked {}", path.display());
    }
    let tmp = state_dir.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, &path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Parses the enrollment URL printed by `oshioki enroll`:
/// `<base>/enroll/<id>#<secret>`.
pub fn parse_enrollment_url(url: &str) -> Result<(String, [u8; 32])> {
    let (path, fragment) = url
        .rsplit_once('#')
        .context("enrollment URL has no secret fragment")?;
    let (_, enrollment_id) = path
        .rsplit_once("/enroll/")
        .context("enrollment URL has no /enroll/<id> path")?;
    let enrollment_id = enrollment_id.trim_end_matches('/');
    if enrollment_id.is_empty() {
        bail!("enrollment URL has an empty id");
    }
    Ok((enrollment_id.to_owned(), exact_32(fragment)?))
}

/// Rebuilds the signing backend the identity file names.
fn signer_from_file(signing: &SigningFileV1) -> Result<Box<dyn Signer + Send + Sync>> {
    match signing {
        SigningFileV1::Software { key } => Ok(Box::new(SoftwareSigner(
            SigningKey::from_slice(&exact_32(key)?).context("invalid signing scalar")?,
        ))),
        SigningFileV1::Enclave { blob } => {
            enclave_signer(decode_base64url(blob).context("enclave key blob")?)
        }
    }
}

/// Creates a signing key of the requested kind, and its persistable form.
fn new_signer(kind: SignerKind) -> Result<(Box<dyn Signer + Send + Sync>, SigningFileV1)> {
    match kind {
        SignerKind::Software => {
            let signing = SigningKey::generate();
            let file = SigningFileV1::Software {
                key: encode_base64url(&signing.to_bytes()),
            };
            Ok((Box::new(SoftwareSigner(signing)), file))
        }
        SignerKind::Enclave => new_enclave_signer(),
    }
}

#[cfg(target_os = "macos")]
fn new_enclave_signer() -> Result<(Box<dyn Signer + Send + Sync>, SigningFileV1)> {
    let signer = oshioki_enclave::EnclaveSigner::create().context("create a Secure Enclave key")?;
    let file = SigningFileV1::Enclave {
        blob: encode_base64url(signer.blob()),
    };
    Ok((Box::new(EnclaveBackend(signer)), file))
}

#[cfg(not(target_os = "macos"))]
fn new_enclave_signer() -> Result<(Box<dyn Signer + Send + Sync>, SigningFileV1)> {
    bail!("a Secure Enclave key needs macOS; pair with --signer software instead")
}

#[cfg(target_os = "macos")]
fn enclave_signer(blob: Vec<u8>) -> Result<Box<dyn Signer + Send + Sync>> {
    Ok(Box::new(EnclaveBackend(
        oshioki_enclave::EnclaveSigner::from_blob(blob)
            .context("reattach this Mac's Secure Enclave key")?,
    )))
}

#[cfg(not(target_os = "macos"))]
fn enclave_signer(_blob: Vec<u8>) -> Result<Box<dyn Signer + Send + Sync>> {
    bail!("this identity holds a Secure Enclave key, which only the Mac that made it can use")
}

/// How long is left before `expires_at`, to sub-second precision, or `None`
/// once that instant has passed.
///
/// Whole-second arithmetic rounds the wait up: a request expiring in 200ms
/// reads as one second left, and a prompt would keep accepting an answer long
/// after the hook stopped listening for one.
pub fn remaining_until(expires_at: i64) -> Option<Duration> {
    let deadline = time::OffsetDateTime::from_unix_timestamp(expires_at).ok()?;
    let remaining = deadline - time::OffsetDateTime::now_utc();
    if remaining.is_positive() {
        Duration::try_from(remaining).ok()
    } else {
        None
    }
}

fn exact_32(value: &str) -> Result<[u8; 32]> {
    decode_base64url(value)
        .context("base64url")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32 bytes"))
}

/// A fresh keychain account name for a box secret. Random, so two identities
/// in different state directories never share an entry.
fn new_secret_ref() -> String {
    let mut bytes = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    encode_base64url(&bytes)
}

/// Sibling of the live identity: `agent.json` → `agent.json.prev`.
fn identity_prev_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map_or_else(
        || std::ffi::OsString::from("agent.json"),
        std::ffi::OsStr::to_os_string,
    );
    name.push(".prev");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

/// Writes the original identity bytes to `agent.json.prev` before a rewrite.
/// Leaves an existing `.prev` untouched so a retry cannot clobber the
/// last-known-good file.
fn persist_identity_prev(path: &Path, original: &[u8]) -> Result<()> {
    let prev = identity_prev_path(path);
    if prev.exists() {
        return Ok(());
    }
    if let Some(parent) = prev.parent() {
        fs::create_dir_all(parent)?;
    }
    let staging = {
        let mut name = prev.file_name().map_or_else(
            || std::ffi::OsString::from("agent.json.prev"),
            std::ffi::OsStr::to_os_string,
        );
        name.push(".tmp");
        prev.with_file_name(name)
    };
    {
        let mut handle = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&staging)
            .with_context(|| format!("stage {}", staging.display()))?;
        handle.write_all(original)?;
        handle
            .sync_all()
            .with_context(|| format!("flush {}", staging.display()))?;
    }
    fs::rename(&staging, &prev).with_context(|| format!("replace {}", prev.display()))?;
    Ok(())
}

/// Writes the identity file with mode 0600. `create_new` refuses to replace
/// an existing file; without it the file is replaced atomically, so a crash
/// leaves either the old file or the new one, never a half-written file.
fn write_identity_file(path: &Path, file: &IdentityFileV1, create_new: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut body = serde_json::to_vec_pretty(&file)?;
    body.push(b'\n');
    if create_new {
        let mut handle = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("create {}", path.display()))?;
        handle.write_all(&body)?;
        return Ok(());
    }
    let staging = path.with_extension("tmp");
    {
        let mut handle = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&staging)
            .with_context(|| format!("stage {}", staging.display()))?;
        handle.write_all(&body)?;
        handle
            .sync_all()
            .with_context(|| format!("flush {}", staging.display()))?;
    }
    fs::rename(&staging, path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::SecretStore as _;
    use oshioki_protocol::{
        DeviceRegistryV1, seal_v1, verify_deny_v1, verify_native_approval_v1,
        verify_native_enrollment_v1, verify_software_native_enrollment_v1,
    };
    use std::os::unix::fs::PermissionsExt as _;

    mod biometric_fixture;
    mod windows_request;

    #[derive(Default)]
    struct RecordingStore {
        entries: std::sync::Mutex<std::collections::HashMap<String, [u8; 32]>>,
    }

    impl RecordingStore {
        fn entry_count(&self) -> usize {
            self.entries.lock().unwrap().len()
        }
    }

    impl secret_store::SecretStore for RecordingStore {
        fn put(&self, account: &str, secret: &[u8; 32]) -> anyhow::Result<()> {
            self.entries
                .lock()
                .unwrap()
                .insert(account.to_owned(), *secret);
            Ok(())
        }

        fn get(&self, account: &str) -> anyhow::Result<Option<[u8; 32]>> {
            Ok(self.entries.lock().unwrap().get(account).copied())
        }

        fn remove(&self, account: &str) -> anyhow::Result<()> {
            self.entries.lock().unwrap().remove(account);
            Ok(())
        }
    }

    fn identity() -> Identity {
        Identity::from_material([0x11; 32], [0x22; 32], [0x33; 32]).unwrap()
    }

    #[test]
    fn browser_relay_loader_rejects_software_before_box_store_access() {
        let path = std::path::PathBuf::from(format!(
            "/tmp/oshioki-browser-relay-loader-{}",
            std::process::id()
        ));
        let file = IdentityFileV1 {
            version: VERSION_V1,
            signing: SigningFileV1::Software {
                key: encode_base64url(&[0x11; 32]),
            },
            box_secret: None,
            box_secret_ref: Some("keychain-entry-that-must-not-be-read".into()),
            api_token_hash: encode_base64url(&[0x33; 32]),
        };
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        let Err(error) = BrowserRelaySigner::load(&path) else {
            panic!("software identity was accepted")
        };
        assert!(error.to_string().contains("Secure Enclave"));
        let _ = fs::remove_file(path);
    }

    /// The real key and the real window checks, for an approval that is over
    /// before it starts. It ends as expired, and never reaches the window or
    /// the fallback sheet.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_approval_that_is_over_expires_without_a_prompt() {
        use oshioki_enclave::SignError;

        let Ok((signer, signing)) = new_enclave_signer() else {
            eprintln!("skipping: this machine has no usable Secure Enclave");
            return;
        };
        let identity = Identity {
            signer,
            signing,
            ..identity()
        };
        let request = request();
        let opened = OpenedRequest {
            raw: serde_json::to_vec(&request).unwrap(),
            request,
            recipients: vec![],
            filter_key: None,
        };
        let stale = identity.begin_prompt();
        let current = identity.begin_prompt();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        for (attempt, expires_at) in [(current, now - 1), (stale, now + 60)] {
            let prompt = MacApproval {
                view: approval_view::ApprovalView::command(&opened.request),
                sheet_reason: "test",
                expires_at,
                attempt,
                on_open_origin: None,
                on_session_ready: None,
            };
            let error = identity.approve_mac(&opened, prompt).unwrap_err();
            assert!(matches!(
                error.downcast_ref::<SignError>(),
                Some(SignError::Expired)
            ));
        }
    }

    fn request() -> RequestV1 {
        RequestV1 {
            version: VERSION_V1,
            request_id: "req-1".into(),
            nonce: encode_base64url(&[9; 16]),
            host: "host.example".into(),
            user: "eric".into(),
            uid: 1000,
            runas_uid: 0,
            execution: None,
            cwd: "/".into(),
            tty: None,
            command: "/bin/true".into(),
            argv: vec!["true".into()],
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

    fn envelope(
        request: &RequestV1,
        devices: &[DevicePublicRecordV1],
    ) -> (RequestEnvelopeV1, Vec<u8>) {
        let raw = request.raw_json().unwrap();
        let sealed = devices
            .iter()
            .map(|device| seal_v1(&raw, device).unwrap())
            .collect();
        (
            RequestEnvelopeV1 {
                version: VERSION_V1,
                request_id: request.request_id.clone(),
                host: request.host.clone(),
                user: request.user.clone(),
                issued_at: request.issued_at,
                expires_at: request.expires_at,
                sealed,
            },
            raw,
        )
    }

    #[test]
    fn enrollment_round_trips_through_the_hook_verifier() {
        let identity = identity();
        let secret = [5; 32];
        let submission = identity
            .enrollment_submission("enroll-1", &secret, "laptop")
            .unwrap();
        let device = verify_software_native_enrollment_v1(&submission, &secret).unwrap();
        assert_eq!(device, identity.device_record("laptop"));
        DeviceRegistryV1 {
            version: VERSION_V1,
            devices: vec![device],
        }
        .validate()
        .unwrap();
        assert!(verify_native_enrollment_v1(&submission, &[6; 32]).is_err());
    }

    /// An in-memory identity with a simulated Secure Enclave label and fresh
    /// software keys. Never persist the identity or enroll its public record.
    ///
    /// The enclave is a Mac facility, so the real backend cannot run in this
    /// test at all. The backend is not what this lane pins: the wire format,
    /// the challenge, and the verifier all work from the enrolled record's
    /// kind and public key, so labelling the record is exactly the part
    /// under test. Nothing here can create such an identity outside tests —
    /// `SigningFileV1::Enclave` only ever comes from a Mac that made the key.
    fn enclave_labelled_identity() -> Identity {
        Identity {
            signer: Box::new(SoftwareSigner(SigningKey::generate())),
            signing: SigningFileV1::Enclave {
                blob: encode_base64url(&[0x44; 32]),
            },
            box_secret: StaticSecret::from(rand::random::<[u8; 32]>()),
            box_secret_ref: None,
            api_token_hash: [0x77; 32],
        }
    }

    fn auth_request() -> oshioki_protocol::AuthRequestV1 {
        oshioki_protocol::AuthRequestV1 {
            message_type: oshioki_protocol::AUTH_REQUEST_TYPE.into(),
            version: oshioki_protocol::AUTH_WIRE_VERSION,
            request_id: "auth-1".into(),
            nonce: encode_base64url(&[9; 16]),
            issued_at: 1_000,
            expires_at: 1_075,
            trusted: oshioki_protocol::TrustedAuthContextV1 {
                host: "host.example".into(),
                service: "sudo".into(),
                pam_user: "root".into(),
                pam_uid: 0,
                invoking_uid: 1000,
                invoking_user: Some("eric".into()),
                tty: Some("/dev/pts/3".into()),
            },
            submitted: oshioki_protocol::SubmittedAuthContextV1 {
                session: None,
                agent_label: None,
                reason: None,
                origin: None,
                invocation: oshioki_protocol::AuthInvocationV1::Truncated {
                    command: None,
                    argv: vec!["apt".into(), "upgrade".into()],
                    cwd: None,
                    omitted_args: Some(2),
                },
            },
        }
    }

    fn auth_envelope(
        request: &oshioki_protocol::AuthRequestV1,
        devices: &[DevicePublicRecordV1],
    ) -> (oshioki_protocol::AuthEnvelopeV1, Vec<u8>) {
        let raw = request.raw_json().unwrap();
        let sealed = devices
            .iter()
            .map(|device| seal_v1(&raw, device).unwrap())
            .collect();
        (
            oshioki_protocol::AuthEnvelopeV1 {
                message_type: oshioki_protocol::AUTH_ENVELOPE_TYPE.into(),
                version: oshioki_protocol::AUTH_WIRE_VERSION,
                request_id: request.request_id.clone(),
                host: request.trusted.host.clone(),
                issued_at: request.issued_at,
                expires_at: request.expires_at,
                sealed,
            },
            raw,
        )
    }

    /// The authentication lane end to end inside the agent: open this
    /// device's sealed body, sign the exact bytes it carried, and have the
    /// host's own verifier accept it against the pinned record.
    #[test]
    fn opens_an_auth_body_and_signs_a_verifiable_authentication() {
        let identity = enclave_labelled_identity();
        let device = identity.device_record("laptop");
        assert_eq!(device.kind, DeviceKindV1::SecureEnclave);
        let request = auth_request();
        let (envelope, raw) = auth_envelope(&request, std::slice::from_ref(&device));
        let opened = identity
            .open_auth_request_at(&envelope, 1_000)
            .unwrap()
            .unwrap();
        assert_eq!(opened.raw, raw);
        assert_eq!(opened.request, request);
        let AuthDecisionV1::AuthenticateNative(approval) =
            identity.authenticate(&opened, "authenticate sudo").unwrap()
        else {
            panic!("expected a native authentication");
        };
        approval.validate_shape().unwrap();
        assert_eq!(approval.version, AUTH_WIRE_VERSION);
        assert_eq!(approval.request_id, request.request_id);
        assert_eq!(approval.device_fingerprint, device.fingerprint);
        oshioki_protocol::verify_native_authentication_v1(&approval, &raw, &device, 1_000).unwrap();
        // The signature is over these bytes and this domain only: neither a
        // different request nor the command lane's challenge satisfies it.
        assert!(
            oshioki_protocol::verify_native_authentication_v1(&approval, b"{}", &device, 1_000)
                .is_err()
        );
        // Domain separation, over identical bytes: a command approval
        // signature can never satisfy this verifier, and vice versa.
        assert_ne!(auth_challenge(&raw), approve_challenge(&raw));
    }

    /// A software key may not answer this lane at all: it refuses before it
    /// opens anything, and refuses again if a caller hands it an already
    /// opened request. Hardware assurance is the whole content of a sudo
    /// authentication, and a key any process can read carries none.
    #[test]
    fn a_software_identity_refuses_to_authenticate() {
        let software = identity();
        let enclave = enclave_labelled_identity();
        let sealed = auth_envelope(
            &auth_request(),
            &[
                software.device_record("laptop"),
                enclave.device_record("mac"),
            ],
        );
        assert!(software.open_auth_request_at(&sealed.0, 1_000).is_err());
        let opened = enclave
            .open_auth_request_at(&sealed.0, 1_000)
            .unwrap()
            .unwrap();
        assert_eq!(opened.raw, sealed.1);
        assert!(software.authenticate(&opened, "authenticate sudo").is_err());
        // The command lane is untouched by the refusal above.
        let (command_envelope, _) = envelope(&request(), &[software.device_record("laptop")]);
        assert!(
            software
                .open_request_at(&command_envelope, 1_000)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn opens_uac_body_approves_and_builds_verified_ecdh_mac_deny() {
        let enclave = enclave_labelled_identity();
        let software = identity();
        let device = enclave.device_record("mac");
        let request = oshioki_protocol::UacRequestV1 {
            version: UAC_WIRE_VERSION,
            request_type: oshioki_protocol::UAC_REQUEST_TYPE.into(),
            request_id: "uac-1".into(),
            nonce: encode_base64url(&[5; 16]),
            trusted: oshioki_protocol::TrustedUacContextV1 {
                host: "workstation-01".into(),
                session_id: 1,
                requesting_user: Some(r"WORKSTATION-01\alex".into()),
                requesting_sid: Some("S-1-5-21-0-0-0-1001".into()),
                target_admin_account: r"WORKSTATION-01\oshioki-admin".into(),
                secure_desktop: true,
            },
            observed: oshioki_protocol::ObservedUacTargetV1::Available(
                oshioki_protocol::UacTargetV1 {
                    request_kind: oshioki_protocol::UacRequestKindV1::Exe {
                        application_name: r"C:\Program Files\Example\setup.exe".into(),
                        command_line: None,
                        dll_param: None,
                    },
                    trust_state: oshioki_protocol::UacTrustStateV1::Trusted,
                    binary: None,
                    msi_package: None,
                    caller_pid: None,
                    caller_chain: vec![],
                    is_shell_or_interpreter: false,
                },
            ),
            issued_at: 1_000,
            expires_at: 1_090,
        };
        let sealed = UacEnvelopeV1::seal(&request, &[&device]).unwrap();
        assert!(
            software
                .open_uac_request_at(&sealed.envelope, 1_000)
                .is_err()
        );

        let opened = enclave
            .open_uac_request_at(&sealed.envelope, 1_000)
            .unwrap()
            .unwrap();
        assert_eq!(opened.raw, sealed.raw_json);
        assert_eq!(opened.request, request);
        assert_eq!(opened.recipients, vec![device.fingerprint.clone()]);

        let UacDecisionV1::ApproveNative(approval) =
            enclave.approve_uac(&opened, "approve UAC").unwrap()
        else {
            panic!("expected native UAC approval");
        };
        oshioki_protocol::verify_native_uac_approval_v1(
            &approval,
            &sealed.raw_json,
            &device,
            1_000,
        )
        .unwrap();

        let UacDecisionV1::Deny(denial) = enclave.build_uac_deny(&opened).unwrap() else {
            panic!("expected ECDH-MAC UAC denial");
        };
        oshioki_protocol::verify_uac_deny_v1(
            &denial,
            &sealed.raw_json,
            &request.request_id,
            &device,
            &sealed.deny_keys[&device.fingerprint],
        )
        .unwrap();

        assert!(software.approve_uac(&opened, "approve UAC").is_err());
        assert!(software.build_uac_deny(&opened).is_err());

        // Cross-language golden vector pinned identically in server/web/test-vectors.cjs.
        let vec_raw =
            br#"{"version":6,"type":"windows_uac_elevation_request","request_id":"uac-vec-1"}"#;
        assert_eq!(
            encode_base64url(&uac_approve_challenge(vec_raw)),
            "ZXVXw0FgvVLT3BV3ERzAA9XbPi7mIcrkN4ypJbHBf0M"
        );
        let vec_deny_key = UacDenyKey::derive_from_shared(&[0x2a; 32]);
        assert_eq!(
            encode_base64url(vec_deny_key.as_bytes()),
            "CTLRUmfXNNAOOCkWwck8D4uHflgwgYiufupAnD4VaVk"
        );
        assert_eq!(
            encode_base64url(&oshioki_protocol::uac_deny_mac(
                &vec_deny_key,
                vec_raw,
                "uac-vec-1",
                "fVtK99-gAtnR6gm_opbLPg",
            )),
            "bWeYl2IeW1DbFZIIHD-r9yarXzbLHvbxk_eOv8CdewA"
        );
    }

    #[test]
    fn opens_own_body_and_signs_a_verifiable_approval() {
        let identity = identity();
        let device = identity.device_record("laptop");
        assert_eq!(device.kind, DeviceKindV1::Software);
        let request = request();
        let (envelope, raw) = envelope(&request, std::slice::from_ref(&device));
        let opened = identity.open_request_at(&envelope, 1_000).unwrap().unwrap();
        assert_eq!(opened.raw, raw);
        assert_eq!(opened.request, request);
        let DecisionV1::ApproveNative(approval) = identity.approve(&opened, "run true").unwrap()
        else {
            panic!("expected native approval");
        };
        verify_native_approval_v1(&approval, &raw, &device).unwrap();
        assert!(verify_native_approval_v1(&approval, b"{}", &device).is_err());
        let DecisionV1::Deny(denial) = identity.deny(&opened, "refuse true").unwrap() else {
            panic!("expected denial");
        };
        denial.validate_shape().unwrap();
        assert_eq!(denial.device_fingerprint, device.fingerprint);
        // The denial authenticates against the pinned record: the hook
        // accepts exactly this, and nothing forged, replayed, or borrowed
        // from another device.
        verify_deny_v1(&denial, &device).unwrap();
        let mut forged = denial.clone();
        forged.signature = Some(encode_base64url(&[9; 64]));
        assert!(verify_deny_v1(&forged, &device).is_err());
        let mut crossed = denial.clone();
        crossed.device_fingerprint = encode_base64url(&[7; 16]);
        assert!(verify_deny_v1(&crossed, &device).is_err());
        let mut replayed = denial.clone();
        replayed.request_id = "req-2".into();
        assert!(verify_deny_v1(&replayed, &device).is_err());
        let mut unsigned = denial.clone();
        unsigned.signature = None;
        assert!(verify_deny_v1(&unsigned, &device).is_err());
    }

    #[test]
    fn native_approval_binds_the_execution_context_in_a_v1_envelope() {
        use oshioki_protocol::v1::{EXECUTION_VERSION, ExecutionContext};

        let identity = identity();
        let device = identity.device_record("laptop");
        let mut request = request();
        request.version = EXECUTION_VERSION;
        request.execution = Some(ExecutionContext {
            runas_gid: Some(20),
            ..ExecutionContext::default()
        });
        let (envelope, raw) = envelope(&request, std::slice::from_ref(&device));
        let opened = identity.open_request_at(&envelope, 1_000).unwrap().unwrap();
        assert_eq!(opened.request, request);
        let DecisionV1::ApproveNative(approval) = identity.approve(&opened, "run true").unwrap()
        else {
            panic!("expected native approval");
        };
        verify_native_approval_v1(&approval, &raw, &device).unwrap();
        request.execution.as_mut().unwrap().runas_gid = Some(21);
        assert!(
            verify_native_approval_v1(&approval, &request.raw_json().unwrap(), &device).is_err()
        );
    }

    #[test]
    fn receiver_rejects_requests_outside_time_bounds_before_prompting() {
        let identity = identity();
        let device = identity.device_record("laptop");
        let now = 1_000;
        for (issued_at, expires_at) in [
            (
                now + oshioki_protocol::MAX_REQUEST_ISSUANCE_SKEW_SECS + 1,
                now + oshioki_protocol::MAX_REQUEST_ISSUANCE_SKEW_SECS + 91,
            ),
            (
                now - oshioki_protocol::MAX_REQUEST_ISSUANCE_SKEW_SECS - 1,
                now + 1,
            ),
            (now, now + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS + 1),
        ] {
            let mut request = request();
            request.issued_at = issued_at;
            request.expires_at = expires_at;
            let (envelope, _) = envelope(&request, std::slice::from_ref(&device));
            assert!(identity.open_request_at(&envelope, now).is_err());
        }
    }

    #[test]
    fn receiver_checks_envelope_and_opened_issued_at_consistency() {
        let identity = identity();
        let device = identity.device_record("laptop");
        let request = request();
        let (mut envelope, _) = envelope(&request, std::slice::from_ref(&device));
        envelope.issued_at += 1;
        assert!(identity.open_request_at(&envelope, 1_000).is_err());
    }

    #[test]
    fn ignores_envelopes_for_other_devices() {
        let other = Identity::from_material([0x44; 32], [0x55; 32], [0x66; 32]).unwrap();
        let (envelope, _) = envelope(&request(), &[other.device_record("other")]);
        assert!(
            identity()
                .open_request_at(&envelope, 1_000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_an_envelope_that_disagrees_with_its_body() {
        let identity = identity();
        let (mut envelope, _) = envelope(&request(), &[identity.device_record("laptop")]);
        envelope.user = "mallory".into();
        assert!(identity.open_request_at(&envelope, 1_000).is_err());
    }

    #[test]
    fn parses_enrollment_urls() {
        let secret = encode_base64url(&[7; 32]);
        let (id, parsed) =
            parse_enrollment_url(&format!("https://sudo.example/enroll/abc-123#{secret}")).unwrap();
        assert_eq!(id, "abc-123");
        assert_eq!(parsed, [7; 32]);
        assert!(parse_enrollment_url("https://sudo.example/enroll/abc-123").is_err());
        assert!(parse_enrollment_url("https://sudo.example/x/abc#AAAA").is_err());
    }

    #[test]
    fn identity_file_round_trips_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!("oshioki-agent-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        let store = secret_store::MemoryStore::new();
        let generated = Identity::generate_to_with(&path, SignerKind::Software, &store).unwrap();
        let loaded = Identity::load_with(&path, &store).unwrap();
        assert_eq!(generated.fingerprint(), loaded.fingerprint());
        assert_eq!(loaded.signer_kind(), SignerKind::Software);
        assert!(Identity::generate_to_with(&path, SignerKind::Software, &store).is_err());
        // The file keeps a reference, never the secret itself.
        let stored: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(stored.get("box_secret").is_none());
        assert!(stored["box_secret_ref"].is_string());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Secret storage happens before the identity file is created. A failed
    /// create must roll the new secret back, or every failed pairing leaks a
    /// keychain entry that no file can ever reference.
    #[test]
    fn identity_file_failure_rolls_back_the_new_secret() {
        let dir = std::env::temp_dir().join(format!("oshioki-rollback-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // `create_new` fails after the store has accepted the secret, while
        // preserving the pre-existing file.
        fs::write(&path, b"existing identity").unwrap();
        let store = RecordingStore::default();
        let Err(error) = Identity::generate_to_with(&path, SignerKind::Software, &store) else {
            panic!("identity generation unexpectedly replaced the existing file");
        };
        assert!(
            error
                .to_string()
                .contains("stored box secret was rolled back"),
            "{error:#}"
        );
        assert_eq!(store.entry_count(), 0);
        assert_eq!(fs::read(&path).unwrap(), b"existing identity");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The signing key is a tagged field, so the file says which backend holds
    /// it. A file that only carried bytes could not describe an enclave key.
    #[test]
    fn the_identity_file_names_its_signing_backend() {
        let dir = std::env::temp_dir().join(format!("oshioki-tagged-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        let store = secret_store::MemoryStore::new();
        Identity::generate_to_with(&path, SignerKind::Software, &store).unwrap();
        let stored: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored["signing"]["kind"], "software");
        assert!(stored["signing"]["key"].is_string());
        assert!(stored.get("signing_key").is_none());

        // An enclave record loads only on the Mac that made the blob. Anywhere
        // else the agent has to say so rather than start with no signer.
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "version": VERSION_V1,
                "signing": {"kind": "enclave", "blob": encode_base64url(&[9_u8; 32])},
                "box_secret_ref": stored["box_secret_ref"],
                "api_token_hash": stored["api_token_hash"],
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(Identity::load_with(&path, &store).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A legacy file carrying its box secret inline migrates on load: the
    /// secret moves into the store, the file is rewritten without it, and the
    /// device keeps its fingerprint.
    #[test]
    fn a_legacy_file_migrates_its_secret_into_the_store() {
        let dir = std::env::temp_dir().join(format!("oshioki-migrate-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let secret = encode_base64url(&[0x55; 32]);
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "version": VERSION_V1,
                "signing": {"kind": "software", "key": encode_base64url(&[0x54; 32])},
                "box_secret": secret,
                "api_token_hash": encode_base64url(&[0x56; 32]),
            }))
            .unwrap(),
        )
        .unwrap();
        let store = secret_store::MemoryStore::new();
        let before = Identity::load_with(&path, &store).unwrap();
        let stripped: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(stripped.get("box_secret").is_none());
        let reference = stripped["box_secret_ref"].as_str().unwrap();
        assert_eq!(store.get(reference).unwrap(), Some([0x55; 32]));
        // The second load serves the secret from the store, same device.
        let after = Identity::load_with(&path, &store).unwrap();
        assert_eq!(before.fingerprint(), after.fingerprint());
        assert_eq!(after.secret_ref(), Some(reference));
        let prev = dir.join("agent.json.prev");
        assert_eq!(
            fs::metadata(&prev).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let prev_file: serde_json::Value =
            serde_json::from_slice(&fs::read(&prev).unwrap()).unwrap();
        assert_eq!(prev_file["box_secret"], secret);
        assert!(prev_file.get("box_secret_ref").is_none());
        #[cfg(not(target_os = "macos"))]
        {
            let restored = Identity::load_embedded(&prev).unwrap();
            assert_eq!(restored.fingerprint(), before.fingerprint());
        }
        fs::copy(&prev, &path).unwrap();
        let restored_store = secret_store::MemoryStore::new();
        let restored = Identity::load_with(&path, &restored_store).unwrap();
        assert_eq!(restored.fingerprint(), before.fingerprint());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Copying `agent.json.prev` back over the live file is the documented
    /// restore: a fresh store loads the embedded secret and keeps the
    /// fingerprint, which is what a rolled-back agent needs.
    #[test]
    fn restoring_agent_json_prev_recovers_the_legacy_identity() {
        let dir = std::env::temp_dir().join(format!("oshioki-restore-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "version": VERSION_V1,
                "signing": {"kind": "software", "key": encode_base64url(&[0x54; 32])},
                "box_secret": encode_base64url(&[0x55; 32]),
                "api_token_hash": encode_base64url(&[0x56; 32]),
            }))
            .unwrap(),
        )
        .unwrap();
        let store = secret_store::MemoryStore::new();
        let migrated = Identity::load_with(&path, &store).unwrap();
        fs::copy(dir.join("agent.json.prev"), &path).unwrap();
        let restored = Identity::load_with(&path, &secret_store::MemoryStore::new()).unwrap();
        assert_eq!(restored.fingerprint(), migrated.fingerprint());
        let live: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(
            live.get("box_secret").is_some() || live.get("box_secret_ref").is_some(),
            "{live}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A file with both forms, or with neither, is corrupt rather than a
    /// guess about which secret to use.
    #[test]
    fn an_ambiguous_or_empty_secret_form_is_refused() {
        let dir = std::env::temp_dir().join(format!("oshioki-ambiguous-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = secret_store::MemoryStore::new();
        for (name, file) in [
            (
                "both",
                serde_json::json!({
                    "version": VERSION_V1,
                    "signing": {"kind": "software", "key": encode_base64url(&[0x54; 32])},
                    "box_secret": encode_base64url(&[0x55; 32]),
                    "box_secret_ref": "ref",
                    "api_token_hash": encode_base64url(&[0x56; 32]),
                }),
            ),
            (
                "neither",
                serde_json::json!({
                    "version": VERSION_V1,
                    "signing": {"kind": "software", "key": encode_base64url(&[0x54; 32])},
                    "api_token_hash": encode_base64url(&[0x56; 32]),
                }),
            ),
        ] {
            fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
            assert!(Identity::load_with(&path, &store).is_err(), "{name}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A reference whose entry is gone names re-pairing, so the operator
    /// knows the fix instead of seeing a keychain error.
    #[test]
    fn a_missing_store_entry_names_repairing() {
        let dir = std::env::temp_dir().join(format!("oshioki-gone-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "version": VERSION_V1,
                "signing": {"kind": "software", "key": encode_base64url(&[0x54; 32])},
                "box_secret_ref": "no-such-entry",
                "api_token_hash": encode_base64url(&[0x56; 32]),
            }))
            .unwrap(),
        )
        .unwrap();
        let store = secret_store::MemoryStore::new();
        let Err(error) = Identity::load_with(&path, &store) else {
            panic!("a missing store entry loaded");
        };
        let detail = format!("{error:#}");
        assert!(detail.contains("--force"), "{detail}");
        assert!(detail.contains("agent.json.prev"), "{detail}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A Secure Enclave key cannot be conjured on a machine without one.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_enclave_key_is_refused_off_macos() {
        let dir = std::env::temp_dir().join(format!("oshioki-noenclave-{}", std::process::id()));
        let path = dir.join("agent.json");
        let _ = fs::remove_dir_all(&dir);
        let store = secret_store::MemoryStore::new();
        let Err(error) = Identity::generate_to_with(&path, SignerKind::Enclave, &store) else {
            panic!("this machine has no Secure Enclave");
        };
        assert!(error.to_string().contains("macOS"));
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_manifest_detects_tampering_rollback_and_full_deletion() {
        let dir = std::env::temp_dir().join(format!(
            "oshioki-settings-sig-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let identity = Identity::from_material([0x21; 32], [0x22; 32], [0x23; 32]).unwrap();
        let other = Identity::from_material([0x31; 32], [0x32; 32], [0x33; 32]).unwrap();

        // Unconfigured directory with no files, no signature, and floor 0.
        assert_eq!(
            identity.verify_settings_manifest(&dir, 0),
            SettingsTrust::Unconfigured
        );

        // Save and sign gen 1 (policy Off) and capture snapshot to test rollback later.
        let mut cfg_off = safety_filter::SafetyFilterConfig::default();
        cfg_off.filter.default_policy = safety_filter::FilterPolicy::Off;
        let bytes_off = cfg_off.to_pretty_bytes().unwrap();
        let gen1 = identity
            .save_signed_settings(&dir, Some(&bytes_off), None, 0)
            .unwrap();
        assert_eq!(gen1, 1);
        let sig_gen1 = fs::read(dir.join(SETTINGS_SIG_FILE_NAME)).unwrap();
        assert_eq!(
            identity.verify_settings_manifest(&dir, gen1),
            SettingsTrust::Verified
        );

        // Another device key cannot verify the signature.
        assert_eq!(
            other.verify_settings_manifest(&dir, 0),
            SettingsTrust::Untrusted
        );

        // Upgrade to gen 2 (AutoDeny).
        let mut cfg_deny = cfg_off.clone();
        cfg_deny.filter.default_policy = safety_filter::FilterPolicy::AutoDeny;
        let bytes_deny = cfg_deny.to_pretty_bytes().unwrap();
        let gen2 = identity
            .save_signed_settings(&dir, Some(&bytes_deny), None, gen1)
            .unwrap();
        assert_eq!(gen2, 2);
        match identity.load_verified_settings(&dir, gen2) {
            LoadedSettings::Verified(loaded) => {
                assert_eq!(loaded.generation, 2);
                assert_eq!(loaded.filter_bytes.as_deref(), Some(bytes_deny.as_slice()));
            }
            other_state => panic!("expected Verified gen 2, got {other_state:?}"),
        }

        // Rolling back to the previously signed gen 1 snapshot is caught by floor gen2!
        fs::write(safety_filter::SafetyFilterConfig::path(&dir), &bytes_off).unwrap();
        fs::write(dir.join(SETTINGS_SIG_FILE_NAME), &sig_gen1).unwrap();
        assert_eq!(
            identity.verify_settings_manifest(&dir, gen2),
            SettingsTrust::Untrusted
        );

        // Deleting ALL files (configs + signature) is caught whenever floor > 0!
        let _ = fs::remove_file(safety_filter::SafetyFilterConfig::path(&dir));
        let _ = fs::remove_file(openers::OpenersConfig::path(&dir));
        let _ = fs::remove_file(dir.join(SETTINGS_SIG_FILE_NAME));
        assert_eq!(
            identity.verify_settings_manifest(&dir, gen2),
            SettingsTrust::Untrusted
        );

        // A forged u64::MAX - 1 signature file must not poison/saturate the
        // generation counter on the next legitimate Save (B2).
        fs::write(
            dir.join(SETTINGS_SIG_FILE_NAME),
            format!(
                "{{\"version\":1,\"generation\":{},\"signature\":\"AAAA\"}}\n",
                u64::MAX - 1
            ),
        )
        .unwrap();
        assert_eq!(
            identity.verify_settings_manifest(&dir, gen2),
            SettingsTrust::Untrusted
        );
        let gen3 = identity
            .save_signed_settings(&dir, Some(&bytes_deny), None, gen2)
            .unwrap();
        assert_eq!(gen3, gen2 + 1);
        assert!(
            identity
                .save_signed_settings(&dir, Some(&bytes_deny), None, u64::MAX)
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
