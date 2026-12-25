//! The Secure Enclave key that protects the Ledger's history secret.
//!
//! It is a different key from [`crate::EnclaveSigner`]'s, and it only ever
//! decrypts. Encrypting uses its public half and asks nothing of the user.
//!
//! An `LAContext` stays authenticated after a touch, and a context that opened
//! history could then satisfy the signing key without another one. So every
//! decryption makes its own context, hands it to nobody, and invalidates it
//! before returning, on every path.

#![allow(unsafe_code)]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Result, anyhow, ensure};
use core_foundation::error::CFError;
use objc2::rc::Retained;
use objc2_local_authentication::LAContext;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};
use security_framework_sys::access_control::{
    kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
};

use crate::mac::{key_blob, key_from_blob, public_key_sec1};

/// Cosmetic, like the approval key's label. The key is never in a keychain.
const LABEL: &str = "oshioki ledger history key";
const ALGORITHM: Algorithm = Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM;
/// Reattaching needs a reason even where no sheet can appear.
const NO_PROMPT_REASON: &str = "open the Oshioki Ledger";

const LA_ERROR_DOMAIN: &str = "com.apple.LocalAuthentication";
const TOKEN_ERROR_DOMAIN: &str = "CryptoTokenKit";
const ERR_SEC_USER_CANCELED: isize = -128;
// `LAError` codes.
const LA_USER_CANCEL: isize = -2;
const LA_SYSTEM_CANCEL: isize = -4;
const LA_APP_CANCEL: isize = -9;
const LA_INVALID_CONTEXT: isize = -10;
const LA_NOT_INTERACTIVE: isize = -1004;
// `TKError` codes. An invalidated context gives either the first of these or
// `LA_INVALID_CONTEXT`, depending on where the framework notices it.
const TOKEN_COMMUNICATION_ERROR: isize = -2;
const TOKEN_CANCELLED_BY_USER: isize = -4;

/// Why a decryption did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryKeyError {
    /// The sheet was dismissed, by the user, the system or a canceller.
    Cancelled,
    /// A sheet was needed and [`Interaction::NotAllowed`] forbade it.
    NotInteractive,
    /// Refused or failed with this code, for a reason that can pass. The key
    /// may still work.
    Denied(isize),
    /// The key cannot be used, with the framework's code where there is one.
    /// Changing the enrolled fingerprints does this for good.
    Unusable(Option<isize>),
}

/// Whether a decryption may show a Touch ID sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interaction {
    Allowed,
    /// Fail where a sheet would appear.
    NotAllowed,
}

/// A P-256 key in this Mac's Secure Enclave that decrypts after Touch ID.
pub struct HistoryKey {
    blob: Vec<u8>,
    public_key_sec1: Vec<u8>,
}

impl HistoryKey {
    /// Creates a key. No sheet appears, and nothing is put in a keychain.
    pub fn create() -> Result<Self> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
            kSecAccessControlBiometryCurrentSet | kSecAccessControlPrivateKeyUsage,
        )
        .map_err(|error| anyhow!("SecAccessControlCreateWithFlags failed: {error}"))?;
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave)
            .set_label(LABEL)
            .set_access_control(access);
        let key = SecKey::new(&options)
            .map_err(|error| anyhow!("SecKeyCreateRandomKey failed: {error}"))?;
        // Reattaching here proves the blob works before anything depends on it.
        Self::reattach(key_blob(&key)?, public_key_sec1(&key)?)
    }

    /// Reattaches a stored key. No sheet appears. Fails unless the blob still
    /// yields the stored public key, because a blob the system ignored would
    /// come back as a new key without any access control.
    pub fn reattach(blob: Vec<u8>, public_key_sec1: Vec<u8>) -> Result<Self> {
        let key = Self {
            blob,
            public_key_sec1,
        };
        key.attach(NO_PROMPT_REASON, Interaction::NotAllowed, None)?;
        Ok(key)
    }

    /// The blob to store. Only this Mac's enclave can use it.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// The 65-byte SEC1 uncompressed public point.
    pub fn public_key_sec1(&self) -> &[u8] {
        &self.public_key_sec1
    }

    /// Encrypts to the public half, without a touch.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let attached = self.attach(NO_PROMPT_REASON, Interaction::NotAllowed, None)?;
        attached
            .key
            .public_key()
            .ok_or_else(|| anyhow!("SecKeyCopyPublicKey returned no public key"))?
            .encrypt_data(ALGORITHM, plaintext)
            .map_err(|error| anyhow!("SecKeyCreateEncryptedData failed: {error}"))
    }

    /// Decrypts after Touch ID. This blocks for the whole interaction.
    ///
    /// The framework keeps its own copy of the plaintext until it frees it,
    /// which this cannot wipe.
    pub fn decrypt(
        &self,
        ciphertext: &[u8],
        reason: &str,
        interaction: Interaction,
        canceller: &HistoryCanceller,
    ) -> Result<Vec<u8>, HistoryKeyError> {
        let attached = self
            .attach(reason, interaction, Some(canceller))
            .map_err(|_| HistoryKeyError::Unusable(None))?;
        let opened = attached
            .key
            .decrypt_data(ALGORITHM, ciphertext)
            .map_err(|error| classify(&error));
        // Dropping invalidates the context. Spelled out because the order is
        // the point: no authenticated context outlives this call.
        drop(attached);
        // The error for a cancelled attempt does not always say so, and calling
        // a good key unusable would invite the user to delete their history.
        match opened {
            Err(_) if canceller.lock().cancelled => Err(HistoryKeyError::Cancelled),
            opened => opened,
        }
    }

    fn attach(
        &self,
        reason: &str,
        interaction: Interaction,
        canceller: Option<&HistoryCanceller>,
    ) -> Result<Attached> {
        let (key, context) = key_from_blob(&self.blob, reason)?;
        let attached = Attached {
            key,
            context: OwnedContext::new(context, interaction, canceller),
        };
        ensure!(
            public_key_sec1(&attached.key)? == self.public_key_sec1,
            "the reconstructed enclave key is not the stored history key"
        );
        Ok(attached)
    }
}

/// A usable key and the one context it can prompt through.
struct Attached {
    key: SecKey,
    #[allow(dead_code)] // Held for its `Drop`.
    context: OwnedContext,
}

/// An `LAContext` that is invalidated when dropped.
struct OwnedContext {
    context: Retained<LAContext>,
    canceller: Option<HistoryCanceller>,
}

impl OwnedContext {
    fn new(
        context: Retained<LAContext>,
        interaction: Interaction,
        canceller: Option<&HistoryCanceller>,
    ) -> Self {
        if interaction == Interaction::NotAllowed {
            // SAFETY: a plain property setter on a context this call owns.
            unsafe { context.setInteractionNotAllowed(true) };
        }
        if let Some(canceller) = canceller {
            canceller.arm(Retained::clone(&context));
        }
        Self {
            context,
            canceller: canceller.cloned(),
        }
    }
}

impl Drop for OwnedContext {
    fn drop(&mut self) {
        if let Some(canceller) = &self.canceller {
            canceller.lock().context = None;
        }
        // SAFETY: the context is still retained here.
        unsafe { self.context.invalidate() };
    }
}

/// Dismisses the sheet of one decryption. Make a new one for each: cancelling
/// is permanent, so it can never reach a later sheet. It has nothing to do
/// with the canceller of the approval key.
#[derive(Clone, Default)]
pub struct HistoryCanceller(Arc<Mutex<CancelState>>);

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    context: Option<ContextHandle>,
}

struct ContextHandle(Retained<LAContext>);

// SAFETY: as in `mac.rs`, `LAContext` has no thread affinity, the only message
// sent from another thread is `invalidate`, which Apple documents for stopping
// an evaluation in flight, and a mutex guards the handle.
unsafe impl Send for ContextHandle {}

impl HistoryCanceller {
    /// Dismisses the sheet now, or as soon as it would appear.
    pub fn cancel(&self) {
        let mut state = self.lock();
        state.cancelled = true;
        if let Some(handle) = &state.context {
            // SAFETY: the handle owns a live retained context.
            unsafe { handle.0.invalidate() };
        }
    }

    fn arm(&self, context: Retained<LAContext>) {
        let mut state = self.lock();
        if state.cancelled {
            // SAFETY: the context is retained by this binding.
            unsafe { context.invalidate() };
        }
        state.context = Some(ContextHandle(context));
    }

    fn lock(&self) -> MutexGuard<'_, CancelState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Sorts a decryption error. What is not known to pass on its own means the
/// key did not work.
fn classify(error: &CFError) -> HistoryKeyError {
    let (domain, code) = (error.domain(), error.code());
    if domain == LA_ERROR_DOMAIN {
        return match code {
            LA_USER_CANCEL | LA_SYSTEM_CANCEL | LA_APP_CANCEL | LA_INVALID_CONTEXT => {
                HistoryKeyError::Cancelled
            }
            LA_NOT_INTERACTIVE => HistoryKeyError::NotInteractive,
            code => HistoryKeyError::Denied(code),
        };
    }
    if domain == TOKEN_ERROR_DOMAIN {
        return match code {
            TOKEN_CANCELLED_BY_USER => HistoryKeyError::Cancelled,
            TOKEN_COMMUNICATION_ERROR => HistoryKeyError::Denied(code),
            code => HistoryKeyError::Unusable(Some(code)),
        };
    }
    if code == ERR_SEC_USER_CANCELED {
        return HistoryKeyError::Cancelled;
    }
    HistoryKeyError::Unusable(Some(code))
}

#[cfg(test)]
mod tests {
    use super::{
        ALGORITHM, HistoryCanceller, HistoryKey, HistoryKeyError, Interaction, NO_PROMPT_REASON,
        TOKEN_COMMUNICATION_ERROR, classify,
    };

    /// A new key, or `None` where there is no enclave to make one in. No test
    /// here can raise a sheet: each forbids interaction.
    fn key() -> Option<HistoryKey> {
        let key = HistoryKey::create();
        if let Err(error) = &key {
            eprintln!("skipping: this machine has no usable Secure Enclave: {error}");
        }
        key.ok()
    }

    #[test]
    fn encrypting_needs_no_touch_and_decrypting_does() {
        let Some(key) = key() else { return };
        let wrapped = key.encrypt(&[7; 32]).unwrap();
        assert!(!wrapped.windows(32).any(|window| window == [7; 32]));
        let again =
            HistoryKey::reattach(key.blob().to_vec(), key.public_key_sec1().to_vec()).unwrap();
        for key in [&key, &again] {
            assert_eq!(
                key.decrypt(
                    &wrapped,
                    "test",
                    Interaction::NotAllowed,
                    &HistoryCanceller::default()
                ),
                Err(HistoryKeyError::NotInteractive)
            );
        }
    }

    #[test]
    fn a_blob_must_yield_the_stored_public_key() {
        let (Some(key), Some(other)) = (key(), key()) else {
            return;
        };
        assert!(
            HistoryKey::reattach(key.blob().to_vec(), other.public_key_sec1().to_vec()).is_err()
        );
        assert!(HistoryKey::reattach(vec![0; 569], key.public_key_sec1().to_vec()).is_err());
    }

    #[test]
    fn a_cancelled_attempt_never_starts() {
        let Some(key) = key() else { return };
        let wrapped = key.encrypt(&[7; 32]).unwrap();
        let canceller = HistoryCanceller::default();
        canceller.cancel();
        assert_eq!(
            key.decrypt(&wrapped, "test", Interaction::NotAllowed, &canceller),
            Err(HistoryKeyError::Cancelled)
        );
        assert!(canceller.lock().context.is_none());
    }

    /// Dropping the attachment must kill its context, not just release it: the
    /// framework may still hold a reference through the key.
    #[test]
    fn a_dropped_context_is_invalid_even_where_the_key_survives() {
        let Some(key) = key() else { return };
        let wrapped = key.encrypt(&[7; 32]).unwrap();
        let attached = key
            .attach(NO_PROMPT_REASON, Interaction::NotAllowed, None)
            .unwrap();
        let survivor = attached.key.clone();
        let before = survivor.decrypt_data(ALGORITHM, &wrapped).unwrap_err();
        assert_eq!(classify(&before), HistoryKeyError::NotInteractive);
        drop(attached);
        let after = survivor.decrypt_data(ALGORITHM, &wrapped).unwrap_err();
        assert!(
            matches!(
                classify(&after),
                HistoryKeyError::Cancelled | HistoryKeyError::Denied(TOKEN_COMMUNICATION_ERROR)
            ),
            "{after:?}"
        );
    }
}
