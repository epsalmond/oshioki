//! Protection of the history secret by a device key that needs Touch ID.
//!
//! The device key is made for the Ledger alone. The approval signing key is
//! never used here, and a context that unlocked history is invalidated before
//! the call that used it returns, so it cannot go on to authorize a signature.

use std::sync::{Arc, Mutex, PoisonError};

use oshioki_protocol::{decode_base64url, encode_base64url};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{crypto::HistorySecret, fault::Fault};
#[cfg(any(target_os = "macos", test))]
use crate::ledger_gate::Sheet;

const KEY_FILE_VERSION: u8 = 1;

/// Why the Ledger did not unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockError {
    /// The sheet was dismissed or [`UnlockCanceller::cancel`] was called.
    Cancelled,
    /// Touch ID was needed and this caller may not ask for it.
    NotInteractive,
    /// Touch ID refused or is unavailable for now. Trying again may work.
    Denied,
    /// The framework reported a failed biometric match.
    TouchFailed,
    /// The history key is known to be gone or changed, so existing receipts
    /// cannot be read. Offer [`super::Ledger::reset`]. No other error is a
    /// reason to.
    Unusable,
    /// The key failed in a way this version does not know, so it may still
    /// work. Show the code, offer another try, and never a reset.
    Unknown {
        /// The framework's error domain, or a word where there is none.
        domain: &'static str,
        code: isize,
    },
    /// The Ledger's own files or directory failed.
    Fault(Fault),
}

impl From<Fault> for UnlockError {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::KeyUnusable => Self::Unusable,
            fault => Self::Fault(fault),
        }
    }
}

/// Stops one unlock attempt. Make a new one for each attempt: cancelling is
/// permanent, so a late cancellation cannot reach a later attempt.
#[derive(Clone, Default)]
pub struct UnlockCanceller {
    requested: Arc<std::sync::atomic::AtomicBool>,
    state: Arc<Mutex<CancelState>>,
    #[cfg(target_os = "macos")]
    window: bool,
}

#[derive(Default)]
struct CancelState {
    dismiss: Option<Dismiss>,
    #[cfg(any(target_os = "macos", test))]
    outcome: Option<(Sheet, bool)>,
    #[cfg(any(target_os = "macos", test))]
    embedded_terminal: bool,
}

type Dismiss = Box<dyn FnOnce() + Send>;

impl UnlockCanceller {
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn for_window(window: bool) -> Self {
        #[cfg(not(target_os = "macos"))]
        let _ = window;
        Self {
            #[cfg(target_os = "macos")]
            window,
            ..Self::default()
        }
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn prompt_outcome(&self, touched: bool) -> (Sheet, bool) {
        // Backends that simulate the whole key call keep the original contract.
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .outcome
            .unwrap_or((
                if touched {
                    Sheet::Touched
                } else {
                    Sheet::Ended
                },
                true,
            ))
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn embedded_terminal(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .embedded_terminal
    }

    pub(crate) fn request_cancellation(&self) {
        self.requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn cancel(&self) {
        self.request_cancellation();
        let dismiss = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dismiss
            .take();
        if let Some(dismiss) = dismiss {
            dismiss();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.requested.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn on_cancel(&self, dismiss: impl FnOnce() + Send + 'static) {
        let mut callback = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is_cancelled() {
            drop(callback);
            dismiss();
        } else {
            callback.dismiss = Some(Box::new(dismiss));
        }
    }
}

/// The history secret as a device key protects it. Nothing here is secret.
#[derive(Clone, PartialEq, Eq)]
pub struct ProtectedSecret {
    /// The device key, in a form only this device can use.
    pub blob: Vec<u8>,
    /// The device key's public half, checked on every use.
    pub public_key: Vec<u8>,
    /// The history secret, encrypted to the device key.
    pub wrapped: Vec<u8>,
}

/// The device key behind the Ledger. Tests replace it, so none needs a touch.
pub trait HistoryKeyBackend: Send + Sync + 'static {
    /// Makes a device key and encrypts `secret` to it, asking nothing of the
    /// user.
    fn protect(&self, secret: &[u8; 32]) -> Result<ProtectedSecret, Fault>;

    /// Decrypts the secret after Touch ID. Blocks for the whole interaction.
    fn open(
        &self,
        protected: &ProtectedSecret,
        reason: &str,
        canceller: &UnlockCanceller,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError>;
}

/// The backend for a device without a Secure Enclave. A software key would
/// put the secret next to the receipts, so there is no substitute.
pub struct Unsupported;

impl HistoryKeyBackend for Unsupported {
    fn protect(&self, _secret: &[u8; 32]) -> Result<ProtectedSecret, Fault> {
        Err(Fault::KeyUnsupported)
    }

    fn open(
        &self,
        _protected: &ProtectedSecret,
        _reason: &str,
        _canceller: &UnlockCanceller,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        Err(UnlockError::Fault(Fault::KeyUnsupported))
    }
}

/// The history key in this Mac's Secure Enclave.
#[cfg(target_os = "macos")]
pub struct EnclaveBackend {
    interaction: oshioki_enclave::Interaction,
}

#[cfg(target_os = "macos")]
impl EnclaveBackend {
    /// The backend the agent uses for interactive history unlocks.
    pub fn new() -> Self {
        Self {
            interaction: oshioki_enclave::Interaction::Allowed,
        }
    }

    /// A backend that fails where a sheet would appear.
    pub fn without_interaction() -> Self {
        Self {
            interaction: oshioki_enclave::Interaction::NotAllowed,
        }
    }
}

#[cfg(target_os = "macos")]
impl Default for EnclaveBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl From<oshioki_enclave::HistoryKeyError> for UnlockError {
    fn from(error: oshioki_enclave::HistoryKeyError) -> Self {
        use oshioki_enclave::HistoryKeyError;

        match error {
            HistoryKeyError::Cancelled => Self::Cancelled,
            HistoryKeyError::NotInteractive => Self::NotInteractive,
            HistoryKeyError::Denied(_) => Self::Denied,
            HistoryKeyError::TouchFailed => Self::TouchFailed,
            HistoryKeyError::Unusable => Self::Unusable,
            HistoryKeyError::Unknown { domain, code } => Self::Unknown { domain, code },
        }
    }
}

#[cfg(target_os = "macos")]
impl HistoryKeyBackend for EnclaveBackend {
    fn protect(&self, secret: &[u8; 32]) -> Result<ProtectedSecret, Fault> {
        let key = oshioki_enclave::HistoryKey::create().map_err(|_| Fault::KeyCreate)?;
        let wrapped = key.encrypt(secret).map_err(|_| Fault::KeyCreate)?;
        Ok(ProtectedSecret {
            blob: key.blob().to_vec(),
            public_key: key.public_key_sec1().to_vec(),
            wrapped,
        })
    }

    fn open(
        &self,
        protected: &ProtectedSecret,
        reason: &str,
        canceller: &UnlockCanceller,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        use oshioki_enclave::HistoryTouch;

        canceller
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .outcome = Some((Sheet::NotShown, false));
        let key = oshioki_enclave::HistoryKey::reattach(
            protected.blob.clone(),
            protected.public_key.clone(),
        )?;
        let prompt = oshioki_enclave::HistoryCanceller::for_window(canceller.window);
        canceller
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .embedded_terminal = !canceller.window
            && self.interaction == oshioki_enclave::Interaction::Allowed
            && prompt.embedded();
        canceller.on_cancel({
            let prompt = prompt.clone();
            move || prompt.cancel()
        });
        let result = key.decrypt(&protected.wrapped, reason, self.interaction, &prompt);
        let (touch, system_sheet) = prompt.outcome();
        let sheet = match touch {
            HistoryTouch::NotShown => Sheet::NotShown,
            HistoryTouch::Ended => Sheet::Ended,
            HistoryTouch::Touched => Sheet::Touched,
        };
        canceller
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .outcome = Some((sheet, system_sheet));
        result.map(Zeroizing::new).map_err(UnlockError::from)
    }
}

/// The backend this build uses.
pub(super) fn platform_backend() -> Arc<dyn HistoryKeyBackend> {
    #[cfg(target_os = "macos")]
    return Arc::new(EnclaveBackend::new());
    #[cfg(not(target_os = "macos"))]
    return Arc::new(Unsupported);
}

/// The history keypair as stored: the public half that records are sealed to,
/// and the protected secret half.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct HistoryKeypair {
    pub(super) public: [u8; 32],
    pub(super) protected: ProtectedSecret,
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    version: u8,
    history_public_key: String,
    device_key_blob: String,
    device_public_key: String,
    wrapped_secret: String,
}

impl HistoryKeypair {
    pub(super) fn create(backend: &dyn HistoryKeyBackend) -> Result<Self, Fault> {
        let secret = HistorySecret::generate()?;
        Ok(Self {
            public: secret.public(),
            protected: backend.protect(secret.bytes())?,
        })
    }

    /// Opens the secret half and checks that it belongs to the public half,
    /// so a mixed-up key file is caught here and not as unreadable receipts.
    pub(super) fn open(
        &self,
        backend: &dyn HistoryKeyBackend,
        reason: &str,
        canceller: &UnlockCanceller,
    ) -> (Result<HistorySecret, UnlockError>, bool) {
        let opened = backend.open(&self.protected, reason, canceller);
        let touched = opened.is_ok() || matches!(opened, Err(UnlockError::TouchFailed));
        let secret = opened.and_then(|bytes| {
            if canceller.is_cancelled() {
                return Err(UnlockError::Cancelled);
            }
            HistorySecret::from_bytes(&bytes)
                .filter(|secret| secret.public() == self.public)
                .ok_or(UnlockError::Unusable)
        });
        (secret, touched)
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, Fault> {
        serde_json::to_vec_pretty(&KeyFile {
            version: KEY_FILE_VERSION,
            history_public_key: encode_base64url(&self.public),
            device_key_blob: encode_base64url(&self.protected.blob),
            device_public_key: encode_base64url(&self.protected.public_key),
            wrapped_secret: encode_base64url(&self.protected.wrapped),
        })
        .map_err(|_| Fault::KeyCreate)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let file: KeyFile = serde_json::from_slice(bytes).ok()?;
        if file.version != KEY_FILE_VERSION {
            return None;
        }
        Some(Self {
            public: decode_base64url(&file.history_public_key)
                .ok()?
                .try_into()
                .ok()?,
            protected: ProtectedSecret {
                blob: decode_base64url(&file.device_key_blob).ok()?,
                public_key: decode_base64url(&file.device_public_key).ok()?,
                wrapped: decode_base64url(&file.wrapped_secret).ok()?,
            },
        })
    }
}
