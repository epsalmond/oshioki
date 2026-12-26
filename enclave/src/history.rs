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
use std::{ffi::c_void, fmt, ptr::NonNull};

use anyhow::{Result, anyhow};
use core_foundation::{
    base::TCFType,
    error::{CFError, CFErrorRef},
};
use objc2::{MainThreadMarker, rc::Retained};
use objc2_foundation::NSString;
use objc2_local_authentication::LAContext;
#[cfg(not(feature = "simulated-touch"))]
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::key::{Algorithm, SecKey};
#[cfg(not(feature = "simulated-touch"))]
use security_framework::key::{GenerateKeyOptions, KeyType, Token};
#[cfg(not(feature = "simulated-touch"))]
use security_framework_sys::access_control::{
    kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
};
use security_framework_sys::base::SecKeyRef;

use crate::mac::{BlobRefused, fresh_context, key_blob, key_with_context, public_key_sec1};

/// Cosmetic, like the approval key's label. The key is never in a keychain.
#[cfg(not(feature = "simulated-touch"))]
const LABEL: &str = "oshioki ledger history key";
const ALGORITHM: Algorithm = Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM;
/// Reattaching needs a reason even where no sheet can appear.
const NO_PROMPT_REASON: &str = "open the Oshioki Ledger";

const LA_ERROR_DOMAIN: &str = "com.apple.LocalAuthentication";
const TOKEN_ERROR_DOMAIN: &str = "CryptoTokenKit";
const OS_STATUS_DOMAIN: &str = "NSOSStatusErrorDomain";
/// Stands for any other error domain.
const OTHER_DOMAIN: &str = "other";
/// Stands in where a call failed without an error to classify.
const NO_DOMAIN: &str = "none";
// `OSStatus` codes from Security.framework.
const ERR_SEC_USER_CANCELED: isize = -128;
const ERR_SEC_AUTH_FAILED: isize = -25293;
const ERR_SEC_ITEM_NOT_FOUND: isize = -25300;
/// As on a locked screen.
const ERR_SEC_INTERACTION_NOT_ALLOWED: isize = -25308;
// `LAError` codes.
const LA_AUTHENTICATION_FAILED: isize = -1;
const LA_USER_FALLBACK: isize = -3;
const LA_BIOMETRY_NOT_AVAILABLE: isize = -6;
const LA_BIOMETRY_LOCKOUT: isize = -8;
const LA_USER_CANCEL: isize = -2;
const LA_SYSTEM_CANCEL: isize = -4;
const LA_APP_CANCEL: isize = -9;
const LA_INVALID_CONTEXT: isize = -10;
const LA_NOT_INTERACTIVE: isize = -1004;
// `TKError` codes. An invalidated context gives either the first of these or
// `LA_INVALID_CONTEXT`, depending on where the framework notices it.
const TOKEN_COMMUNICATION_ERROR: isize = -2;
const TOKEN_CANCELLED_BY_USER: isize = -4;
const TOKEN_AUTHENTICATION_FAILED: isize = -5;
const TOKEN_OBJECT_NOT_FOUND: isize = -6;
const TOKEN_AUTHENTICATION_NEEDED: isize = -9;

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
    TouchFailed,
    /// The key is gone, or the blob yields a different one. Only an error known
    /// to mean this may be reported as it: the way out is to delete history.
    Unusable,
    /// An error with no known meaning here. The key may still work.
    Unknown {
        /// The framework's error domain, `other` or `none`.
        domain: &'static str,
        code: isize,
    },
}

impl fmt::Display for HistoryKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("cancelled"),
            Self::NotInteractive => formatter.write_str("a Touch ID sheet was not allowed"),
            Self::TouchFailed => write!(formatter, "fingerprint did not match"),
            Self::Denied(code) => write!(formatter, "refused for now ({code})"),
            Self::Unusable => formatter.write_str("the history key is gone or changed"),
            Self::Unknown { domain, code } => {
                write!(formatter, "the history key failed ({domain} {code})")
            }
        }
    }
}

impl std::error::Error for HistoryKeyError {}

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
        let key = Self::create_key()?;
        // Reattaching here proves the blob works before anything depends on it.
        Ok(Self::reattach(key_blob(&key)?, public_key_sec1(&key)?)?)
    }

    #[cfg(feature = "simulated-touch")]
    fn create_key() -> Result<SecKey> {
        crate::simulated_touch::create_key()
    }

    #[cfg(not(feature = "simulated-touch"))]
    fn create_key() -> Result<SecKey> {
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
        SecKey::new(&options).map_err(|error| anyhow!("SecKeyCreateRandomKey failed: {error}"))
    }

    /// Reattaches a stored key. No sheet appears. Fails unless the blob still
    /// yields the stored public key, because a blob the system ignored would
    /// come back as a new key without any access control.
    pub fn reattach(blob: Vec<u8>, public_key_sec1: Vec<u8>) -> Result<Self, HistoryKeyError> {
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
        if interaction == Interaction::Allowed && MainThreadMarker::new().is_some() {
            return Err(HistoryKeyError::NotInteractive);
        }
        let opened = self
            .attach(reason, interaction, Some(canceller))
            .and_then(|mut attached| {
                if canceller.is_cancelled() {
                    return Err(HistoryKeyError::Cancelled);
                }
                let system_sheet = interaction == Interaction::Allowed && !canceller.embedded();
                if interaction == Interaction::Allowed && !system_sheet {
                    let prompt = EmbeddedPrompt::new().ok_or(HistoryKeyError::NotInteractive)?;
                    canceller.arm_prompt(prompt.clone())?;
                    let reply =
                        prompt.run(canceller.window, &attached.context.context, &attached.key);
                    canceller.record(reply.touch, false);
                    reply.result?;
                    if canceller.is_cancelled() {
                        return Err(HistoryKeyError::Cancelled);
                    }
                    // SAFETY: evaluation has finished. Any Security attempt
                    // that needs interaction must fail after this point.
                    unsafe { attached.context.context.setInteractionNotAllowed(true) };
                    // Like approval signing, bind the operation to the same
                    // context with interaction already disabled.
                    attached.key = self.checked_key(&attached.context.context)?;
                }
                if system_sheet {
                    canceller.record(HistoryTouch::Ended, true);
                    #[cfg(feature = "simulated-touch")]
                    {
                        use crate::simulated_touch::{Touch, sheet};
                        match sheet(true, || canceller.is_cancelled()) {
                            Touch::Yes => {}
                            Touch::No => {
                                canceller.record(HistoryTouch::Touched, true);
                                return Err(HistoryKeyError::TouchFailed);
                            }
                            Touch::Cancel => return Err(HistoryKeyError::Cancelled),
                        }
                    }
                }
                #[cfg(feature = "simulated-touch")]
                if interaction == Interaction::NotAllowed {
                    return Err(HistoryKeyError::NotInteractive);
                }
                let opened = attached
                    .key
                    .decrypt_data(ALGORITHM, ciphertext)
                    .map_err(|error| classify(&error));
                if system_sheet && (opened.is_ok() || opened == Err(HistoryKeyError::TouchFailed)) {
                    canceller.record(HistoryTouch::Touched, true);
                }
                // The context is invalidated before the caller releases the prompt gate.
                drop(attached);
                opened
            });
        // The error for a cancelled attempt does not always say so, and calling
        // a good key unusable would invite the user to delete their history.
        match opened {
            Err(HistoryKeyError::TouchFailed) => Err(HistoryKeyError::TouchFailed),
            _ if canceller.is_cancelled() => Err(HistoryKeyError::Cancelled),
            opened => opened,
        }
    }

    fn attach(
        &self,
        reason: &str,
        interaction: Interaction,
        canceller: Option<&HistoryCanceller>,
    ) -> Result<Attached, HistoryKeyError> {
        if canceller.is_some_and(HistoryCanceller::is_cancelled) {
            return Err(HistoryKeyError::Cancelled);
        }
        let context = OwnedContext::new(fresh_context(reason), interaction, canceller);
        let key = self.checked_key(&context.context)?;
        Ok(Attached { key, context })
    }

    fn checked_key(&self, context: &LAContext) -> Result<SecKey, HistoryKeyError> {
        let key = key_with_context(&self.blob, context).map_err(|error| {
            error
                .downcast_ref::<BlobRefused>()
                .map_or(NO_ERROR_GIVEN, |refused| {
                    classify_code(&refused.domain, refused.code)
                })
        })?;
        if public_key_sec1(&key).map_err(|_| NO_ERROR_GIVEN)? != self.public_key_sec1 {
            return Err(HistoryKeyError::Unusable);
        }
        Ok(key)
    }
}

/// A usable key and the one context it can prompt through.
struct Attached {
    key: SecKey,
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
        // SAFETY: plain property setters on this call's fresh context.
        unsafe {
            context.setLocalizedFallbackTitle(Some(&NSString::from_str("")));
            context.setTouchIDAuthenticationAllowableReuseDuration(0.0);
            context.setInteractionNotAllowed(interaction == Interaction::NotAllowed);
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
            let mut state = canceller.lock();
            state.context = None;
            state.prompt = None;
        }
        // SAFETY: the context is still retained here.
        unsafe { self.context.invalidate() };
    }
}

/// Dismisses the history prompt for one decryption. Cancellation is permanent.
#[derive(Clone)]
pub struct HistoryCanceller {
    state: Arc<Mutex<CancelState>>,
    window: bool,
    embedded: bool,
}

impl Default for HistoryCanceller {
    fn default() -> Self {
        Self::for_window(false)
    }
}

/// Reports whether the history sensor evaluated for this attempt.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum HistoryTouch {
    #[default]
    NotShown,
    Ended,
    Touched,
}

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    context: Option<ContextHandle>,
    prompt: Option<EmbeddedPrompt>,
    touch: HistoryTouch,
    system_sheet: bool,
}

struct ContextHandle(Retained<LAContext>);

// SAFETY: as in `mac.rs`, `LAContext` has no thread affinity, the only message
// sent from another thread is `invalidate`, which Apple documents for stopping
// an evaluation in flight, and a mutex guards the handle.
unsafe impl Send for ContextHandle {}

impl HistoryCanceller {
    /// Use the Ledger window for this attempt. The default is a terminal panel.
    pub fn for_window(window: bool) -> Self {
        Self {
            state: Arc::default(),
            window,
            embedded: !use_system_sheet(),
        }
    }

    pub fn embedded(&self) -> bool {
        self.embedded
    }

    /// Dismisses the prompt now, or as soon as it would appear.
    pub fn cancel(&self) {
        let (context, prompt) = {
            let mut state = self.lock();
            state.cancelled = true;
            (state.context.take(), state.prompt.take())
        };
        if let Some(prompt) = prompt {
            prompt.cancel();
        }
        if let Some(handle) = context {
            // SAFETY: the handle owns a live retained context. Invalidation
            // may cause a callback, so it runs outside the lock.
            unsafe { handle.0.invalidate() };
        }
    }

    pub fn outcome(&self) -> (HistoryTouch, bool) {
        let state = self.lock();
        (state.touch, state.system_sheet)
    }

    fn is_cancelled(&self) -> bool {
        self.lock().cancelled
    }

    fn record(&self, touch: HistoryTouch, system_sheet: bool) {
        let mut state = self.lock();
        state.touch = touch;
        state.system_sheet = system_sheet;
    }

    fn arm(&self, context: Retained<LAContext>) {
        let mut state = self.lock();
        if state.cancelled {
            drop(state);
            // SAFETY: the context is retained by this binding.
            unsafe { context.invalidate() };
        } else {
            state.context = Some(ContextHandle(context));
        }
    }

    fn arm_prompt(&self, prompt: EmbeddedPrompt) -> Result<(), HistoryKeyError> {
        let mut state = self.lock();
        if state.cancelled {
            return Err(HistoryKeyError::Cancelled);
        }
        state.prompt = Some(prompt);
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, CancelState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn use_system_sheet() -> bool {
    #[cfg(feature = "simulated-touch")]
    if crate::simulated_touch::history_system_sheet() {
        return true;
    }
    // SAFETY: queries OS availability without accessing AppKit.
    !crate::app_running()
        || std::env::var_os("OSHIOKI_APPROVAL_UI").as_deref() == Some("sheet".as_ref())
        || !unsafe { oshioki_history_embedded_available() }
}

pub(crate) fn close_prompt() {
    // SAFETY: run_app calls this on the AppKit thread after its loop stops.
    unsafe { oshioki_history_prompt_close() };
}

#[derive(Clone)]
struct EmbeddedPrompt(Arc<PromptHandle>);

struct PromptHandle(NonNull<c_void>);

// SAFETY: the retained native handle can be cancelled on any thread.
// Presentation, completion and all view state are confined to AppKit.
unsafe impl Send for PromptHandle {}
unsafe impl Sync for PromptHandle {}

impl Drop for PromptHandle {
    fn drop(&mut self) {
        // SAFETY: this owns the one retained pointer from the constructor.
        unsafe { oshioki_history_prompt_release(self.0.as_ptr()) };
    }
}

impl EmbeddedPrompt {
    fn new() -> Option<Self> {
        // SAFETY: allocates an opaque handle. It does not access AppKit.
        NonNull::new(unsafe { oshioki_history_prompt_new() })
            .map(|handle| Self(Arc::new(PromptHandle(handle))))
    }

    fn cancel(&self) {
        // SAFETY: the handle remains retained while cancellation is queued.
        unsafe { oshioki_history_prompt_cancel(self.0.0.as_ptr()) };
    }

    fn run(&self, windowed: bool, context: &LAContext, key: &SecKey) -> EmbeddedReply {
        let logo = crate::ledger::LOGO;
        // SAFETY: all pointers outlive this call. It returns a retained CFError,
        // if any. The logo is static even if AppKit stops during presentation.
        let raw = unsafe {
            oshioki_history_prompt_run(
                self.0.0.as_ptr(),
                windowed,
                (&raw const *context).cast(),
                key.as_concrete_TypeRef(),
                logo.as_ptr(),
                logo.len(),
            )
        };
        raw.into_reply()
    }
}

struct EmbeddedReply {
    touch: HistoryTouch,
    result: Result<(), HistoryKeyError>,
}

#[repr(C)]
struct RawReply {
    result: i32,
    shown: bool,
    touched: bool,
    error: CFErrorRef,
}

impl RawReply {
    fn into_reply(self) -> EmbeddedReply {
        // SAFETY: a non-null error is returned using the create rule.
        let error =
            (!self.error.is_null()).then(|| unsafe { CFError::wrap_under_create_rule(self.error) });
        let result = match self.result {
            0 => Ok(()),
            1 => Err(HistoryKeyError::Cancelled),
            2 => Err(HistoryKeyError::NotInteractive),
            _ => Err(error.as_ref().map_or(NO_ERROR_GIVEN, classify)),
        };
        let touch = if !self.shown {
            HistoryTouch::NotShown
        } else if self.touched || result.is_ok() || result == Err(HistoryKeyError::TouchFailed) {
            HistoryTouch::Touched
        } else {
            HistoryTouch::Ended
        };
        EmbeddedReply { touch, result }
    }
}

unsafe extern "C" {
    fn oshioki_history_embedded_available() -> bool;
    fn oshioki_history_prompt_new() -> *mut c_void;
    fn oshioki_history_prompt_release(state: *mut c_void);
    fn oshioki_history_prompt_cancel(state: *mut c_void);
    fn oshioki_history_prompt_close();
    fn oshioki_history_prompt_run(
        state: *mut c_void,
        windowed: bool,
        context: *const c_void,
        key: SecKeyRef,
        logo: *const u8,
        length: usize,
    ) -> RawReply;
}

const NO_ERROR_GIVEN: HistoryKeyError = HistoryKeyError::Unknown {
    domain: NO_DOMAIN,
    code: 0,
};

fn classify(error: &CFError) -> HistoryKeyError {
    classify_code(&error.domain().to_string(), error.code())
}

/// Sorts an error of the key. One that is not listed is `Unknown`, never
/// `Unusable`: a wrong guess there would cost the user their history.
fn classify_code(domain: &str, code: isize) -> HistoryKeyError {
    use HistoryKeyError::{Cancelled, Denied, NotInteractive, Unknown, Unusable};

    if code == ERR_SEC_USER_CANCELED {
        return Cancelled;
    }
    match domain {
        LA_ERROR_DOMAIN => match code {
            LA_USER_CANCEL | LA_SYSTEM_CANCEL | LA_APP_CANCEL | LA_INVALID_CONTEXT => Cancelled,
            LA_NOT_INTERACTIVE => NotInteractive,
            LA_AUTHENTICATION_FAILED => HistoryKeyError::TouchFailed,
            LA_USER_FALLBACK | LA_BIOMETRY_NOT_AVAILABLE | LA_BIOMETRY_LOCKOUT => Denied(code),
            _ => Unknown {
                domain: LA_ERROR_DOMAIN,
                code,
            },
        },
        TOKEN_ERROR_DOMAIN => match code {
            TOKEN_CANCELLED_BY_USER => Cancelled,
            TOKEN_AUTHENTICATION_FAILED => HistoryKeyError::TouchFailed,
            TOKEN_COMMUNICATION_ERROR | TOKEN_AUTHENTICATION_NEEDED => Denied(code),
            TOKEN_OBJECT_NOT_FOUND => Unusable,
            _ => Unknown {
                domain: TOKEN_ERROR_DOMAIN,
                code,
            },
        },
        OS_STATUS_DOMAIN => match code {
            ERR_SEC_AUTH_FAILED | ERR_SEC_INTERACTION_NOT_ALLOWED => Denied(code),
            ERR_SEC_ITEM_NOT_FOUND => Unusable,
            _ => Unknown {
                domain: OS_STATUS_DOMAIN,
                code,
            },
        },
        _ => Unknown {
            domain: OTHER_DOMAIN,
            code,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ALGORITHM, HistoryCanceller, HistoryKey, HistoryKeyError, HistoryTouch, Interaction,
        LA_ERROR_DOMAIN, NO_PROMPT_REASON, OS_STATUS_DOMAIN, RawReply, TOKEN_COMMUNICATION_ERROR,
        TOKEN_ERROR_DOMAIN, classify, classify_code,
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
        assert_eq!(
            HistoryKey::reattach(key.blob().to_vec(), other.public_key_sec1().to_vec()).err(),
            Some(HistoryKeyError::Unusable)
        );
        assert!(HistoryKey::reattach(vec![0; 569], key.public_key_sec1().to_vec()).is_err());
    }

    /// Only `Unusable` leads to an offer to delete history.
    #[test]
    fn only_a_missing_key_is_unusable() {
        for (domain, code) in [(TOKEN_ERROR_DOMAIN, -6), (OS_STATUS_DOMAIN, -25300)] {
            assert_eq!(classify_code(domain, code), HistoryKeyError::Unusable);
        }
        // Failed touches, a lockout, no Touch ID for now, a locked screen.
        for (domain, code) in [
            (LA_ERROR_DOMAIN, -6),
            (LA_ERROR_DOMAIN, -8),
            (TOKEN_ERROR_DOMAIN, -9),
            (OS_STATUS_DOMAIN, -25293),
            (OS_STATUS_DOMAIN, -25308),
        ] {
            assert_eq!(classify_code(domain, code), HistoryKeyError::Denied(code));
        }
        assert_eq!(
            classify_code(LA_ERROR_DOMAIN, -1),
            HistoryKeyError::TouchFailed
        );
        assert_eq!(
            classify_code(TOKEN_ERROR_DOMAIN, -5),
            HistoryKeyError::TouchFailed
        );
        for domain in [LA_ERROR_DOMAIN, TOKEN_ERROR_DOMAIN, OS_STATUS_DOMAIN] {
            assert_eq!(
                classify_code(domain, -4242),
                HistoryKeyError::Unknown {
                    domain,
                    code: -4242
                }
            );
        }
        assert_eq!(
            classify_code("made.up", -6),
            HistoryKeyError::Unknown {
                domain: "other",
                code: -6
            }
        );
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

    #[test]
    fn cancellation_precedes_key_attachment() {
        let key = HistoryKey {
            blob: Vec::new(),
            public_key_sec1: Vec::new(),
        };
        let canceller = HistoryCanceller::default();
        canceller.cancel();
        assert_eq!(
            key.attach(NO_PROMPT_REASON, Interaction::Allowed, Some(&canceller))
                .err(),
            Some(HistoryKeyError::Cancelled)
        );
    }

    #[test]
    fn cancellation_preserves_touch_evidence_without_authorizing_decryption() {
        for (shown, touched, expected) in [
            (false, false, HistoryTouch::NotShown),
            (true, false, HistoryTouch::Ended),
            (true, true, HistoryTouch::Touched),
        ] {
            let reply = RawReply {
                result: 1,
                shown,
                touched,
                error: std::ptr::null_mut(),
            }
            .into_reply();
            assert_eq!(reply.result, Err(HistoryKeyError::Cancelled));
            assert_eq!(reply.touch, expected);
        }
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
