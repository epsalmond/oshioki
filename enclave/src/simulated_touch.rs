//! The debug-only VM adapter generates and accepts only its own software keys.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io::Write as _;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow, bail, ensure};
use core_foundation::{
    base::{CFType, TCFType},
    data::CFData,
    dictionary::CFDictionary,
    string::CFString,
};
use security_framework::key::{GenerateKeyOptions, KeyType, SecKey};
use security_framework_sys::item::{
    kSecAttrKeyClass, kSecAttrKeyClassPrivate, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom,
};
use security_framework_sys::key::SecKeyCreateWithData;

const BLOB: &[u8] = b"OSHIOKI_VM_SOFTWARE_KEY_V1\0";
const MARKER: &str = "/private/var/run/oshioki-ledger-vm";
static ROOT: OnceLock<PathBuf> = OnceLock::new();

pub(crate) fn history_system_sheet() -> bool {
    ROOT.get()
        .is_some_and(|root| root.join("system-sheet").is_file())
}

pub(crate) fn record_lock(reason: crate::LedgerLock) {
    if let Some(root) = ROOT.get()
        && let Ok(mut log) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("ledger-locks.tsv"))
    {
        let _ = writeln!(log, "{}\t{reason:?}", std::process::id());
    }
}

unsafe extern "C" {
    fn oshioki_in_vm() -> bool;
    fn oshioki_simulated_sheet(
        history: bool,
        cancelled: extern "C" fn(*const c_void) -> bool,
        state: *const c_void,
    ) -> i32;
}

pub fn prepare() -> Result<()> {
    // SAFETY: reads a sysctl into a local native buffer.
    ensure!(
        unsafe { oshioki_in_vm() },
        "Simulated Touch ID requires a macOS VM"
    );
    let metadata = std::fs::symlink_metadata(MARKER).context("missing Ledger VM marker")?;
    ensure!(
        metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "invalid Ledger VM marker"
    );
    let root = PathBuf::from(std::fs::read_to_string(MARKER)?.trim());
    ensure!(
        root.is_absolute() && root.canonicalize()? == root,
        "invalid Ledger VM working directory"
    );
    let control = std::env::var_os("OSHIOKI_VM_TOUCH_DIR").context("missing VM touch directory")?;
    ensure!(
        Path::new(&control) == root,
        "VM touch directory does not match the marker"
    );
    let _ = ROOT.set(root);
    eprintln!("WARNING: OSHIOKI SIMULATED TOUCH ID — SOFTWARE TEST KEYS, VM ONLY");
    Ok(())
}

pub fn check_state(identity: &Path) -> Result<()> {
    let state = identity.parent().context("missing VM identity directory")?;
    ensure!(
        state.canonicalize()? == ROOT.get().context("VM guard is not armed")?.join("state"),
        "the simulated agent only uses its isolated VM identity directory"
    );
    Ok(())
}

/// Let the crash scenario stop a real settings write at its commit boundary.
pub fn settings_write_staged() {
    let Some(root) = ROOT.get() else { return };
    let pause = root.join("pause-settings-write");
    if !pause.is_file() || std::fs::write(root.join("settings-write-staged"), []).is_err() {
        return;
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while pause.is_file() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

pub(crate) fn create_key() -> Result<SecKey> {
    ensure!(ROOT.get().is_some(), "VM guard is not armed");
    let mut options = GenerateKeyOptions::default();
    options
        .set_key_type(KeyType::ec_sec_prime_random())
        .set_size_in_bits(256);
    SecKey::new(&options).map_err(|error| anyhow!("generate software test key: {error}"))
}

pub(crate) fn key_blob(key: &SecKey) -> Result<Vec<u8>> {
    let data = key
        .external_representation()
        .context("export software test key")?;
    Ok([BLOB, data.bytes()].concat())
}

pub(crate) fn restore_key(blob: &[u8]) -> Result<SecKey> {
    ensure!(ROOT.get().is_some(), "VM guard is not armed");
    let bytes = blob
        .strip_prefix(BLOB)
        .context("the key is not a VM test key")?;
    // SAFETY: the attributes are immutable Security.framework constants.
    let attrs = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeyClass),
                CFString::wrap_under_get_rule(kSecAttrKeyClassPrivate),
            ),
        ])
    };
    let data = CFData::from_buffer(bytes);
    let mut error = std::ptr::null_mut();
    // SAFETY: the buffers live through the call. Security returns owned references.
    let key = unsafe {
        SecKeyCreateWithData(
            data.as_concrete_TypeRef(),
            attrs.as_concrete_TypeRef(),
            &raw mut error,
        )
    };
    if key.is_null() {
        if !error.is_null() {
            // SAFETY: Security returned this error using the create rule.
            drop(unsafe { CFType::wrap_under_create_rule(error.cast()) });
        }
        bail!("invalid software test key");
    }
    // SAFETY: a successful Security create call returns a reference we own.
    Ok(unsafe { SecKey::wrap_under_create_rule(key) })
}

pub(crate) enum Touch {
    Yes,
    No,
    Cancel,
}

pub(crate) fn sheet(history: bool, cancelled: impl Fn() -> bool) -> Touch {
    fn call<F: Fn() -> bool>(history: bool, cancelled: F) -> i32 {
        extern "C" fn check<F: Fn() -> bool>(state: *const c_void) -> bool {
            // SAFETY: the native call only polls this callback synchronously.
            unsafe { (&*state.cast::<F>())() }
        }
        // SAFETY: cancelled stays live until the native call returns.
        unsafe { oshioki_simulated_sheet(history, check::<F>, (&raw const cancelled).cast()) }
    }
    match call(history, cancelled) {
        1 => Touch::Yes,
        2 => Touch::No,
        _ => Touch::Cancel,
    }
}
