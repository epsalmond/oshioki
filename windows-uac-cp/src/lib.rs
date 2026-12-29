//! Windows Desktop UAC Credential Provider (`oshioki_uac_cp.dll`).
//!
//! On non-Windows hosts this crate compiles only its portable protocol and
//! verification helpers so workspace tests and Clippy run cleanly on Linux and
//! macOS.

pub mod protocol;

#[cfg(windows)]
mod com;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod security;

#[cfg(windows)]
pub use com::{DllCanUnloadNow, DllGetClassObject, DllMain};
