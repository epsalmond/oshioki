//! Secure Enclave signing for the macOS approval agent.
//!
//! The agent holds a P-256 key that only the Mac's Secure Enclave can use, and
//! only after Touch ID. The enclave never releases the private key, so signing
//! happens inside the enclave and the Touch ID sheet is the approval itself.
//!
//! The macOS implementation contains unsafe calls for Security.framework.
//! The sudo plugin has separate unsafe operations for its C ABI. On other
//! targets this crate is empty, and nothing links Security.framework.

#[cfg(target_os = "macos")]
mod history;
#[cfg(target_os = "macos")]
mod mac;

#[cfg(all(feature = "simulated-touch", not(debug_assertions)))]
compile_error!("simulated-touch requires debug assertions");
#[cfg(all(target_os = "macos", feature = "simulated-touch"))]
pub mod simulated_touch;

#[cfg(target_os = "macos")]
pub use history::{HistoryCanceller, HistoryKey, HistoryKeyError, HistoryTouch, Interaction};
#[cfg(target_os = "macos")]
pub use mac::{EnclaveSigner, PromptCanceller, SignError, screen_is_locked};

#[cfg(target_os = "macos")]
mod notifications;
#[cfg(target_os = "macos")]
mod preferences;
#[cfg(target_os = "macos")]
mod window;

#[cfg(target_os = "macos")]
pub use mac::{ApprovalSignError, approval_screen_is_locked};
#[cfg(target_os = "macos")]
pub use notifications::{install_notifications, post_auto_deny_notification};
#[cfg(target_os = "macos")]
pub use preferences::{
    PreferencesHost, install_preferences, show_preferences, show_preferences_standalone,
};
#[cfg(target_os = "macos")]
pub use window::{
    PromptKind, ReviewText, app_running, render_review, run_app, update_review_filter,
};

#[cfg(target_os = "macos")]
mod ledger;
#[cfg(any(target_os = "macos", test))]
mod ledger_session;
#[cfg(target_os = "macos")]
pub mod ledger_terminal;

#[cfg(target_os = "macos")]
pub use ledger::{
    Ledger, LedgerCard, LedgerChoice, LedgerConfirmation, LedgerContents, LedgerCopy, LedgerCover,
    LedgerGroup, LedgerLock, LedgerMessage, LedgerReceipt, LedgerRender, LedgerRequest, LedgerRow,
    LedgerSetting, LedgerState, LedgerText, LedgerTone, open_ledger, render_ledger,
    render_ledger_menu_bar,
};
#[cfg(target_os = "macos")]
pub use ledger_session::UnlockAttempt;

#[cfg(all(target_os = "macos", feature = "prototype"))]
mod prototype;
#[cfg(all(target_os = "macos", feature = "prototype"))]
pub use prototype::{HiddenLedger, PrototypeButton, PrototypeControls, PrototypeGroup};
