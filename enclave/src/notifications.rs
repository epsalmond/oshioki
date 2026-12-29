//! Safe Rust boundary for crash-safe macOS auto-deny notifications.
//!
//! Notification text must contain ONLY non-secret metadata (e.g. executable
//! basename, hostname, filter name) because macOS persists delivered
//! notifications in Apple's `usernoted` database. Clicking a notification
//! invokes the registered callback so the agent opens the Oshioki Ledger.

#![allow(unsafe_code)]

use std::ffi::{CString, c_char};
use std::sync::{Mutex, OnceLock};

type ClickHandler = Box<dyn Fn(u64) + Send + Sync + 'static>;

static CLICK_HANDLER: OnceLock<Mutex<Option<ClickHandler>>> = OnceLock::new();

extern "C" fn on_notification_click(view_id: u64) {
    if let Some(cell) = CLICK_HANDLER.get()
        && let Ok(guard) = cell.lock()
        && let Some(handler) = guard.as_ref()
    {
        handler(view_id);
    }
}

/// Registers the click handler for auto-deny notifications on the `AppKit` main
/// thread. Safe to call even outside a signed `.app` bundle (no-ops cleanly).
pub fn install_notifications(on_click: impl Fn(u64) + Send + Sync + 'static) {
    let cell = CLICK_HANDLER.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(Box::new(on_click));
    }
    // SAFETY: static C function pointer; ObjC side wraps all
    // UNUserNotificationCenter calls in @try/@catch.
    unsafe { oshioki_notifications_install(on_notification_click) };
}

/// Posts a non-secret macOS notification for an auto-denied request.
/// Uses `coalesce_id` as the Notification Center request identifier so bursts
/// for the same host and command replace each other instead of flooding.
/// Silently no-ops if the process has no notification bundle proxy or the user
/// declined notification permissions.
pub fn post_auto_deny_notification(coalesce_id: &str, title: &str, body: &str, view_id: u64) {
    let Ok(coalesce_id) = CString::new(coalesce_id) else {
        return;
    };
    let Ok(title) = CString::new(title) else {
        return;
    };
    let Ok(body) = CString::new(body) else {
        return;
    };
    // SAFETY: NUL-terminated UTF-8 strings copied before dispatch_async returns.
    unsafe {
        oshioki_post_auto_deny_notification(
            coalesce_id.as_ptr(),
            title.as_ptr(),
            body.as_ptr(),
            view_id,
        );
    }
}

unsafe extern "C" {
    fn oshioki_notifications_install(on_click: extern "C" fn(u64));
    fn oshioki_post_auto_deny_notification(
        coalesce_id: *const c_char,
        title: *const c_char,
        body: *const c_char,
        view_id: u64,
    );
}
