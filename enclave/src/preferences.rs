//! Safe Rust boundary for the native macOS Safety Filter & Session Openers UI
//! (`enclave/src/ledger/SafetyFilter.swift`).

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char};
use std::sync::{Arc, Mutex, OnceLock};

pub trait PreferencesHost: Send + Sync + 'static {
    fn load_json(&self) -> String;
    fn save_json(&self, form_json: &str, api_key: &str) -> String;
    fn test_json(&self, form_json: &str, api_key: &str) -> String;
}

static HOST: OnceLock<Mutex<Option<Arc<dyn PreferencesHost>>>> = OnceLock::new();

fn current_host() -> Option<Arc<dyn PreferencesHost>> {
    HOST.get()
        .and_then(|cell| cell.lock().ok())
        .and_then(|guard| guard.as_ref().map(Arc::clone))
}

fn alloc_c_string(text: &str) -> *mut c_char {
    let clean = text.replace('\0', "");
    CString::new(clean).map_or(std::ptr::null_mut(), CString::into_raw)
}

extern "C" fn on_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: `ptr` was allocated by `CString::into_raw` in `alloc_c_string`.
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

extern "C" fn on_load() -> *mut c_char {
    let text = current_host().map_or_else(|| "{}".to_owned(), |host| host.load_json());
    alloc_c_string(&text)
}

extern "C" fn on_save(json: *const c_char, api_key: *const c_char) -> *mut c_char {
    // SAFETY: Swift passes valid NUL-terminated UTF-8 pointers during the call.
    let (json_str, key_str) = unsafe {
        (
            if json.is_null() {
                "{}"
            } else {
                CStr::from_ptr(json).to_str().unwrap_or("{}")
            },
            if api_key.is_null() {
                ""
            } else {
                CStr::from_ptr(api_key).to_str().unwrap_or("")
            },
        )
    };
    let text = current_host().map_or_else(
        || "Preferences host unavailable.".to_owned(),
        |host| host.save_json(json_str, key_str),
    );
    alloc_c_string(&text)
}

extern "C" fn on_test(json: *const c_char, api_key: *const c_char) -> *mut c_char {
    // SAFETY: ObjC passes valid NUL-terminated UTF-8 pointers during the call.
    let (json_str, key_str) = unsafe {
        (
            if json.is_null() {
                "{}"
            } else {
                CStr::from_ptr(json).to_str().unwrap_or("{}")
            },
            if api_key.is_null() {
                ""
            } else {
                CStr::from_ptr(api_key).to_str().unwrap_or("")
            },
        )
    };
    let text = current_host().map_or_else(
        || "Preferences host unavailable.".to_owned(),
        |host| host.test_json(json_str, key_str),
    );
    alloc_c_string(&text)
}

/// Installs the Rust callbacks backing the Preferences window.
pub fn install_preferences(host: impl PreferencesHost) {
    let cell = HOST.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(Arc::new(host));
    }
    // SAFETY: static C callbacks.
    unsafe { oshioki_preferences_install(on_load, on_save, on_test, on_free) };
}

/// Opens (or brings forward) the non-locking Filter & Openers Preferences window.
pub fn show_preferences() {
    // SAFETY: dispatches onto the main AppKit queue.
    unsafe { oshioki_preferences_show(false) };
}

/// Opens the Preferences window in standalone mode (closing the window stops
/// the `AppKit` run loop).
pub fn show_preferences_standalone() {
    // SAFETY: dispatches onto the main AppKit queue.
    unsafe { oshioki_preferences_show(true) };
}

unsafe extern "C" {
    fn oshioki_preferences_install(
        on_load: extern "C" fn() -> *mut c_char,
        on_save: extern "C" fn(*const c_char, *const c_char) -> *mut c_char,
        on_test: extern "C" fn(*const c_char, *const c_char) -> *mut c_char,
        on_free: extern "C" fn(*mut c_char),
    );
    fn oshioki_preferences_show(stop_on_close: bool);
}
