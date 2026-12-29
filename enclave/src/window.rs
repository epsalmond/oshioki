//! Safe boundary for the `AppKit` event loop, embedded review and offscreen renderer.

#![allow(unsafe_code)]

use std::borrow::Cow;
use std::ffi::{CString, c_char, c_void};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use anyhow::{Context as _, Result, anyhow, bail};
use core_foundation::base::TCFType as _;
use objc2::MainThreadMarker;
use objc2_local_authentication::LAContext;
use security_framework::key::SecKey;
use security_framework_sys::base::SecKeyRef;

use crate::mac::PromptCanceller;

// Same artwork as the terminal and app bundle. Standalone agent binaries
// carry their own copy, with no bundle or working-directory dependency.
static SEAL_LOGO: &[u8] = include_bytes!("../../assets/oshioki-cli.png");

/// Visual mode for the approval window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PromptKind {
    #[default]
    Command,
    FileEdit,
    WindowsUac,
}

/// Display copy only. Keep the signing bytes separate from this data.
pub struct ReviewText {
    pub title: String,
    pub command_label: String,
    pub command: String,
    pub warning: String,
    pub details: [(Cow<'static, str>, String); 7],
    pub environment_label: String,
    pub environment: String,
    pub signature_scope: Cow<'static, str>,
    pub prompt_kind: PromptKind,
    pub agent_reason: String,
    pub filter_tone: String,
    pub filter_title: String,
    pub filter_summary: String,
    pub filter_signals: String,
    pub opener_label: String,
}

impl ReviewText {
    fn fields(&self) -> Result<Vec<CString>> {
        // Keep field order and metadata slots aligned with Field in
        // approval_window.m. Labels and values cross the boundary separately.
        let prompt_kind = match self.prompt_kind {
            PromptKind::Command => "",
            PromptKind::FileEdit => "edit",
            PromptKind::WindowsUac => "uac",
        };
        [
            self.title.as_str(),
            &self.command_label,
            &self.command,
            &self.warning,
            &self.environment_label,
            &self.environment,
            self.signature_scope.as_ref(),
            prompt_kind,
        ]
        .into_iter()
        .chain(
            self.details
                .iter()
                .flat_map(|(label, value)| [label.as_ref(), value.as_str()]),
        )
        .chain([
            self.agent_reason.as_str(),
            self.filter_tone.as_str(),
            self.filter_title.as_str(),
            self.filter_summary.as_str(),
            self.filter_signals.as_str(),
            self.opener_label.as_str(),
        ])
        .map(|field| CString::new(field).context("review text contains a NUL"))
        .collect()
    }
}

static APP_RUNNING: AtomicBool = AtomicBool::new(false);

/// Runs `AppKit` on the main thread and an agent runtime (or the demo) on a
/// worker. When `AppKit` cannot initialize, the worker can still use the sheet.
pub fn run_app<T: Send>(worker: impl FnOnce() -> T + Send) -> T {
    if MainThreadMarker::new().is_none() || crate::mac::session_lock_state().is_none() {
        return worker();
    }
    // SAFETY: AppKit runs only on the main thread. Preparation does not show
    // any windows, and stop dispatches a wake event to the main queue.
    if unsafe { oshioki_app_prepare() } == 0 {
        return worker();
    }
    APP_RUNNING.store(true, Ordering::Release);
    std::thread::scope(|scope| {
        struct StopApp;
        impl Drop for StopApp {
            fn drop(&mut self) {
                // SAFETY: NSApplication was initialized on the main thread.
                // This function only queues the stop, even during unwinding.
                unsafe { oshioki_app_stop() };
            }
        }
        let worker = scope.spawn(move || {
            let _stop = StopApp;
            worker()
        });
        // SAFETY: confirmed main thread; prepare succeeded.
        unsafe { oshioki_app_run() };
        APP_RUNNING.store(false, Ordering::Release);
        crate::history::close_prompt();
        worker
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Whether the run loop can accept an embedded review.
pub fn app_running() -> bool {
    APP_RUNNING.load(Ordering::Acquire)
}

pub fn render_review(text: &ReviewText, path: &Path, dark: bool, ready: bool) -> Result<()> {
    let fields = text.fields()?;
    let pointers: Vec<_> = fields.iter().map(|field| field.as_ptr()).collect();
    let path = CString::new(path.as_os_str().as_encoded_bytes())?;
    anyhow::ensure!(
        MainThreadMarker::new().is_some(),
        "render on the main thread"
    );
    // SAFETY: the NUL-terminated fields, path and static asset remain valid
    // throughout rendering. No LAContext or window is created.
    if !unsafe {
        oshioki_render_review(
            pointers.as_ptr(),
            pointers.len(),
            SEAL_LOGO.as_ptr(),
            SEAL_LOGO.len(),
            path.as_ptr(),
            dark,
            ready,
        )
    } {
        bail!("offscreen approval render failed");
    }
    Ok(())
}

pub(crate) enum Review {
    Authenticated,
    Denied,
    ExplicitlyDenied,
    Expired,
    Locked,
    Interrupted,
    Unavailable(anyhow::Error),
    Failed(anyhow::Error),
}

/// Identifies one panel across fresh authentication contexts. Dropping the
/// request also closes a panel parked between the visibility and retry calls.
pub(crate) struct ReviewSession(u64);

impl ReviewSession {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    pub(crate) fn id(&self) -> u64 {
        self.0
    }
}

/// Updates the safety filter strip on an open approval window in place.
/// No-ops if `session_id` is no longer the active panel.
pub fn update_review_filter(
    session_id: u64,
    tone: &str,
    title: &str,
    summary: &str,
    signals: &str,
) {
    if session_id == 0 || !app_running() {
        return;
    }
    let Ok(tone) = CString::new(tone) else {
        return;
    };
    let Ok(title) = CString::new(title) else {
        return;
    };
    let Ok(summary) = CString::new(summary) else {
        return;
    };
    let Ok(signals) = CString::new(signals) else {
        return;
    };
    // SAFETY: NUL-terminated UTF-8 strings copied synchronously on the caller
    // thread before dispatching the UI update to the main queue.
    unsafe {
        oshioki_update_review_filter(
            session_id,
            tone.as_ptr(),
            title.as_ptr(),
            summary.as_ptr(),
            signals.as_ptr(),
        );
    }
}

impl Drop for ReviewSession {
    fn drop(&mut self) {
        if app_running() {
            // SAFETY: queues cleanup by value on the AppKit thread. No
            // reference to this session or its prompt data escapes.
            unsafe { oshioki_close_review(self.0) };
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn show_review(
    session: &ReviewSession,
    text: &ReviewText,
    context: &LAContext,
    key: &SecKey,
    expires_at: i64,
    canceller: &PromptCanceller,
    attempt: u64,
    on_open_origin: Option<&Arc<dyn Fn() + Send + Sync>>,
) -> Review {
    if !app_running() {
        return Review::Unavailable(anyhow!("AppKit has no running window session"));
    }
    let fields = match text.fields() {
        Ok(fields) => fields,
        Err(error) => return Review::Unavailable(error),
    };
    let pointers: Vec<_> = fields.iter().map(|field| field.as_ptr()).collect();
    let attempt = Attempt { canceller, attempt };
    let open_origin_ctx: *const c_void = match on_open_origin {
        Some(callback) => (&raw const *callback).cast(),
        None => std::ptr::null(),
    };
    // SAFETY: the native call blocks until this authentication round ends.
    // The borrowed pointers live that long. Native code clears the callback
    // data before signaling completion, including when the panel stays open.
    let reply = unsafe {
        oshioki_show_review(
            session.0,
            pointers.as_ptr(),
            pointers.len(),
            SEAL_LOGO.as_ptr(),
            SEAL_LOGO.len(),
            (&raw const *context).cast(),
            key.as_concrete_TypeRef(),
            expires_at,
            attempt_state,
            (&raw const attempt).cast(),
            visibility_action,
            crate::ledger::before_review,
            crate::ledger::after_review,
            open_origin_trampoline,
            open_origin_ctx,
        )
    };
    match reply.result {
        0 => Review::Authenticated,
        1 => Review::Denied,
        2 => Review::Expired,
        3 => Review::Unavailable(anyhow!(
            "{}",
            match reply.code {
                1 => "the approval window was requested from AppKit's main thread",
                2 => "the enclave key did not export its signing access control",
                3 => "LAAuthenticationView is unavailable",
                4 => "there is no active display",
                5 => "the display is too small for the approval window",
                6 => "AppKit or the embedded view raised an exception",
                7 => "the system could not present embedded authentication",
                8 => "Touch ID is unavailable for embedded authentication",
                9 => "the approval window did not become visible",
                _ => "the approval window could not be presented",
            }
        )),
        4 => Review::Failed(anyhow!(
            "embedded authentication failed (code {})",
            reply.code
        )),
        5 => Review::Locked,
        6 => Review::Interrupted,
        7 => Review::ExplicitlyDenied,
        _ => Review::Failed(anyhow!("unknown result from the approval window")),
    }
}

struct Attempt<'a> {
    canceller: &'a PromptCanceller,
    attempt: u64,
}

extern "C" fn open_origin_trampoline(ctx: *const c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: `show_review` passes a live `&Arc<dyn Fn() + Send + Sync>` and
    // clears the callback pointer in `completeRound:` before returning. We
    // clone the Arc synchronously and run the opener on a worker thread so the
    // AppKit main thread never blocks.
    let callback = unsafe { Arc::clone(&*ctx.cast::<Arc<dyn Fn() + Send + Sync>>()) };
    std::thread::spawn(move || {
        callback();
    });
}

extern "C" fn attempt_state(attempt: *const c_void) -> i32 {
    // SAFETY: show_review passes a live Attempt and the native caller never
    // invokes the callback after show_review returns.
    let attempt = unsafe { &*attempt.cast::<Attempt<'_>>() };
    if !attempt.canceller.is_current(attempt.attempt) {
        0
    } else if crate::mac::approval_screen_is_locked() {
        2
    } else {
        1
    }
}

/// Shared by the timer and biometric callback so neither can bypass the
/// visibility gate. Keep these discriminants aligned with the native enum.
#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
enum VisibilityAction {
    Wait,
    Visible,
    Unavailable,
    Interrupt,
    Retry,
}

/// Keep these discriminants aligned with `PanelVisibility` in `approval_window.m`.
#[derive(Debug, PartialEq, Eq)]
#[repr(i32)]
enum PanelVisibility {
    Unavailable = 0,
    Covered = 1,
    Clear = 2,
}

impl PanelVisibility {
    fn from_raw(raw: i32) -> Self {
        match raw {
            1 => Self::Covered,
            2 => Self::Clear,
            _ => Self::Unavailable,
        }
    }
}

extern "C" fn visibility_action(
    was_visible: bool,
    interrupted: bool,
    panel_visibility: i32,
    initial_timeout: bool,
) -> VisibilityAction {
    let panel_visibility = PanelVisibility::from_raw(panel_visibility);
    if interrupted {
        return match panel_visibility {
            PanelVisibility::Clear => VisibilityAction::Retry,
            PanelVisibility::Covered | PanelVisibility::Unavailable => VisibilityAction::Wait,
        };
    }
    match (panel_visibility, was_visible, initial_timeout) {
        (PanelVisibility::Clear, _, _) => VisibilityAction::Visible,
        // A covering window above a presented panel must pause Touch ID rather
        // than falling back to the unchecked system Touch ID sheet, even when
        // the overlay was already present before the panel first appeared.
        (PanelVisibility::Covered, _, _) | (PanelVisibility::Unavailable, true, _) => {
            VisibilityAction::Interrupt
        }
        (PanelVisibility::Unavailable, false, true) => VisibilityAction::Unavailable,
        (PanelVisibility::Unavailable, false, false) => VisibilityAction::Wait,
    }
}

#[cfg(test)]
mod tests {
    use super::{PanelVisibility, VisibilityAction, visibility_action};

    #[test]
    fn only_a_panel_that_never_appeared_uses_the_visibility_fallback() {
        assert_eq!(
            visibility_action(false, false, PanelVisibility::Unavailable as i32, false),
            VisibilityAction::Wait
        );
        assert_eq!(
            visibility_action(false, false, PanelVisibility::Unavailable as i32, true),
            VisibilityAction::Unavailable
        );
        assert_eq!(
            visibility_action(true, false, PanelVisibility::Unavailable as i32, true),
            VisibilityAction::Interrupt
        );
    }

    #[test]
    fn covered_panel_pauses_instead_of_falling_back_even_from_the_start() {
        assert_eq!(
            visibility_action(false, false, PanelVisibility::Covered as i32, false),
            VisibilityAction::Interrupt
        );
        assert_eq!(
            visibility_action(false, false, PanelVisibility::Covered as i32, true),
            VisibilityAction::Interrupt
        );
        assert_eq!(
            visibility_action(false, true, PanelVisibility::Covered as i32, true),
            VisibilityAction::Wait
        );
        assert_eq!(
            visibility_action(false, true, PanelVisibility::Clear as i32, true),
            VisibilityAction::Retry
        );
    }

    #[test]
    fn interrupted_context_cannot_become_visible_or_sign_again() {
        assert_eq!(
            visibility_action(true, true, PanelVisibility::Unavailable as i32, true),
            VisibilityAction::Wait
        );
        assert_eq!(
            visibility_action(true, true, PanelVisibility::Covered as i32, true),
            VisibilityAction::Wait
        );
        assert_eq!(
            visibility_action(true, true, PanelVisibility::Clear as i32, false),
            VisibilityAction::Retry
        );
        assert_eq!(
            visibility_action(true, false, PanelVisibility::Clear as i32, false),
            VisibilityAction::Visible
        );
    }
}

#[repr(C)]
struct Reply {
    result: i32,
    code: i64,
}

unsafe extern "C" {
    fn oshioki_app_prepare() -> i32;
    fn oshioki_app_run();
    fn oshioki_app_stop();
    fn oshioki_close_review(session: u64);
    fn oshioki_update_review_filter(
        session: u64,
        tone: *const c_char,
        title: *const c_char,
        summary: *const c_char,
        signals: *const c_char,
    );
    fn oshioki_show_review(
        session: u64,
        fields: *const *const c_char,
        field_count: usize,
        logo: *const u8,
        logo_size: usize,
        context: *const c_void,
        key: SecKeyRef,
        expires_at: i64,
        attempt_state: extern "C" fn(*const c_void) -> i32,
        attempt: *const c_void,
        visibility_action: extern "C" fn(bool, bool, i32, bool) -> VisibilityAction,
        before_review: extern "C" fn(),
        after_review: extern "C" fn(),
        open_origin: extern "C" fn(*const c_void),
        open_origin_ctx: *const c_void,
    ) -> Reply;
    fn oshioki_render_review(
        fields: *const *const c_char,
        field_count: usize,
        logo: *const u8,
        logo_size: usize,
        path: *const c_char,
        dark: bool,
        ready: bool,
    ) -> bool;
}
