//! Safe boundary for the Ledger prototype's control panel.

#![allow(unsafe_code)]

use std::ffi::{CString, c_char};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};

use anyhow::{Context as _, Result, ensure};
use objc2::MainThreadMarker;

use crate::ledger::on_main;

pub struct PrototypeButton {
    pub label: &'static str,
    /// Pressed with Control and Command.
    pub key: char,
}

pub struct PrototypeGroup {
    pub title: &'static str,
    pub buttons: Vec<PrototypeButton>,
}

type Handler = Arc<dyn Fn(Option<usize>) + Send + Sync>;
static HANDLER: Mutex<Option<Handler>> = Mutex::new(None);

/// A panel whose buttons stand in for Touch ID, requests and the rest of the
/// Mac. It is clearly labelled and never takes the keyboard.
pub struct PrototypeControls(());

impl PrototypeControls {
    /// `handler` gets the pressed button, counted across all groups, or `None`
    /// when the user quits. It runs on the main thread and must not block.
    pub fn open(
        title: &'static str,
        subtitle: &'static str,
        groups: Vec<PrototypeGroup>,
        handler: impl Fn(Option<usize>) + Send + Sync + 'static,
    ) -> Result<Self> {
        ensure!(crate::app_running(), "AppKit has no running event loop");
        *HANDLER.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(handler));
        on_main(move || create(title, subtitle, &groups));
        let controls = Self(());
        controls.preview_history_touch(false);
        Ok(controls)
    }

    /// Displays a decorative sensor in the sample window or terminal panel.
    pub fn preview_history_touch(&self, terminal: bool) {
        let logo = crate::ledger::LOGO;
        // SAFETY: runs on AppKit and passes the static artwork.
        on_main(move || unsafe {
            oshioki_ledger_preview_history_touch(terminal, logo.as_ptr(), logo.len());
        });
    }

    /// Says what is being simulated and which buttons do something now.
    pub fn update(&self, status: String, enabled: Vec<bool>) {
        on_main(move || update(&status, &enabled));
    }

    /// Draws the panel without putting it on screen.
    pub fn render(
        title: &'static str,
        subtitle: &'static str,
        groups: &[PrototypeGroup],
        status: &str,
        enabled: &[bool],
        path: &Path,
        dark: bool,
    ) -> Result<()> {
        ensure!(
            MainThreadMarker::new().is_some() && !crate::app_running(),
            "render on the main thread, before the event loop starts"
        );
        create(title, subtitle, groups);
        update(status, enabled);
        let path = CString::new(path.as_os_str().as_encoded_bytes()).context("render path")?;
        // SAFETY: main thread; the path outlives the call.
        ensure!(
            unsafe { oshioki_prototype_render(path.as_ptr(), dark) },
            "offscreen control panel render failed"
        );
        Ok(())
    }
}

static HIDDEN: AtomicBool = AtomicBool::new(false);

pub(crate) fn ledger_is_hidden() -> bool {
    HIDDEN.load(Ordering::Acquire)
}

/// Drives the real Ledger window without showing anything, for tests. Create
/// it before installing the window.
pub struct HiddenLedger(());

impl HiddenLedger {
    pub fn new() -> Self {
        HIDDEN.store(true, Ordering::Release);
        Self(())
    }

    /// Presses an enabled button by its title. Returns whether there was one.
    pub fn click(&self, title: &str) -> bool {
        let title = string(title);
        // SAFETY: `ask` runs this on the main thread with a live string.
        ask(move || unsafe { oshioki_prototype_click(title.as_ptr()) })
    }

    pub fn shows(&self, text: &str) -> bool {
        let text = string(text);
        // SAFETY: as above.
        ask(move || unsafe { oshioki_prototype_shows(text.as_ptr()) })
    }

    pub fn anything_on_screen(&self) -> bool {
        // SAFETY: `ask` runs this on the main thread.
        ask(|| unsafe { oshioki_prototype_anything_on_screen() })
    }
}

impl Default for HiddenLedger {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs `question` on the main thread, after everything already queued there.
fn ask(question: impl FnOnce() -> bool + Send + 'static) -> bool {
    let (send, answer) = mpsc::channel();
    on_main(move || {
        let _ = send.send(question());
    });
    answer.recv().unwrap_or(false)
}

fn string(text: &str) -> CString {
    CString::new(text.replace('\0', "?")).unwrap_or_default()
}

fn create(title: &str, subtitle: &str, groups: &[PrototypeGroup]) {
    let mut strings = Vec::new();
    for group in groups {
        for (index, button) in group.buttons.iter().enumerate() {
            strings.push((
                (index == 0).then(|| string(group.title)),
                string(button.label),
                string(&button.key.to_string()),
            ));
        }
    }
    let raw: Vec<_> = strings
        .iter()
        .map(|(group, label, key)| RawButton {
            group: group.as_ref().map_or(ptr::null(), |group| group.as_ptr()),
            label: label.as_ptr(),
            key: key.as_ptr(),
        })
        .collect();
    let (title, subtitle) = (string(title), string(subtitle));
    // SAFETY: main thread; Swift copies everything before it returns.
    unsafe {
        oshioki_prototype_open(
            title.as_ptr(),
            subtitle.as_ptr(),
            raw.as_ptr(),
            raw.len(),
            press,
        );
    };
}

fn update(status: &str, enabled: &[bool]) {
    let status = string(status);
    // SAFETY: as above.
    unsafe { oshioki_prototype_update(status.as_ptr(), enabled.as_ptr(), enabled.len()) };
}

extern "C" fn press(button: i32) {
    let handler = HANDLER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(handler) = handler {
        handler(usize::try_from(button).ok());
    }
}

#[repr(C)]
struct RawButton {
    group: *const c_char,
    label: *const c_char,
    key: *const c_char,
}

unsafe extern "C" {
    fn oshioki_ledger_preview_history_touch(terminal: bool, logo: *const u8, count: usize);
    fn oshioki_prototype_open(
        title: *const c_char,
        subtitle: *const c_char,
        buttons: *const RawButton,
        count: usize,
        press: extern "C" fn(i32),
    );
    fn oshioki_prototype_update(status: *const c_char, enabled: *const bool, count: usize);
    fn oshioki_prototype_click(title: *const c_char) -> bool;
    fn oshioki_prototype_shows(text: *const c_char) -> bool;
    fn oshioki_prototype_anything_on_screen() -> bool;
    fn oshioki_prototype_render(path: *const c_char, dark: bool) -> bool;
}
