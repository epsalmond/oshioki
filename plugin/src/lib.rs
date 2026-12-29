//! `approval_exec` — the sudo approval plugin (cdylib).
//!
//! Exports the `SUDO_APPROVAL_PLUGIN` vtable sudo looks up when it loads this
//! library. The plugin forks `oshioki check` and maps
//! its exit code to the sudo approval API contract.
//!
//! This module contains the sudo plugin's unsafe FFI code. Every unsafe block
//! carries a `// SAFETY:` comment explaining why it is sound.

// The sudo ABI uses unsafe function pointers and callbacks; its operations
// stay in this plugin module.
#![allow(unsafe_code)]
// Prefer core imports where possible and use alloc instead of std when only
// allocation support is needed.
#![deny(clippy::alloc_instead_of_core)]
#![deny(clippy::std_instead_of_alloc)]

extern crate alloc;

use alloc::ffi::CString;
use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _, OwnedFd, RawFd};
use std::panic::catch_unwind;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use oshioki_protocol::PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION;

// ---------------------------------------------------------------------------
// Sudo plugin ABI constants (from /usr/include/sudo_plugin.h)
// ---------------------------------------------------------------------------

/// Plugin type tag: approval plugin.
const SUDO_APPROVAL_PLUGIN: c_uint = 4;

/// Sudo API version we declare: 1.0 (`(1 << 16) | 0`).
///
/// sudo checks the major version only; declaring 1.0 against a 1.21 host is
/// the conventional approach and gives us the widest compatibility window.
const SUDO_API_VERSION: c_uint = 1 << 16;

/// Approval `open` return codes. Zero means "disable this plugin" to sudo and
/// would fail open, so capture failures must use the fatal error result.
const SUDO_RC_OK: c_int = 1;
const SUDO_RC_ERROR: c_int = -1;

/// `sudo_plugin.h` message type for informational output on stdout.
const SUDO_CONV_INFO_MSG: c_int = 0x0004;

/// The line `sudo -V` (run as root) prints for this plugin. The installer
/// treats its presence as positive proof that the sudo on this host actually
/// loaded the approval plugin, and refuses the passwordless sudoers rule
/// without it. Keep the prefix stable.
const VERSION_BANNER_PREFIX: &str = "Oshioki approval plugin version ";

// ---------------------------------------------------------------------------
// Callback type aliases matching sudo_plugin.h
// ---------------------------------------------------------------------------

/// printf-style logging callback sudo passes to `open`.
#[allow(dead_code)]
type SudoPrintf = unsafe extern "C" fn(c_int, *const c_char, ...) -> c_int;

/// Conversation function sudo passes to `open` (interactive prompts).
#[allow(dead_code)]
type SudoConv = unsafe extern "C" fn(
    c_int,
    *const c_void, // sudo_conv_message array
    *mut c_void,   // sudo_conv_reply array
    *mut c_void,   // callback closure
) -> c_int;

/// The approval plugin's `open` callback. The printf callback is nullable.
type ApprovalOpen = unsafe extern "C" fn(
    c_uint,
    SudoConv,
    Option<SudoPrintf>,   // printf; may be NULL
    *const *const c_char, // settings
    *const *const c_char, // user_info
    c_int,                // submit_optind
    *const *const c_char, // submit_argv
    *const *const c_char, // submit_envp
    *const *const c_char, // plugin_options
    *const *const c_char, // errstr (out)
) -> c_int;

// ---------------------------------------------------------------------------
// approval_plugin vtable layout
// ---------------------------------------------------------------------------

/// Mirrors `struct approval_plugin` from `sudo_plugin.h`.
///
/// Field order and types must match the C struct exactly; sudo dlopens this
/// library and reads the struct at offset 0 of the exported symbol.
#[repr(C)]
pub struct ApprovalPlugin {
    type_: c_uint,
    version: c_uint,
    open: Option<ApprovalOpen>,
    close: Option<unsafe extern "C" fn()>,
    check: Option<
        unsafe extern "C" fn(
            *const *const c_char, // command_info
            *const *const c_char, // run_argv
            *const *const c_char, // run_envp
            *const *const c_char, // errstr (out)
        ) -> c_int,
    >,
    show_version: Option<unsafe extern "C" fn(c_int) -> c_int>,
}

// ---------------------------------------------------------------------------
// Exported static
// ---------------------------------------------------------------------------

/// The symbol sudo looks up (`dlsym("approval_exec")`).
///
/// Sudo calls `open` unconditionally before `check`, so both callbacks must
/// be present. `close` and `show_version` are optional.
///
/// # Safety
///
/// The struct is `#[repr(C)]` and matches the ABI layout that sudo's
/// `dlopen`/`dlsym` reads. All function pointers are either null or point to
/// functions with the correct C-calling-convention signatures.
#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)]
pub static approval_exec: ApprovalPlugin = ApprovalPlugin {
    type_: SUDO_APPROVAL_PLUGIN,
    version: SUDO_API_VERSION,
    open: Some(plugin_open),
    close: None,
    check: Some(check),
    show_version: Some(show_version),
};

/// The printf callback from the most recent `open`, used by `show_version`.
/// Sudo calls `open` immediately before `show_version` in version mode.
static SUDO_PRINTF: Mutex<Option<SudoPrintf>> = Mutex::new(None);

fn version_banner() -> CString {
    // The prefix and the package version contain no NUL bytes.
    CString::new(format!(
        "{VERSION_BANNER_PREFIX}{}\n",
        env!("CARGO_PKG_VERSION")
    ))
    .unwrap_or_default()
}

/// `sudo -V` opens every approval plugin that has this callback, calls it,
/// and exits. Printing an identifiable line lets the installer prove the
/// plugin is loaded rather than inferring it from `/etc/sudo.conf`, which a
/// sudo without approval-plugin support (sudo-rs) silently ignores.
extern "C" fn show_version(_verbose: c_int) -> c_int {
    // No panics may cross the FFI boundary.
    let _ = catch_unwind(|| {
        // Version mode never reaches `check`; drop the identity `open`
        // captured so it cannot outlive this call.
        if let Ok(mut state) = OPEN_STATE.lock() {
            *state = None;
        }
        let printf = SUDO_PRINTF.lock().ok().and_then(|stored| *stored);
        if let Some(printf) = printf {
            let banner = version_banner();
            // SAFETY: `printf` is the callback sudo passed to `open` for this
            // process. The format string and its single `%s` argument are
            // valid NUL-terminated strings that outlive the call.
            unsafe {
                printf(SUDO_CONV_INFO_MSG, c"%s".as_ptr(), banner.as_ptr());
            }
        }
    });
    SUDO_RC_OK
}

/// `open` and `check` receive different parts of one sudo request. Copy the
/// invoking identity while sudo owns it, then consume it exactly once in
/// `check` so a later request can never inherit stale identity.
static OPEN_STATE: Mutex<Option<OpenState>> = Mutex::new(None);

struct OpenState {
    user_info: Vec<(String, String)>,
    #[cfg(target_os = "macos")]
    conversation: SudoConv,
    noninteractive: bool,
    /// The session label, if any, pulled from `submit_envp` — the invoking
    /// user's original environment as sudo received it, before sudoers
    /// `env_reset` strips it down to the handful of variables that actually
    /// reach the executed command. `run_envp` (seen in `check`) is that
    /// post-`env_reset` environment, so `OSHIOKI_SESSION` is never present
    /// there on a host with the (default) `env_reset` sudoers setting. This
    /// is carried separately from `env.*` in the payload precisely because
    /// it is not part of what gets signed as "the environment the command
    /// runs with" — it is a label, sourced from bytes the executed command
    /// never sees.
    session_env: Option<String>,
    /// Optional agent explanation pulled from `submit_envp` (`OSHIOKI_REASON`),
    /// folded to a single line and bounded by `normalize_reason`.
    reason_env: Option<String>,
    /// Optional origin session locator pulled from `submit_envp`
    /// (`OSHIOKI_SESSION_ORIGIN` or a recognized terminal/multiplexer env var).
    origin_env: Option<oshioki_protocol::OriginRefV1>,
}

/// The one environment variable this plugin reads out of the invoking
/// user's original environment to label a session. Kept as a single-item
/// list (rather than a bare constant) so a future label source can be added
/// here without reshaping the extraction helper.
const SESSION_ENV_VARS: &[&str] = &["OSHIOKI_SESSION"];

/// Capture the invoking identity for the following one-shot approval check.
///
/// Sudo 1.9 supplies `user_info` only to `open`; the plugin must copy it here
/// because sudo owns the pointed-to strings and `check` runs later.
extern "C" fn plugin_open(
    _version: c_uint,
    conversation: SudoConv,
    sudo_plugin_printf: Option<SudoPrintf>,
    settings: *const *const c_char,
    user_info: *const *const c_char,
    _submit_optind: c_int,
    _submit_argv: *const *const c_char,
    submit_envp: *const *const c_char,
    _plugin_options: *const *const c_char,
    _errstr: *const *const c_char,
) -> c_int {
    if let Ok(mut stored) = SUDO_PRINTF.lock() {
        // A NULL callback is stored as None; show_version then prints nothing.
        *stored = sudo_plugin_printf;
    }
    // SAFETY: sudo supplies valid, callback-scoped settings, user_info, and
    // submit_envp arrays. The capture function copies all three before this
    // callback returns.
    unsafe { capture_open_state(conversation, settings, user_info, submit_envp) }
}

/// Capture `settings`, `user_info`, and the session label (if any) out of
/// `submit_envp`, and map every failure to sudo's fatal open result.
///
/// # Safety
///
/// All three arrays must satisfy `parse_sudo_array`'s pointer contract.
unsafe fn capture_open_state(
    conversation: SudoConv,
    settings: *const *const c_char,
    user_info: *const *const c_char,
    submit_envp: *const *const c_char,
) -> c_int {
    #[cfg(target_os = "linux")]
    let _ = conversation;
    // No panics may cross the FFI boundary. A panic or poisoned state denies.
    let captured = catch_unwind(move || {
        let mut state = OPEN_STATE.lock().ok()?;
        // Clear first: malformed input or a panic must never leave the prior
        // request's identity reusable by a later check.
        *state = None;
        // SAFETY: sudo passes valid, NUL-terminated arrays whose strings live
        // for the duration of this callback. Both parsers copy their values.
        let settings = unsafe { parse_sudo_array(settings) }?;
        let user_info = unsafe { parse_sudo_array(user_info) }?;
        // SAFETY: same contract as above. Unlike `command_info`/`run_envp`,
        // `submit_envp` is the invoking user's original environment — sudo
        // has not yet applied `env_reset` to it. Only the one variable this
        // plugin cares about is kept; the rest of this array is not
        // forwarded anywhere, precisely because it is not what gets signed
        // or executed. That is why it is parsed leniently: a multi-line or
        // non-UTF-8 variable belonging to some unrelated program (a CI
        // runner's commit message, say) must not fail `open()` and abort
        // every sudo invocation from that environment.
        let submit_envp = unsafe { parse_sudo_env_lenient(submit_envp) };
        let session_env = extract_session_env(&submit_envp);
        let reason_env = extract_reason_env(&submit_envp);
        let origin_env = extract_origin_env(&submit_envp);
        if !has_required_identity(&user_info) {
            return Some(false);
        }
        let noninteractive = settings.iter().any(|(key, value)| {
            key == "noninteractive" && (value.is_empty() || value == "true" || value == "1")
        });
        *state = Some(OpenState {
            user_info,
            #[cfg(target_os = "macos")]
            conversation,
            noninteractive,
            session_env,
            reason_env,
            origin_env,
        });
        Some(true)
    });
    approval_open_result(captured.ok().flatten())
}

/// Map identity capture to sudo's approval `open` contract. In particular,
/// never return zero: sudo interprets zero as a request to unlink the plugin
/// and continue without its approval check.
fn approval_open_result(captured: Option<bool>) -> c_int {
    if captured == Some(true) {
        SUDO_RC_OK
    } else {
        SUDO_RC_ERROR
    }
}

// ---------------------------------------------------------------------------
// check — the approval gate
// ---------------------------------------------------------------------------

/// Sudo calls this after the policy plugin accepts the command.
///
/// Returns 1 to approve, 0 to deny. Never returns -1 (error).
extern "C" fn check(
    command_info: *const *const c_char,
    run_argv: *const *const c_char,
    run_envp: *const *const c_char,
    _errstr: *const *const c_char,
) -> c_int {
    // No panics may cross the FFI boundary. Anything that panics denies.
    let result = catch_unwind(move || {
        // SAFETY: All three pointers are valid, NUL-terminated argv-style
        // arrays passed by sudo. They remain valid for the duration of this
        // call. Sudo guarantees non-NULL pointers for command_info, run_argv,
        // and run_envp when calling an approval plugin.
        match unsafe { gather_context_after_open(command_info, run_argv, run_envp) } {
            Some((info, state)) => run_hook(&info, &state),
            None => 0,
        }
    });

    result.unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Context extraction
// ---------------------------------------------------------------------------

/// Serialized sudo context, ready to hand to the hook child process.
struct SudoContext {
    /// Newline-separated `key=value` pairs from `command_info`, `user_info`,
    /// and `run_envp`. `run_argv` is appended as positional entries. The
    /// `meta.env_count` line lets the hook reject a payload from an older or
    /// incomplete plugin instead of signing a partial environment.
    payload: Vec<u8>,
    #[cfg(target_os = "linux")]
    username: String,
    #[cfg(target_os = "linux")]
    noninteractive: bool,
}

/// Consume identity from the immediately preceding successful `open` and
/// gather the remaining context passed to `check`.
///
/// # Safety
///
/// The three arrays must satisfy `gather_context`'s safety contract.
unsafe fn gather_context_after_open(
    command_info: *const *const c_char,
    run_argv: *const *const c_char,
    run_envp: *const *const c_char,
) -> Option<(SudoContext, OpenState)> {
    let state = OPEN_STATE.lock().ok()?.take()?;
    // SAFETY: The caller supplies the valid sudo arrays required below.
    let ctx = unsafe {
        gather_context(
            command_info,
            run_argv,
            run_envp,
            &state.user_info,
            state.session_env.as_deref(),
            state.reason_env.as_deref(),
            state.origin_env.as_ref(),
            state.noninteractive,
        )
    }?;
    Some((ctx, state))
}

/// Require a concrete invoking username and numeric uid. When duplicates are
/// present, the last value is authoritative because that is also how the hook
/// consumes the serialized key-value stream.
fn has_required_identity(info: &[(String, String)]) -> bool {
    let last_value = |key: &str| {
        info.iter()
            .rev()
            .find_map(|(candidate, value)| (candidate == key).then_some(value.as_str()))
    };

    last_value("user").is_some_and(|user| !user.is_empty())
        && last_value("uid").is_some_and(|uid| uid.parse::<u32>().is_ok())
}

/// Pull the session label out of a parsed environment (`submit_envp`,
/// already split into pairs). Bounded here to the same limits the hook's
/// `normalize_session_label` enforces — 64 characters, no control
/// characters, non-empty after trimming — so an oversized or malformed
/// value never reaches the hook at all rather than being silently dropped
/// downstream. Absent, empty, overlong, or control-character values all
/// yield `None`; the last matching entry wins, matching how every other
/// sudo array in this plugin is read.
fn extract_session_env(envp: &[(String, String)]) -> Option<String> {
    for name in SESSION_ENV_VARS {
        let value = envp
            .iter()
            .rev()
            .find_map(|(key, value)| (key == name).then_some(value.as_str()));
        if let Some(value) = value {
            let trimmed = value.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > 64
                || trimmed.chars().any(char::is_control)
            {
                continue;
            }
            return Some(trimmed.to_owned());
        }
    }
    None
}

/// Pull an optional agent-supplied explanation from `submit_envp`
/// (`OSHIOKI_REASON`), normalized to a single bounded line.
fn extract_reason_env(envp: &[(String, String)]) -> Option<String> {
    let value = envp
        .iter()
        .rev()
        .find_map(|(key, value)| (key == "OSHIOKI_REASON").then_some(value.as_str()))?;
    oshioki_protocol::normalize_reason(value)
}

/// Pull an optional origin session locator from `submit_envp`.
///
/// Explicit `OSHIOKI_SESSION_ORIGIN=<kind>:<target>` takes precedence so any custom
/// terminal, IDE, or agent harness can integrate without waiting for a plugin
/// release. Otherwise falls back to a small table of well-known terminal /
/// multiplexer env vars with strict syntax checks.
fn extract_origin_env(envp: &[(String, String)]) -> Option<oshioki_protocol::OriginRefV1> {
    let last_value = |name: &str| {
        envp.iter()
            .rev()
            .find_map(|(key, value)| (key == name).then_some(value.as_str()))
    };

    if let Some(raw) = last_value("OSHIOKI_SESSION_ORIGIN")
        && let Some((kind, target)) = raw.split_once(':')
    {
        let kind = kind.trim();
        let target = target.trim();
        if oshioki_protocol::valid_origin_kind(kind)
            && oshioki_protocol::valid_origin_target_for_kind(kind, target)
        {
            return Some(oshioki_protocol::OriginRefV1 {
                kind: kind.to_owned(),
                target: target.to_owned(),
            });
        }
    }

    if let Some(block) = last_value("REX_BLOCK").map(str::trim)
        && oshioki_protocol::valid_rex_block_target(block)
    {
        return Some(oshioki_protocol::OriginRefV1 {
            kind: "rex".to_owned(),
            target: block.to_owned(),
        });
    }
    if let Some(pane) = last_value("WEZTERM_PANE").map(str::trim)
        && !pane.is_empty()
        && pane.len() <= 32
        && pane.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(oshioki_protocol::OriginRefV1 {
            kind: "wezterm".to_owned(),
            target: pane.to_owned(),
        });
    }
    if let Some(win) = last_value("KITTY_WINDOW_ID").map(str::trim)
        && !win.is_empty()
        && win.len() <= 32
        && win.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(oshioki_protocol::OriginRefV1 {
            kind: "kitty".to_owned(),
            target: win.to_owned(),
        });
    }
    if let Some(pane) = last_value("TMUX_PANE").map(str::trim)
        && let Some(digits) = pane.strip_prefix('%')
        && !digits.is_empty()
        && digits.len() <= 32
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(oshioki_protocol::OriginRefV1 {
            kind: "tmux".to_owned(),
            target: pane.to_owned(),
        });
    }
    if let Some(session) = last_value("ITERM_SESSION_ID").map(str::trim)
        && oshioki_protocol::valid_origin_target(session)
        && session.contains(':')
    {
        return Some(oshioki_protocol::OriginRefV1 {
            kind: "iterm2".to_owned(),
            target: session.to_owned(),
        });
    }
    None
}

/// Collect all sudo arrays into a single payload we can pipe to the hook.
///
/// # Safety
///
/// `command_info`, `run_argv`, and `run_envp` must be valid, NUL-terminated
/// pointers to NUL-terminated `char *` arrays (standard argv-style). `user_info`
/// must be a validated copy captured by `open`. These conditions are guaranteed
/// by the sudo plugin ABI and `gather_context_after_open`.
#[allow(clippy::too_many_arguments)]
unsafe fn gather_context(
    command_info: *const *const c_char,
    run_argv: *const *const c_char,
    run_envp: *const *const c_char,
    user_info: &[(String, String)],
    session_env: Option<&str>,
    reason_env: Option<&str>,
    origin_env: Option<&oshioki_protocol::OriginRefV1>,
    noninteractive: bool,
) -> Option<SudoContext> {
    // SAFETY: command_info, run_argv, and run_envp are valid NUL-terminated
    // arrays guaranteed by the sudo plugin ABI.
    let info = unsafe { parse_sudo_array(command_info) }?;
    // SAFETY: same contract as above.
    let argv = unsafe { parse_sudo_argv(run_argv) }?;
    // SAFETY: same contract as above. Environment entries must contain `=`;
    // otherwise line framing would turn `NAME` into the different input
    // `NAME=`. A malformed effective environment is denied rather than
    // authenticated ambiguously.
    let envp = unsafe { parse_sudo_environment(run_envp) }?;

    let mut payload = Vec::new();

    // Keep info.* readable by the previous hook. Only sudo itself supplies
    // the caller's identity, and the policy's working folder takes priority.
    for (k, v) in &info {
        if !matches!(k.as_str(), "user" | "uid" | "tty") {
            push_kv(&mut payload, "info.", k, v);
        }
    }
    // Sudo changes to / inside the new root before applying a policy cwd.
    let has_cwd = info.iter().any(|(key, _)| key == "cwd");
    let jailed = info.iter().any(|(key, _)| key == "chroot");
    if jailed && !has_cwd {
        push_kv(&mut payload, "info.", "cwd", "/");
    }
    for (k, v) in user_info {
        push_kv(&mut payload, "caller.", k, v);
        if matches!(k.as_str(), "user" | "uid" | "tty") || (k == "cwd" && !has_cwd && !jailed) {
            push_kv(&mut payload, "info.", k, v);
        }
    }
    // argv is positional — write each entry unambiguously. This binds the
    // exact command-line arguments to the approval. A positional encoding
    // cannot collide with the k=v lines for info/envp.
    for (i, value) in argv.iter().enumerate() {
        let key = format!("argv.{}", i + 1); // 1-based for readability
        push_kv(&mut payload, "", &key, value);
    }
    // The complete effective environment crosses into the approval. The
    // protocol's finite `is_approval_env` classification is display policy
    // only; it must never decide which execution bytes are authenticated.
    for (k, v) in &envp {
        push_kv(&mut payload, "env.", k, v);
    }
    // The session label, if any, is carried under its own `session.` prefix
    // rather than `env.`: it comes from `submit_envp` (the invoking user's
    // environment before sudoers `env_reset`), not from `run_envp` (the
    // environment the command actually executes with). Mixing the two
    // prefixes would let a display-only label masquerade as part of the
    // authenticated execution environment.
    if let Some(value) = session_env {
        push_kv(&mut payload, "session.", "OSHIOKI_SESSION", value);
    }
    if let Some(value) = reason_env {
        push_kv(&mut payload, "session.", "OSHIOKI_REASON", value);
    }
    if let Some(origin) = origin_env {
        push_kv(
            &mut payload,
            "session.",
            "OSHIOKI_ORIGIN_KIND",
            &origin.kind,
        );
        push_kv(
            &mut payload,
            "session.",
            "OSHIOKI_ORIGIN_TARGET",
            &origin.target,
        );
    }
    // These markers are part of the private plugin-to-hook framing, not the
    // v1 request wire format. Both sides require the version and environment
    // attestation so an artifact mix cannot silently reintroduce partial
    // environment behavior.
    push_kv(
        &mut payload,
        "meta.",
        "protocol_version",
        &PRIVATE_PLUGIN_HOOK_PROTOCOL_VERSION.to_string(),
    );
    push_kv(&mut payload, "meta.", "env_complete", "1");
    push_kv(&mut payload, "meta.", "env_count", &envp.len().to_string());

    #[cfg(target_os = "linux")]
    let username = user_info
        .iter()
        .rev()
        .find_map(|(key, value)| (key == "user").then_some(value.clone()))?;
    #[cfg(not(target_os = "linux"))]
    let _ = noninteractive;
    Some(SudoContext {
        payload,
        #[cfg(target_os = "linux")]
        username,
        #[cfg(target_os = "linux")]
        noninteractive,
    })
}

// ---------------------------------------------------------------------------
// Sudo array parser
// ---------------------------------------------------------------------------

/// Walk a NUL-terminated `char **` array and split each entry on the first `=`
/// into a (key, value) pair.
///
/// # Safety
///
/// `arr` must point to a valid, NUL-terminated array of NUL-terminated C
/// strings. The caller must ensure the data lives for the duration of the
/// call.
unsafe fn parse_sudo_array(arr: *const *const c_char) -> Option<Vec<(String, String)>> {
    // SAFETY: The caller provides the same valid, NUL-terminated array
    // required by parse_sudo_argv.
    Some(
        unsafe { parse_sudo_argv(arr) }?
            .into_iter()
            .map(|item| match item.find('=') {
                Some(separator) => (
                    item[..separator].to_string(),
                    item[separator + 1..].to_string(),
                ),
                None => (item, String::new()),
            })
            .collect(),
    )
}

/// Walk a NUL-terminated `char **` environment array, keeping only the
/// entries this plugin can interpret.
///
/// Unlike every other sudo array the plugin reads, `submit_envp` is the
/// invoking user's pre-`env_reset` environment: it is neither signed nor
/// forwarded, and only [`SESSION_ENV_VARS`] is read out of it. An entry that
/// is not single-line valid UTF-8, or that carries no `=`, therefore cannot
/// affect the approval payload and is skipped instead of denying the whole
/// request. The values that do survive are still validated by
/// [`extract_session_env`] before anything reaches the hook.
///
/// # Safety
///
/// `arr` has the same valid sudo array contract as [`parse_sudo_array`].
unsafe fn parse_sudo_env_lenient(arr: *const *const c_char) -> Vec<(String, String)> {
    let mut items = Vec::new();
    if arr.is_null() {
        return items;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: `arr.add(i)` stays within the array bounds because the
        // array is NUL-terminated (sudo ABI guarantee). We read only one
        // pointer at a time and stop at the first NULL.
        let ptr = unsafe { *arr.add(i) };
        if ptr.is_null() {
            break;
        }
        i += 1;
        // SAFETY: `ptr` is a valid, NUL-terminated C string that lives as
        // long as the array does (borrowed from sudo's memory).
        let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
        // `OSHIOKI_REASON` may arrive with line breaks from an agent; fold
        // CR/LF to spaces safely here so it never injects a `key=value\n` line
        // into the plugin-to-hook framing while still surviving extraction.
        if let Some(rest) = bytes.strip_prefix(b"OSHIOKI_REASON=") {
            if let Ok(value) = std::str::from_utf8(rest)
                && let Some(normalized) = oshioki_protocol::normalize_reason(value)
            {
                items.push(("OSHIOKI_REASON".to_owned(), normalized));
            }
            continue;
        }
        if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
            continue;
        }
        let Ok(entry) = std::str::from_utf8(bytes) else {
            continue;
        };
        if let Some((key, value)) = entry.split_once('=') {
            items.push((key.to_owned(), value.to_owned()));
        }
    }
    items
}

/// Parse the effective environment while retaining its original order and
/// duplicate names. Every entry must have an equals sign so the line-framed
/// plugin-to-hook payload can reconstruct its bytes exactly.
///
/// # Safety
///
/// `arr` has the same valid sudo array contract as [`parse_sudo_array`].
unsafe fn parse_sudo_environment(arr: *const *const c_char) -> Option<Vec<(String, String)>> {
    // SAFETY: the caller supplies sudo's valid NUL-terminated array.
    unsafe { parse_sudo_argv(arr) }?
        .into_iter()
        .map(|item| {
            item.split_once('=')
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Walk a NUL-terminated `char **` array without interpreting its entries.
///
/// Unlike sudo's context and environment arrays, `run_argv` contains plain
/// positional strings rather than `key=value` pairs.
///
/// # Safety
///
/// `arr` must point to a valid, NUL-terminated array of NUL-terminated C
/// strings. The caller must ensure the data lives for the duration of the
/// call.
unsafe fn parse_sudo_argv(arr: *const *const c_char) -> Option<Vec<String>> {
    let mut items = Vec::new();
    if arr.is_null() {
        return Some(items);
    }
    let mut i = 0usize;
    loop {
        // SAFETY: `arr.add(i)` stays within the array bounds because the
        // array is NUL-terminated (sudo ABI guarantee). We read only one
        // pointer at a time and stop at the first NULL.
        let ptr = unsafe { *arr.add(i) };
        if ptr.is_null() {
            break;
        }
        // SAFETY: `ptr` is a valid, NUL-terminated C string that lives as
        // long as the array does (borrowed from sudo's memory).
        let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
        // The child protocol is line-framed UTF-8. Replacing invalid bytes or
        // line delimiters would let distinct sudo inputs produce the same
        // approval payload, so unsupported values must deny the request.
        if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
            return None;
        }
        let value = std::str::from_utf8(bytes).ok()?;
        items.push(value.to_owned());
        i += 1;
    }
    Some(items)
}

// ---------------------------------------------------------------------------
// Payload builder
// ---------------------------------------------------------------------------

/// Append one `<prefix><key>=<value>\n` line to the payload buffer.
///
/// Callers validate that `value` contains no line delimiters before reaching
/// this framing layer.
fn push_kv(buf: &mut Vec<u8>, prefix: &str, key: &str, value: &str) {
    buf.extend_from_slice(prefix.as_bytes());
    buf.extend_from_slice(key.as_bytes());
    buf.push(b'=');
    buf.extend_from_slice(value.as_bytes());
    buf.push(b'\n');
}

// ---------------------------------------------------------------------------
// Hook runner — fork, exec, pipe, wait
// ---------------------------------------------------------------------------

/// Full path to the helper binary.
const HOOK_PATH: &str = "/usr/local/sbin/oshioki";

/// Argument vector passed to the hook.
const HOOK_PROTOCOL_ARG: &str = "--plugin-protocol-version=2";
const HOOK_ARGV: &[&str] = &["oshioki", "check", HOOK_PROTOCOL_ARG];

/// Fork the hook and wait for its verdict. On Linux, a cancellable password/PAM
/// attempt races the hook. Hook status 0 approves, status 1 explicitly denies,
/// and status 2 means that the approval transport was unavailable, leaving the
/// password branch eligible to win. A hook that could not be started or
/// executed is unavailable too; see [`hook_result`].
fn run_hook(ctx: &SudoContext, state: &OpenState) -> c_int {
    INTERRUPTED.store(false, Ordering::Relaxed);
    let Some(_signals) = InterruptGuard::install() else {
        return 0;
    };
    // A hook that cannot be started (pipe or fork failure) asked no device.
    // It races as unavailable, so the password lane still decides.
    let mut hook = spawn_hook(ctx).unwrap_or(HookChild {
        pid: None,
        stderr: None,
    });

    #[cfg(target_os = "linux")]
    return run_hook_with_password(ctx, &mut hook, state);

    #[cfg(target_os = "macos")]
    run_hook_then_password(&mut hook, || mac_password(state, open_tty_for_password))
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn interrupt_handler(_signal: c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

/// Saves and restores the complete `SIGINT` disposition — handler, flags and
/// blocked-signal mask — around the approval wait.
///
/// `signal()` only exchanges the handler pointer. glibc's `signal()` has BSD
/// semantics, so it does not drop `SA_RESTART` on its own -- it re-applies it
/// on every install and restore. What it silently loses is the
/// blocked-signal mask and any non-`SA_RESTART` flag the caller had
/// installed. `SA_SIGINFO` is the dangerous case: restoring through
/// `signal()` can leave a three-argument `sa_sigaction` handler installed as
/// a one-argument `sa_handler`, which is called with the wrong signature.
/// `sigaction()` reads and writes the whole `struct sigaction`, so the saved
/// value here is byte-for-byte what gets reinstalled.
///
/// This guard always installs with `sa_flags = 0` (no `SA_RESTART`), so a
/// blocking syscall in the race loop below can return `EINTR` while a signal
/// is pending; every such call site already checks for and handles `EINTR`.
///
/// This is RAII specifically so every exit path out of the guarded section —
/// approval, explicit denial, cancellation, timeout, or an early return on
/// error — restores the disposition via `Drop` (under test, this also covers
/// an unwinding panic; the shipped binary builds with `panic = "abort"`, so
/// unwinding does not apply there).
struct InterruptGuard {
    previous: libc::sigaction,
}

impl InterruptGuard {
    fn install() -> Option<Self> {
        // SAFETY: `action` is stack-local and fully initialized before
        // `sigaction` reads it. `previous` starts uninitialized, but
        // `sigaction` fully writes `oldact` on a zero return, and
        // `assume_init` below is reached only after that success. The
        // handler only performs an atomic store, which is
        // async-signal-safe. The previous disposition is restored on drop.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = interrupt_handler as *const () as libc::sighandler_t;
            if libc::sigemptyset(&raw mut action.sa_mask) != 0 {
                return None;
            }
            action.sa_flags = 0;

            let mut previous = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            if libc::sigaction(libc::SIGINT, &raw const action, previous.as_mut_ptr()) != 0 {
                return None;
            }
            Some(Self {
                previous: previous.assume_init(),
            })
        }
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        // SAFETY: `self.previous` is the exact disposition captured by
        // `install` before this guard replaced it.
        unsafe {
            let _ = libc::sigaction(libc::SIGINT, &raw const self.previous, std::ptr::null_mut());
        }
    }
}

/// Read a bounded service file, discarding comments before UTF-8 validation.
fn service_file(dirs: &[&std::path::Path], service: &str) -> Option<Vec<u8>> {
    for dir in dirs {
        let path = dir.join(service);
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() <= 256 * 1024 => {
                return std::fs::read(path).ok();
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    None
}

fn pam_line(line: &[u8]) -> Option<&str> {
    let body = line.split(|&b| b == b'#').next()?;
    std::str::from_utf8(body).ok().filter(|s| !s.contains('\0'))
}

// Apple's checkpw uses use_first_pass and cannot collect a password.
// Accept only the login rules that require Open Directory. Never invoke a
// custom authenticator, even if a later rule would require a password too.
#[cfg(any(target_os = "macos", test))]
fn password_only_login(contents: &[u8]) -> bool {
    let mut auth = false;
    let mut account = false;
    for physical in contents.split(|&b| b == b'\n') {
        let Some(line) = pam_line(physical) else {
            return false;
        };
        if line.contains('\\') {
            return false;
        }
        let mut words = line.split_ascii_whitespace();
        let Some(kind) = words.next() else { continue };
        let control = words.next();
        let module = words.next();
        match (kind, control, module) {
            ("auth", Some("required"), Some("pam_opendirectory.so")) if !auth => {
                if !words.all(|option| option == "try_first_pass") {
                    return false;
                }
                auth = true;
            }
            ("account", Some("required"), Some("pam_opendirectory.so")) if !account => {
                account = true;
            }
            ("auth", Some("optional"), Some("pam_krb5.so" | "pam_ntlm.so" | "pam_mount.so"))
            | ("account", Some("required"), Some("pam_nologin.so"))
            | ("session" | "password", _, _) => {}
            _ => return false,
        }
    }
    auth && account
}

#[cfg(any(target_os = "linux", test))]
fn inspect_service(dirs: &[&std::path::Path], name: &'static CStr) -> Option<&'static CStr> {
    // Without auth lines PAM can inherit "other", which we didn't inspect.
    scan_pam_service(dirs, name.to_str().ok()?, 0, &mut 64)?.then_some(name)
}

#[cfg(any(target_os = "linux", test))]
/// Linux-PAM consults the machine directory first, then the vendor one.
/// Includes are service names, even in a file read from the vendor directory.
/// An absolute include is a path. Limit both recursion and total work, so
/// cycles and repeated references cannot keep sudo busy indefinitely.
fn scan_pam_service(
    dirs: &[&std::path::Path],
    service: &str,
    depth: usize,
    remaining: &mut usize,
) -> Option<bool> {
    if depth > 16 || *remaining == 0 || service.is_empty() {
        return None;
    }
    *remaining -= 1;
    let contents = service_file(dirs, service)?;
    let mut has_auth = false;
    let mut line = String::new();
    for physical in contents.split_inclusive(|&b| b == b'\n') {
        let part = pam_line(physical)?.trim_end();
        if let Some(prefix) = part.strip_suffix('\\') {
            line.push_str(prefix);
            line.push(' ');
            continue;
        }
        line.push_str(part);
        let mut fields = line.as_str();
        if !fields.trim().is_empty() {
            let kind = pam_word(&mut fields)?;
            let kind = kind.strip_prefix('-').unwrap_or(kind);
            if kind.eq_ignore_ascii_case("@include") {
                has_auth |= scan_pam_service(dirs, pam_word(&mut fields)?, depth + 1, remaining)?;
            } else if kind.eq_ignore_ascii_case("auth") {
                let control = pam_word(&mut fields)?;
                let module = pam_word(&mut fields)?;
                if control.eq_ignore_ascii_case("include")
                    || control.eq_ignore_ascii_case("substack")
                {
                    has_auth |= scan_pam_service(dirs, module, depth + 1, remaining)?;
                } else {
                    if module.to_ascii_lowercase().contains("liboshioki_pam") {
                        return None;
                    }
                    has_auth = true;
                }
            }
        }
        line.clear();
    }
    line.is_empty().then_some(has_auth)
}

/// A bracketed control or argument is one field, even with embedded spaces.
#[cfg(any(target_os = "linux", test))]
fn pam_word<'a>(fields: &mut &'a str) -> Option<&'a str> {
    let text = fields.trim_start();
    let (word, rest) = if let Some(bracketed) = text.strip_prefix('[') {
        bracketed.split_once(']')?
    } else {
        text.split_at(text.find(char::is_whitespace).unwrap_or(text.len()))
    };
    *fields = rest;
    (!word.is_empty() && !word.contains(['\\', '\0', '"', '\''])).then_some(word)
}

fn invoking_uid(state: &OpenState) -> Option<u32> {
    state
        .user_info
        .iter()
        .rev()
        .find(|(key, _)| key == "uid")?
        .1
        .parse()
        .ok()
}

#[cfg(target_os = "macos")]
fn password_service() -> Option<&'static CStr> {
    if service_file(&[std::path::Path::new("/etc/pam.d")], "login")
        .is_some_and(|file| password_only_login(&file))
    {
        Some(c"login")
    } else {
        warn_auth(c"[sudo/oshioki] no verified password-only login service. Local fallback unavailable.\n");
        None
    }
}

#[cfg(target_os = "linux")]
fn password_service() -> Option<&'static CStr> {
    use std::path::Path;
    let dirs = &[
        Path::new("/etc/pam.d"),
        Path::new("/usr/lib/pam.d"),
        Path::new("/usr/etc/pam.d"),
    ];
    if let Some(service) = inspect_service(dirs, c"sudo") {
        return Some(service);
    }
    // Never submit a password to an unresolved or contextual sudo stack.
    // A separately checked login stack can still verify the caller. Require
    // it to actually request the password as well as accept the account.
    warn_auth(c"[sudo/oshioki] contextual or unresolved sudo PAM stack; checking login PAM for password fallback\n");
    if let Some(service) = inspect_service(dirs, c"login") {
        Some(service)
    } else {
        warn_auth(
            c"[sudo/oshioki] cannot verify login PAM either; password fallback unavailable\n",
        );
        None
    }
}

fn warn_auth(reason: &CStr) {
    write_fd(libc::STDERR_FILENO, reason.to_bytes());
    // SAFETY: the format and argument are live NUL-terminated strings.
    unsafe {
        libc::syslog(
            libc::LOG_AUTHPRIV | libc::LOG_WARNING,
            c"%s".as_ptr(),
            reason.as_ptr(),
        );
    }
}

#[cfg(target_os = "linux")]
fn run_hook_with_password(ctx: &SudoContext, hook: &mut HookChild, state: &OpenState) -> c_int {
    let mut password = if ctx.noninteractive {
        None
    } else {
        invoking_uid(state).and_then(|uid| spawn_password_process(&ctx.username, uid))
    };
    let deadline = std::time::Instant::now() + PASSWORD_RACE_TIMEOUT;
    let mut hook_done = false;
    let mut hook_result = None;
    let mut password_done = password.is_none();
    let mut password_result = None;

    loop {
        if INTERRUPTED.load(Ordering::Relaxed) {
            cancel_hook(hook);
            drain_hook_stderr(hook, password.as_mut());
            cancel_password(password.take(), true);
            return 0;
        }
        if std::time::Instant::now() >= deadline {
            cancel_hook(hook);
            drain_hook_stderr(hook, password.as_mut());
            cancel_password(password.take(), true);
            return 0;
        }
        drain_password_ready(password.as_mut());
        drain_hook_stderr(hook, password.as_mut());
        if !hook_done && let Some(result) = reap_hook(hook, true) {
            hook_done = true;
            hook_result = Some(result);
            drain_hook_stderr(hook, password.as_mut());
            match result {
                HookResult::Approved => {
                    cancel_password(password.take(), true);
                    return 1;
                }
                HookResult::Denied | HookResult::Failed => {
                    cancel_password(password.take(), true);
                    return 0;
                }
                HookResult::Unavailable => {}
            }
        }

        if !password_done
            && let Some(worker) = &mut password
            && let Some(result) = reap_password(worker)
        {
            password_done = true;
            password_result = Some(result);
            if matches!(result, PasswordResult::Rejected) {
                write_fd(libc::STDERR_FILENO, b"[sudo/oshioki] password rejected\n");
            }
        }

        if matches!(password_result, Some(PasswordResult::Approved)) {
            // The hook is inspected first on every loop, so an explicit deny
            // that has already completed always defeats a password result.
            if matches!(hook_result, Some(HookResult::Denied | HookResult::Failed)) {
                cancel_password(password.take(), false);
                return 0;
            }
            cancel_hook(hook);
            cancel_password(password.take(), false);
            audit_password_fallback(&ctx.username);
            return 1;
        }

        if hook_done && password_done {
            cancel_password(password.take(), true);
            return 0;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "macos")]
fn run_hook_then_password(hook: &mut HookChild, authenticate: impl FnOnce() -> bool) -> c_int {
    let deadline = std::time::Instant::now() + PASSWORD_RACE_TIMEOUT;
    loop {
        if INTERRUPTED.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline {
            // Reaping after cancellation can still return a completed
            // denial. Never overwrite it with a timeout.
            let result = cancel_hook(hook);
            drain_hook_stderr(hook, None);
            return finish_hook(result, authenticate);
        }
        drain_hook_stderr(hook, None);
        if let Some(result) = reap_hook(hook, true) {
            drain_hook_stderr(hook, None);
            return finish_hook(result, authenticate);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "macos")]
fn finish_hook(result: HookResult, authenticate: impl FnOnce() -> bool) -> c_int {
    if INTERRUPTED.load(Ordering::Relaxed) {
        return 0;
    }
    match result {
        HookResult::Approved => 1,
        HookResult::Denied => 0,
        HookResult::Unavailable | HookResult::Failed => {
            i32::from(authenticate() && !INTERRUPTED.load(Ordering::Relaxed))
        }
    }
}

#[cfg(target_os = "macos")]
fn mac_password(
    state: &OpenState,
    open_tty: impl FnOnce() -> Option<(OwnedFd, libc::termios)>,
) -> bool {
    if state.noninteractive {
        warn_auth(c"[sudo/oshioki] non-interactive sudo; no password fallback\n");
        return false;
    }
    let Some((tty, _)) = open_tty() else {
        warn_auth(c"[sudo/oshioki] no foreground terminal for password fallback\n");
        return false;
    };
    let Some((_, username)) = state.user_info.iter().rev().find(|(key, _)| key == "user") else {
        return false;
    };
    let tty_name = resolve_tty_name(tty.as_raw_fd()).unwrap_or_else(fallback_tty_name);
    let Some(uid) = invoking_uid(state) else {
        return false;
    };
    if pam::authenticate(username, uid, &tty_name, &|message| {
        pam::prompt_password(state.conversation, message)
    }) == PasswordResult::Approved
    {
        audit_password_fallback(username);
        true
    } else {
        warn_auth(c"[sudo/oshioki] local authentication failed\n");
        false
    }
}

fn audit_password_fallback(username: &str) {
    let Ok(format) = CString::new("[oshioki] local PAM authentication approved for %s") else {
        return;
    };
    let Ok(user) = CString::new(username) else {
        return;
    };
    // SAFETY: both C strings are NUL-terminated and contain no user-provided
    // format directives. Only the invoking username is included; no command
    // or password enters the audit record.
    unsafe {
        libc::syslog(
            libc::LOG_AUTHPRIV | libc::LOG_INFO,
            format.as_ptr(),
            user.as_ptr(),
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HookResult {
    Approved,
    Denied,
    Unavailable,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PasswordResult {
    Approved,
    Rejected,
    Unavailable,
    #[cfg(target_os = "linux")]
    Failed,
}

struct HookChild {
    pid: Option<nix::unistd::Pid>,
    stderr: Option<OwnedFd>,
}

#[cfg(target_os = "linux")]
struct PasswordWorker {
    pid: Option<nix::unistd::Pid>,
    tty: OwnedFd,
    saved_termios: libc::termios,
    terminal_needs_flush: bool,
    ready: Option<OwnedFd>,
    prompt: Vec<u8>,
    pending: Vec<u8>,
    prompt_ready: bool,
}

/// Walk from root so we never follow a link or trust a child of a writable
/// directory. Match the PAM module's rule, including its executable checks.
fn helper_path_secure(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let mut current = std::path::PathBuf::new();
    for component in path.components() {
        current.push(component);
        let Ok(meta) = std::fs::symlink_metadata(&current) else {
            return false;
        };
        if !secure_component(meta.uid(), meta.mode(), current == path) {
            return false;
        }
    }
    path.is_absolute()
}

fn secure_component(uid: u32, mode: u32, helper: bool) -> bool {
    if uid != 0 || mode & 0o022 != 0 {
        return false;
    }
    let kind = mode & 0o170_000;
    if helper {
        kind == 0o100_000 && mode & 0o111 != 0 && mode & 0o6000 == 0
    } else {
        kind == 0o040_000
    }
}

/// Spawn the hook, feed its context, and return its verified child identity.
/// The parent owns the returned pid and must reap it on every path.
fn spawn_hook(ctx: &SudoContext) -> Option<HookChild> {
    if !helper_path_secure(std::path::Path::new(HOOK_PATH)) {
        warn_auth(c"[sudo/oshioki] missing or unsafe /usr/local/sbin/oshioki; check root ownership, permissions and symlinks on the helper and its parents\n");
        return None;
    }
    let path = CString::new(HOOK_PATH).expect("hook path contains no NUL");
    let arg0 = CString::new(HOOK_ARGV[0]).expect("argv[0] contains no NUL");
    let arg1 = CString::new(HOOK_ARGV[1]).expect("argv[1] contains no NUL");
    let arg2 = CString::new(HOOK_ARGV[2]).expect("argv[2] contains no NUL");
    let hook_args: [&CStr; 3] = [arg0.as_c_str(), arg1.as_c_str(), arg2.as_c_str()];
    let child = spawn_hook_with(&ctx.payload, path.as_c_str(), &hook_args);
    if child.is_none() {
        warn_auth(c"[sudo/oshioki] could not start the approval hook\n");
    }
    child
}

/// The child's entire environment. Sudo hands the plugin the invoking user's
/// environment, and the hook runs as root, so nothing of it may cross into
/// the hook: no `OSHIOKI_CONFIG_DIR`, `HOME`/`CURL_HOME` (curl config),
/// `SSL_CERT_*`, proxies, or key-log paths. The PAM module does the same
/// with an empty environment; the hook uses absolute paths throughout.
const HOOK_ENV: &str = "PATH=/usr/bin:/bin";

fn spawn_hook_with(payload: &[u8], path: &CStr, hook_args: &[&CStr]) -> Option<HookChild> {
    use nix::unistd::{ForkResult, chdir, execve, fork};

    // Allocate before fork; the child only calls async-signal-safe functions.
    let hook_env = CString::new(HOOK_ENV).expect("hook environment contains no NUL");
    let hook_envp: [&CStr; 1] = [hook_env.as_c_str()];
    let root = c"/";

    // Build the stdin and stderr pipes before forking so the child inherits
    // both. The parent forwards only stderr, leaving command stdout alone.
    let (read_fd, write_fd) = nix::unistd::pipe().ok()?;
    let Ok((stderr_read, stderr_write)) = nix::unistd::pipe() else {
        drop(read_fd);
        drop(write_fd);
        return None;
    };

    // SAFETY: After fork(), only the child runs in the child branch. The
    // parent keeps its memory; the child gets a copy-on-write snapshot. We
    // never touch the parent's memory from the child's exec path.
    match unsafe { fork() } {
        Ok(ForkResult::Parent { child }) => {
            // Extract raw FD for File::from_raw_fd. We own the OwnedFd and
            // convert it to prevent double-close.
            let raw_write = write_fd.into_raw_fd();
            // SAFETY: raw_write is a valid, open file descriptor we own.
            let mut w = unsafe { std::fs::File::from_raw_fd(raw_write) };
            let _ = w.write_all(payload);
            let _ = w.flush();
            drop(w); // close write end so child sees EOF

            // Close read end in the parent (safe: we own it).
            drop(read_fd);
            drop(stderr_write);
            set_nonblocking(stderr_read.as_raw_fd());

            Some(HookChild {
                pid: Some(child),
                stderr: Some(stderr_read),
            })
        }
        Ok(ForkResult::Child) => {
            // Extract raw FDs for the unsafe fd operations below.
            let raw_read = read_fd.into_raw_fd();
            let raw_write = write_fd.into_raw_fd();
            let raw_stderr_read = stderr_read.into_raw_fd();
            let raw_stderr_write = stderr_write.into_raw_fd();

            // Replace stdin with the read end of the pipe.
            let _ = nix::unistd::dup2(raw_read, 0);
            let _ = nix::unistd::close(raw_read);
            let _ = nix::unistd::close(raw_write);
            let _ = nix::unistd::dup2(raw_stderr_write, 2);
            let _ = nix::unistd::close(raw_stderr_read);
            let _ = nix::unistd::close(raw_stderr_write);
            reset_child_signals();
            // Start in `/` so no caller-chosen working directory is
            // inherited; the hook resolves every path absolutely.
            let _ = chdir(root);

            let _ = execve(path, hook_args, &hook_envp);
            // If execve returns, it failed. Exit with `HOOK_EXEC_FAILED`, which
            // the parent maps to unavailable (the password lane stays open),
            // without running sudo's atexit handlers or flushing its stdio
            // buffers from this forked copy.
            // SAFETY: _exit is async-signal-safe and never returns.
            unsafe { libc::_exit(127) }
        }
        Err(_) => {
            // fork failed; OwnedFd drop closes both ends.
            drop(read_fd);
            drop(write_fd);
            drop(stderr_read);
            drop(stderr_write);
            None
        }
    }
}

fn set_nonblocking(fd: RawFd) {
    // SAFETY: fd is an open descriptor owned by the caller. The existing file
    // status flags are preserved while adding O_NONBLOCK.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

/// The status `spawn_hook`'s forked child exits with when `execvp` fails:
/// the hook binary is missing or not executable.
const HOOK_EXEC_FAILED: i32 = 127;

/// Maps the hook's exit to the password race. Only an explicit denial (1)
/// or an unexpected exit code beats a password. A hook that never ran because
/// it could not be executed (127), or that was terminated by a signal or
/// abort, reached no verified denial, so it is unavailable like exit 2 and
/// leaves the password lane alive; the PAM module treats spawn failure and
/// signal death the same way.
fn hook_result(status: nix::sys::wait::WaitStatus) -> HookResult {
    match status {
        nix::sys::wait::WaitStatus::Exited(_, 0) => HookResult::Approved,
        nix::sys::wait::WaitStatus::Exited(_, 1) => HookResult::Denied,
        #[cfg(target_os = "macos")]
        nix::sys::wait::WaitStatus::Signaled(_, nix::sys::signal::Signal::SIGINT, _)
        | nix::sys::wait::WaitStatus::Exited(_, 130) => HookResult::Denied,
        nix::sys::wait::WaitStatus::Exited(_, 2 | HOOK_EXEC_FAILED)
        | nix::sys::wait::WaitStatus::Signaled(_, _, _) => HookResult::Unavailable,
        _ => HookResult::Failed,
    }
}

/// Reap the child, optionally without blocking. The pid came directly from
/// `fork`, so this cannot target an unrelated process.
///
/// A hook with no pid at this point was never started (`run_hook` builds one
/// when the pipes or the fork fail); the race loops only reap a child they
/// have not already reaped, so this is the only way to get here without a
/// pid. It is unavailable: no device was asked.
fn reap_hook(hook: &mut HookChild, nohang: bool) -> Option<HookResult> {
    use nix::sys::wait::{WaitPidFlag, waitpid};
    let Some(pid) = hook.pid else {
        return Some(HookResult::Unavailable);
    };
    let flags = nohang.then_some(WaitPidFlag::WNOHANG);
    match waitpid(pid, flags) {
        Ok(nix::sys::wait::WaitStatus::StillAlive) | Err(nix::errno::Errno::EINTR) => None,
        Ok(status) => {
            hook.pid = None;
            Some(hook_result(status))
        }
        Err(_) => {
            // ECHILD and other wait errors mean this child cannot be
            // accounted for. Keep the fail-closed result, but do not reuse
            // the pid in a later kill call.
            hook.pid = None;
            Some(HookResult::Failed)
        }
    }
}

fn write_fd(fd: RawFd, bytes: &[u8]) {
    let mut offset = 0;
    while offset < bytes.len() {
        // SAFETY: fd is an open descriptor owned by the caller and the slice
        // remains valid for the duration of this write.
        let written =
            unsafe { libc::write(fd, bytes[offset..].as_ptr().cast(), bytes.len() - offset) };
        if written > 0 {
            offset += usize::try_from(written).unwrap_or(0);
        } else if written < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
        {
            // Retry after the signal interrupted the write.
        } else {
            return;
        }
    }
}

#[cfg(target_os = "linux")]
fn drain_password_ready(worker: Option<&mut PasswordWorker>) {
    let Some(worker) = worker else {
        return;
    };
    let Some(ready_fd) = worker.ready.as_ref().map(std::os::fd::AsRawFd::as_raw_fd) else {
        return;
    };
    let mut bytes = [0u8; 512];
    loop {
        // SAFETY: bytes is writable storage and ready is an open pipe
        // descriptor owned by this process.
        let read = unsafe { libc::read(ready_fd, bytes.as_mut_ptr().cast(), bytes.len()) };
        if read > 0 {
            let read = usize::try_from(read).expect("positive ready-pipe read length");
            // NUL ends a prompt. An empty frame stops redraws after input.
            for &byte in &bytes[..read] {
                if byte == 0 {
                    worker.prompt_ready = !worker.pending.is_empty() && worker.pid.is_some();
                    std::mem::swap(&mut worker.prompt, &mut worker.pending);
                    worker.pending.clear();
                } else if worker.pending.len() < 512 {
                    worker.pending.push(byte);
                }
            }
            // Drain all queued state transitions before forwarding hook output
            // so a submitted password cannot be followed by a redraw.
            continue;
        }
        if read == 0 {
            worker.ready = None;
            worker.prompt_ready = false;
        } else {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if error.raw_os_error() != Some(libc::EAGAIN)
                && error.raw_os_error() != Some(libc::EWOULDBLOCK)
            {
                worker.ready = None;
                worker.prompt_ready = false;
            }
        }
        break;
    }
}

#[cfg(target_os = "linux")]
fn redraw_password_prompt(worker: &mut PasswordWorker) {
    if worker.prompt_ready && worker.pid.is_some() && worker.ready.is_some() {
        write_fd(worker.tty.as_raw_fd(), &worker.prompt);
    }
}

fn drain_hook_stderr(
    hook: &mut HookChild,
    #[cfg(target_os = "linux")] password: Option<&mut PasswordWorker>,
    #[cfg(not(target_os = "linux"))] _password: Option<&mut ()>,
) {
    #[cfg(target_os = "linux")]
    let mut output_seen = false;
    let Some(stderr_fd) = hook.stderr.as_ref().map(std::os::fd::AsRawFd::as_raw_fd) else {
        return;
    };
    loop {
        let mut bytes = [0u8; 4096];
        // SAFETY: bytes is writable storage and stderr is an open pipe
        // descriptor owned by this process.
        let read = unsafe { libc::read(stderr_fd, bytes.as_mut_ptr().cast(), bytes.len()) };
        if read > 0 {
            let read = usize::try_from(read).unwrap_or(0);
            // The hook sanitizes its own diagnostics. Forward the bytes to the
            // original stderr only; command stdout remains untouched.
            write_fd(libc::STDERR_FILENO, &bytes[..read]);
            #[cfg(target_os = "linux")]
            {
                output_seen = true;
            }
            continue;
        }
        if read == 0 {
            hook.stderr = None;
        } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN)
            && std::io::Error::last_os_error().raw_os_error() != Some(libc::EWOULDBLOCK)
        {
            hook.stderr = None;
        }
        break;
    }
    #[cfg(target_os = "linux")]
    if output_seen && let Some(worker) = password {
        drain_password_ready(Some(&mut *worker));
        redraw_password_prompt(worker);
    }
}

fn cancel_hook(hook: &mut HookChild) -> HookResult {
    if let Some(pid) = hook.pid {
        // SAFETY: pid was returned by fork and has not been reaped yet.
        unsafe { libc::kill(pid.as_raw(), libc::SIGTERM) };
        reap_after_signal_hook(hook)
    } else {
        HookResult::Unavailable
    }
}

const CHILD_TERM_GRACE: Duration = Duration::from_millis(250);

fn reap_after_signal_hook(hook: &mut HookChild) -> HookResult {
    let deadline = std::time::Instant::now() + CHILD_TERM_GRACE;
    while hook.pid.is_some() && std::time::Instant::now() < deadline {
        if let Some(result) = reap_hook(hook, true) {
            return result;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let Some(pid) = hook.pid else {
        return HookResult::Unavailable;
    };
    // A child that ignores TERM cannot be allowed to hold sudo indefinitely.
    // The pid was retained from fork and is still unreaped, so this kill is
    // scoped to the hook child rather than an unrelated process.
    unsafe { libc::kill(pid.as_raw(), libc::SIGKILL) };
    loop {
        if let Some(result) = reap_hook(hook, false) {
            return result;
        }
    }
}

#[cfg(target_os = "linux")]
fn cancel_password(worker: Option<PasswordWorker>, flush_input: bool) {
    if let Some(worker) = worker {
        if let Some(pid) = worker.pid {
            // SAFETY: pid was returned by fork and has not been reaped yet.
            unsafe { libc::kill(pid.as_raw(), libc::SIGTERM) };
            reap_after_signal_password(pid);
        }
        // The parent keeps an independent tty descriptor and termios
        // snapshot. Restore echo and flush partially typed input even when
        // PAM is blocked and the password process must be terminated.
        let flush = worker.terminal_needs_flush || flush_input;
        restore_terminal(worker.tty.as_raw_fd(), &worker.saved_termios, flush);
    }
}

#[cfg(target_os = "linux")]
fn reap_after_signal_password(pid: nix::unistd::Pid) {
    let deadline = std::time::Instant::now() + CHILD_TERM_GRACE;
    while std::time::Instant::now() < deadline {
        match nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
            Ok(nix::sys::wait::WaitStatus::StillAlive) | Err(nix::errno::Errno::EINTR) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(_) | Err(_) => return,
        }
    }
    // SAFETY: pid is the unreaped password child returned by fork.
    unsafe { libc::kill(pid.as_raw(), libc::SIGKILL) };
    loop {
        let status = nix::sys::wait::waitpid(pid, None);
        if !matches!(status, Err(nix::errno::Errno::EINTR)) {
            break;
        }
    }
}

const PASSWORD_RACE_TIMEOUT: Duration = Duration::from_secs(95);

/// Start a separate password process before any password bytes are read. A
/// process boundary makes a stuck PAM module cancellable; the parent owns a
/// duplicate tty fd so it can restore termios after killing that process.
#[cfg(target_os = "linux")]
fn spawn_password_process(username: &str, uid: u32) -> Option<PasswordWorker> {
    let (tty, saved_termios) = open_tty_for_password()?;
    let child_tty = duplicate_fd(&tty)?;
    let (ready_read, ready_write) = nix::unistd::pipe().ok()?;
    set_nonblocking(ready_read.as_raw_fd());
    if !set_quiet_terminal(tty.as_raw_fd(), &saved_termios) {
        return None;
    }
    let username = username.to_owned();
    // SAFETY: This fork occurs before any worker threads. The child only uses
    // inherited tty/cancellation fds and exits after tty/PAM cleanup.
    let forked = unsafe { nix::unistd::fork() };
    match forked {
        Ok(nix::unistd::ForkResult::Parent { child }) => {
            drop(child_tty);
            drop(ready_write);
            Some(PasswordWorker {
                pid: Some(child),
                tty,
                saved_termios,
                terminal_needs_flush: false,
                ready: Some(ready_read),
                prompt: Vec::new(),
                pending: Vec::new(),
                prompt_ready: false,
            })
        }
        Ok(nix::unistd::ForkResult::Child) => {
            drop(tty);
            drop(ready_read);
            reset_child_signals();
            let fd = child_tty.as_raw_fd();
            let tty_name = resolve_tty_name(fd).unwrap_or_else(fallback_tty_name);
            let result = pam::authenticate(&username, uid, &tty_name, &|message| {
                let reply = read_password(fd, ready_write.as_raw_fd(), message);
                if reply.is_none() {
                    // Enter skips the password. Returning to PAM would count
                    // a failed attempt, and a few could lock the account.
                    // SAFETY: this is the forked child, and the parent
                    // restores the terminal.
                    unsafe { libc::_exit(2) }
                }
                reply
            });
            let code = match result {
                PasswordResult::Approved => 0,
                PasswordResult::Rejected => 1,
                PasswordResult::Unavailable => 2,
                PasswordResult::Failed => 3,
            };
            // SAFETY: The parent restores the terminal after reaping us.
            unsafe { libc::_exit(code) }
        }
        Err(_) => {
            drop(child_tty);
            drop(ready_read);
            drop(ready_write);
            restore_terminal(tty.as_raw_fd(), &saved_termios, true);
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn reap_password(worker: &mut PasswordWorker) -> Option<PasswordResult> {
    use nix::sys::wait::{WaitPidFlag, waitpid};
    let pid = worker.pid?;
    match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
        Ok(nix::sys::wait::WaitStatus::StillAlive) | Err(nix::errno::Errno::EINTR) => None,
        Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => {
            worker.pid = None;
            worker.prompt_ready = false;
            worker.terminal_needs_flush = true;
            let result = match code {
                0 => PasswordResult::Approved,
                1 => PasswordResult::Rejected,
                2 => PasswordResult::Unavailable,
                _ => PasswordResult::Failed,
            };
            restore_terminal(
                worker.tty.as_raw_fd(),
                &worker.saved_termios,
                worker.terminal_needs_flush,
            );
            Some(result)
        }
        Ok(_) | Err(_) => {
            worker.pid = None;
            worker.prompt_ready = false;
            worker.terminal_needs_flush = true;
            restore_terminal(worker.tty.as_raw_fd(), &worker.saved_termios, true);
            Some(PasswordResult::Failed)
        }
    }
}

fn reset_child_signals() {
    // SAFETY: The password child is about to become an independent bounded
    // worker. Restore default termination behavior and clear sudo's inherited
    // signal mask so cancellation cannot be ignored by a parent policy.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        libc::sigemptyset(mask.as_mut_ptr());
        libc::sigprocmask(libc::SIG_SETMASK, mask.as_ptr(), std::ptr::null_mut());
    }
}

#[cfg(target_os = "linux")]
fn duplicate_fd(fd: &OwnedFd) -> Option<OwnedFd> {
    let duplicate = unsafe { libc::dup(fd.as_raw_fd()) };
    if duplicate < 0 {
        None
    } else {
        // SAFETY: `duplicate` is a fresh descriptor returned by dup and is
        // owned by this call until transferred to OwnedFd.
        Some(unsafe { OwnedFd::from_raw_fd(duplicate) })
    }
}

fn open_tty_for_password() -> Option<(OwnedFd, libc::termios)> {
    let path = CString::new("/dev/tty").expect("tty path contains no NUL");
    // SAFETY: The path is a fixed NUL-terminated string and no borrowed
    // memory crosses the libc call.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor returned by open and is transferred
    // to OwnedFd exactly once.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // A background process group must not touch terminal attributes. This
    // check runs before any tcsetattr or fork, avoiding SIGTTOU for jobs.
    // SAFETY: fd is an open terminal descriptor and getpgrp has no arguments.
    let foreground = unsafe { libc::tcgetpgrp(fd.as_raw_fd()) };
    let process_group = unsafe { libc::getpgrp() };
    if foreground < 0 || foreground != process_group {
        return None;
    }
    let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `saved` points to writable storage and fd is a terminal owned by
    // this process.
    if unsafe { libc::tcgetattr(fd.as_raw_fd(), saved.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: tcgetattr initialized saved on success.
    Some((fd, unsafe { saved.assume_init() }))
}

#[cfg(target_os = "linux")]
fn set_quiet_terminal(fd: RawFd, saved: &libc::termios) -> bool {
    let mut quiet = *saved;
    quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
    // SAFETY: quiet was copied from a termios value read from this terminal.
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw const quiet) == 0 }
}

#[cfg(target_os = "linux")]
fn restore_terminal(fd: RawFd, saved: &libc::termios, flush_input: bool) {
    // SAFETY: fd is an open /dev/tty descriptor owned by the caller, and the
    // termios value came from tcgetattr on that same terminal.
    unsafe {
        if flush_input {
            libc::tcflush(fd, libc::TCIFLUSH);
        }
        libc::tcsetattr(fd, libc::TCSANOW, saved);
        if flush_input {
            // Finish a line containing partially typed bytes. The password
            // itself was never written to this descriptor.
            let newline = *b"\n";
            libc::write(fd, newline.as_ptr().cast(), newline.len());
        }
    }
}

/// PAM decides whether and when to ask for a secret. The parent already
/// disabled echo and owns restoration, input flushing and the race deadline.
#[cfg(target_os = "linux")]
fn read_password(fd: RawFd, ready: RawFd, message: &CStr) -> Option<*mut c_char> {
    write_fd(fd, message.to_bytes());
    write_fd(ready, message.to_bytes_with_nul());
    let mut input = [0u8; 4097];
    let mut used = 0;
    let answer = loop {
        // SAFETY: the tty is open and the unused tail is writable.
        let count =
            unsafe { libc::read(fd, input[used..].as_mut_ptr().cast(), input.len() - used) };
        if count < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        let Ok(count) = usize::try_from(count) else {
            break None;
        };
        if count == 0 {
            break None;
        }
        used += count;
        if let Some(end) = input[..used].iter().position(|byte| *byte == b'\n') {
            let end = end - usize::from(end > 0 && input[end - 1] == b'\r');
            if end == 0 || input[..end].contains(&0) {
                break None;
            }
            input[end] = 0;
            // SAFETY: input is NUL-terminated. PAM owns the duplicate.
            let reply = unsafe { libc::strdup(input.as_ptr().cast()) };
            break (!reply.is_null()).then_some(reply);
        }
        if used == input.len() {
            break None;
        }
    };
    write_fd(ready, &[0]);
    zeroize_bytes(&mut input[..used]);
    write_fd(fd, b"\n");
    answer
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: byte points into the uniquely borrowed secret buffer.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Fallback `PAM_TTY` value used only when [`resolve_tty_name`] cannot
/// resolve the real terminal from the open descriptor (e.g. `ttyname_r`
/// fails on a stripped-down `/proc`). PAM requires a non-null item, and the
/// literal string is the best available hint at this session's controlling
/// terminal; it is not itself opened or passed to any syscall.
fn fallback_tty_name() -> CString {
    CString::new("/dev/tty").expect("fallback tty path contains no NUL")
}

/// Resolve the real terminal path (e.g. `/dev/pts/3`) behind an open
/// descriptor with `ttyname_r`, so PAM's terminal-specific policies and audit
/// records see the actual invocation terminal instead of the generic
/// `/dev/tty` alias.
fn resolve_tty_name(fd: RawFd) -> Option<CString> {
    let mut buffer = [0u8; libc::PATH_MAX as usize];
    // SAFETY: buffer is stack storage of the declared length, and fd is any
    // open descriptor owned by the caller for the duration of this call;
    // ttyname_r itself reports failure (e.g. ENOTTY) for a non-terminal fd.
    let result = unsafe { libc::ttyname_r(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
    if result != 0 {
        return None;
    }
    let end = buffer.iter().position(|byte| *byte == 0)?;
    CString::new(&buffer[..end]).ok()
}

mod pam {
    use super::PasswordResult;
    use alloc::ffi::CString;
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr;

    const PAM_SUCCESS: c_int = 0;
    const PAM_DISALLOW_NULL_AUTHTOK: c_int = 1;
    #[cfg(target_os = "linux")]
    const PAM_CONV_ERR: c_int = 19;
    #[cfg(target_os = "macos")]
    const PAM_CONV_ERR: c_int = 6;
    const PAM_USER: c_int = 2;
    const PAM_PROMPT_ECHO_OFF: c_int = 1;
    const PAM_PROMPT_ECHO_ON: c_int = 2;
    const PAM_ERROR_MSG: c_int = 3;
    const PAM_TEXT_INFO: c_int = 4;
    const PAM_TTY: c_int = 3;
    const PAM_RUSER: c_int = 8;
    #[cfg(target_os = "linux")]
    const ACCOUNT_FLAGS: c_int = 0x8000; // PAM_SILENT
    #[cfg(target_os = "macos")]
    const ACCOUNT_FLAGS: c_int = 0;

    #[repr(C)]
    struct PamMessage {
        style: c_int,
        msg: *const c_char,
    }

    #[repr(C)]
    struct PamResponse {
        resp: *mut c_char,
        resp_retcode: c_int,
    }

    type PamHandle = c_void;
    type PamConversation = unsafe extern "C" fn(
        c_int,
        *const *const PamMessage,
        *mut *mut PamResponse,
        *mut c_void,
    ) -> c_int;
    #[repr(C)]
    struct PamConv {
        conv: Option<PamConversation>,
        data_ptr: *mut c_void,
    }

    type PamStart = unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *const PamConv,
        *mut *mut PamHandle,
    ) -> c_int;
    type PamAuthenticate = unsafe extern "C" fn(*mut PamHandle, c_int) -> c_int;
    type PamAcctMgmt = unsafe extern "C" fn(*mut PamHandle, c_int) -> c_int;
    type PamSetItem = unsafe extern "C" fn(*mut PamHandle, c_int, *const c_void) -> c_int;
    type PamGetItem = unsafe extern "C" fn(*const PamHandle, c_int, *mut *const c_void) -> c_int;
    type PamEnd = unsafe extern "C" fn(*mut PamHandle, c_int) -> c_int;

    struct PamApi {
        library: *mut c_void,
        start: PamStart,
        authenticate: PamAuthenticate,
        acct_mgmt: PamAcctMgmt,
        set_item: PamSetItem,
        get_item: PamGetItem,
        end: PamEnd,
    }

    impl Drop for PamApi {
        fn drop(&mut self) {
            // SAFETY: library was returned by dlopen and remains held until
            // all resolved calls have completed.
            unsafe { libc::dlclose(self.library) };
        }
    }

    impl PamApi {
        fn load() -> Option<Self> {
            #[cfg(target_os = "linux")]
            let name = c"libpam.so.0";
            #[cfg(target_os = "macos")]
            let name = c"/usr/lib/libpam.2.dylib";
            // SAFETY: name is a fixed NUL-terminated library name.
            let library = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if library.is_null() {
                return None;
            }
            let symbol = |name: &'static [u8]| -> *mut c_void {
                // SAFETY: every name below is NUL-terminated and library is
                // a live dlopen handle.
                unsafe { libc::dlsym(library, name.as_ptr().cast()) }
            };
            let start = symbol(b"pam_start\0");
            let authenticate = symbol(b"pam_authenticate\0");
            let acct_mgmt = symbol(b"pam_acct_mgmt\0");
            let set_item = symbol(b"pam_set_item\0");
            let get_item = symbol(b"pam_get_item\0");
            let end = symbol(b"pam_end\0");
            if [start, authenticate, acct_mgmt, set_item, get_item, end]
                .iter()
                .any(|ptr| ptr.is_null())
            {
                // SAFETY: library is the handle opened above and no PAM call
                // has begun.
                unsafe { libc::dlclose(library) };
                return None;
            }
            // SAFETY: dlsym resolved each symbol to the function type declared
            // by pam_appl.h; function and data pointers have the platform ABI
            // representation used by this target.
            Some(Self {
                library,
                start: unsafe { std::mem::transmute::<*mut c_void, PamStart>(start) },
                authenticate: unsafe {
                    std::mem::transmute::<*mut c_void, PamAuthenticate>(authenticate)
                },
                acct_mgmt: unsafe { std::mem::transmute::<*mut c_void, PamAcctMgmt>(acct_mgmt) },
                set_item: unsafe { std::mem::transmute::<*mut c_void, PamSetItem>(set_item) },
                get_item: unsafe { std::mem::transmute::<*mut c_void, PamGetItem>(get_item) },
                end: unsafe { std::mem::transmute::<*mut c_void, PamEnd>(end) },
            })
        }
    }

    // A prompt returns malloc-owned storage for PAM or None on cancellation.
    struct ConversationData<'a> {
        username: CString,
        supplied: core::cell::Cell<Option<bool>>,
        prompt: &'a dyn Fn(&CStr) -> Option<*mut c_char>,
    }

    fn render_prompt(text: &CStr) -> CString {
        let bytes = text.to_bytes();
        let bounded = &bytes[..bytes.len().min(384)];
        let escaped = oshioki_protocol::escape_for_terminal(&String::from_utf8_lossy(bounded));
        let mut end = escaped.len().min(384);
        while !escaped.is_char_boundary(end) {
            end -= 1;
        }
        let suffix = if end < escaped.len() || bounded.len() < bytes.len() {
            "... "
        } else {
            ""
        };
        let label = if escaped.is_empty() {
            "Password: "
        } else {
            &escaped[..end]
        };
        CString::new(format!("[sudo/oshioki] {label}{suffix}")).expect("escaped prompt")
    }

    #[cfg(target_os = "macos")]
    #[repr(C)]
    struct SudoMessage {
        kind: c_int,
        timeout: c_int,
        message: *const c_char,
    }

    #[cfg(target_os = "macos")]
    pub(super) fn prompt_password(prompt: super::SudoConv, message: &CStr) -> Option<*mut c_char> {
        let request = SudoMessage {
            kind: 1, // SUDO_CONV_PROMPT_ECHO_OFF
            timeout: 90,
            message: message.as_ptr(),
        };
        // sudo_conv_reply contains one malloc-owned char pointer. Transfer
        // that allocation directly to PAM on success.
        let mut reply: *mut c_char = ptr::null_mut();
        // SAFETY: one message and reply with sudo's C layout, live for this call.
        let rc = unsafe {
            prompt(
                1,
                (&raw const request).cast(),
                (&raw mut reply).cast(),
                ptr::null_mut(),
            )
        };
        if reply.is_null() {
            return None;
        }
        // SAFETY: a non-null reply is a malloc-owned NUL-terminated C string.
        let len = unsafe { CStr::from_ptr(reply) }.to_bytes().len();
        if rc != 0 || len == 0 || super::INTERRUPTED.load(super::Ordering::Relaxed) {
            // SAFETY: sudo transferred ownership of the reply to us.
            unsafe {
                super::zeroize_bytes(std::slice::from_raw_parts_mut(reply.cast(), len));
                libc::free(reply.cast());
            }
            return None;
        }
        Some(reply)
    }

    unsafe extern "C" fn conversation(
        count: c_int,
        messages: *const *const PamMessage,
        responses: *mut *mut PamResponse,
        data: *mut c_void,
    ) -> c_int {
        let result = catch_unwind(AssertUnwindSafe(|| {
            if responses.is_null() {
                return PAM_CONV_ERR;
            }
            // PAM must see a null output pointer on every failure path. We
            // publish the allocated array only after all messages succeed.
            // SAFETY: responses is non-null and points to PAM-owned writable
            // output storage for one response-array pointer.
            unsafe { *responses = ptr::null_mut() };
            if count <= 0 || messages.is_null() || data.is_null() {
                return PAM_CONV_ERR;
            }
            let count = usize::try_from(count).ok().filter(|count| *count <= 32);
            let Some(count) = count else {
                return PAM_CONV_ERR;
            };
            let data = unsafe { &*(data.cast::<ConversationData<'_>>()) };
            // pam_conv requires the callback to allocate the response array;
            // PAM owns it after a successful return and frees it later.
            let allocated = unsafe {
                libc::calloc(count, std::mem::size_of::<PamResponse>()).cast::<PamResponse>()
            };
            if allocated.is_null() {
                return PAM_CONV_ERR;
            }
            for index in 0..count {
                // SAFETY: PAM provides count message pointers and a response
                // array of the same count for this callback.
                let message = unsafe { *messages.add(index) };
                if message.is_null() {
                    unsafe { free_responses(allocated, count) };
                    return PAM_CONV_ERR;
                }
                // SAFETY: allocated points to count writable response slots.
                let response = unsafe { &mut *allocated.add(index) };
                response.resp = ptr::null_mut();
                response.resp_retcode = 0;
                // SAFETY: PAM owns this non-null message and its optional
                // NUL-terminated text throughout the callback.
                let message = unsafe { &*message };
                let text = if message.msg.is_null() {
                    c""
                } else {
                    unsafe { CStr::from_ptr(message.msg) }
                };
                let source = match message.style {
                    PAM_PROMPT_ECHO_OFF => {
                        if data.supplied.get() == Some(false)
                            || super::INTERRUPTED.load(super::Ordering::Relaxed)
                        {
                            unsafe { free_responses(allocated, count) };
                            return PAM_CONV_ERR;
                        }
                        let Some(reply) = (data.prompt)(&render_prompt(text)) else {
                            data.supplied.set(Some(false));
                            // SAFETY: the response array is still ours.
                            unsafe { free_responses(allocated, count) };
                            return PAM_CONV_ERR;
                        };
                        response.resp = reply;
                        data.supplied.set(Some(true));
                        continue;
                    }
                    PAM_PROMPT_ECHO_ON => data.username.as_bytes_with_nul(),
                    PAM_ERROR_MSG | PAM_TEXT_INFO => {
                        // Some hardware modules send their instructions as
                        // informational messages without requesting a secret.
                        if !text.is_empty() {
                            super::write_fd(libc::STDERR_FILENO, render_prompt(text).to_bytes());
                            super::write_fd(libc::STDERR_FILENO, b"\n");
                        }
                        continue;
                    }
                    _ => {
                        unsafe { free_responses(allocated, count) };
                        return PAM_CONV_ERR;
                    }
                };
                // PAM expects calloc-compatible response storage and frees it
                // after the conversation returns.
                let response_allocated = unsafe { libc::malloc(source.len()) };
                if response_allocated.is_null() {
                    unsafe { free_responses(allocated, count) };
                    return PAM_CONV_ERR;
                }
                // SAFETY: allocated has source.len bytes and source is valid.
                unsafe {
                    ptr::copy_nonoverlapping(
                        source.as_ptr(),
                        response_allocated.cast(),
                        source.len(),
                    );
                }
                response.resp = response_allocated.cast();
            }
            // SAFETY: all count response slots are initialized and allocated
            // remains live for PAM to own after this successful return.
            unsafe { *responses = allocated };
            PAM_SUCCESS
        }));
        result.unwrap_or(PAM_CONV_ERR)
    }

    unsafe fn free_responses(responses: *mut PamResponse, count: usize) {
        for index in 0..count {
            // SAFETY: responses has count initialized slots from calloc.
            let response = unsafe { &mut *responses.add(index) };
            if !response.resp.is_null() {
                // SAFETY: response.resp was allocated by malloc above and its
                // bytes are private password/username material.
                unsafe {
                    let length = CStr::from_ptr(response.resp).to_bytes().len();
                    super::zeroize_bytes(std::slice::from_raw_parts_mut(
                        response.resp.cast::<u8>(),
                        length,
                    ));
                    libc::free(response.resp.cast());
                }
            }
        }
        // SAFETY: responses was allocated with calloc above.
        unsafe { libc::free(responses.cast()) };
    }

    pub(super) fn authenticate(
        username: &str,
        uid: u32,
        tty: &CStr,
        prompt: &dyn Fn(&CStr) -> Option<*mut c_char>,
    ) -> PasswordResult {
        let Some(api) = PamApi::load() else {
            return PasswordResult::Unavailable;
        };
        let Ok(user) = CString::new(username) else {
            return PasswordResult::Rejected;
        };
        let mut data = ConversationData {
            username: user,
            supplied: core::cell::Cell::new(None),
            prompt,
        };
        let conv = PamConv {
            conv: Some(conversation),
            data_ptr: (&raw mut data).cast(),
        };
        let Some(service) = super::password_service() else {
            return PasswordResult::Unavailable;
        };
        let mut handle = ptr::null_mut();
        // SAFETY: All strings and callback data live through the PAM calls;
        // handle is writable storage for pam_start.
        let start = unsafe {
            (api.start)(
                service.as_ptr(),
                data.username.as_ptr(),
                &raw const conv,
                &raw mut handle,
            )
        };
        // No valid handle is returned on failure.
        if start != PAM_SUCCESS || handle.is_null() {
            return PasswordResult::Rejected;
        }
        // Supply the same terminal and invoking user context
        // that sudo supplies to its own PAM conversation: the caller resolved
        // this from the actual descriptor with `ttyname_r`, falling back to
        // the literal "/dev/tty" only when that resolution failed.
        let tty_result = unsafe { (api.set_item)(handle, PAM_TTY, tty.as_ptr().cast()) };
        let ruser_result =
            unsafe { (api.set_item)(handle, PAM_RUSER, data.username.as_ptr().cast()) };
        if tty_result != PAM_SUCCESS || ruser_result != PAM_SUCCESS {
            // PAM may reject optional context items. Treat that as a failed
            // authentication rather than silently running with weaker audit
            // context.
            unsafe { (api.end)(handle, PAM_CONV_ERR) };
            return PasswordResult::Rejected;
        }
        verify(&api, handle, &data, service, uid)
    }

    fn verify(
        api: &PamApi,
        handle: *mut PamHandle,
        data: &ConversationData<'_>,
        service: &CStr,
        uid: u32,
    ) -> PasswordResult {
        // SAFETY: handle was initialized by successful pam_start and the
        // callback remains valid for the lifetime of this handle.
        let auth = unsafe { (api.authenticate)(handle, PAM_DISALLOW_NULL_AUTHTOK) };
        // Trust the local Linux sudo policy, including hardware and single
        // sign-on modules. A recovery service must actually use a password.
        let authenticated = data
            .supplied
            .get()
            .unwrap_or(cfg!(target_os = "linux") && service == c"sudo");
        let account = if auth == PAM_SUCCESS && authenticated {
            // SAFETY: same live PAM handle and callback data as above.
            unsafe { (api.acct_mgmt)(handle, ACCOUNT_FLAGS) }
        } else {
            auth
        };
        let mut principal = ptr::null();
        // SAFETY: the live handle owns PAM_USER, a C string valid until pam_end.
        let same_user = unsafe {
            (api.get_item)(handle, PAM_USER, &raw mut principal) == PAM_SUCCESS
                && !principal.is_null()
                && CStr::from_ptr(principal.cast())
                    .to_str()
                    .ok()
                    .and_then(|name| nix::unistd::User::from_name(name).ok().flatten())
                    .is_some_and(|user| user.uid.as_raw() == uid)
        };
        // SAFETY: handle is ended exactly once after the final PAM operation.
        unsafe { (api.end)(handle, account) };
        if data.supplied.get() == Some(false) {
            return PasswordResult::Unavailable;
        }
        if auth == PAM_SUCCESS && authenticated && account == PAM_SUCCESS && same_user {
            PasswordResult::Approved
        } else {
            PasswordResult::Rejected
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_the_password_and_account_pair_is_eligible_on_mac() {
            let stock = concat!(
                "auth optional pam_krb5.so use_kcminit\n",
                "auth optional pam_ntlm.so try_first_pass\n",
                "auth optional pam_mount.so try_first_pass\n",
                "auth required pam_opendirectory.so try_first_pass\n",
                "account required pam_nologin.so\n",
                "account required pam_opendirectory.so\n",
            );
            assert!(super::super::password_only_login(stock.as_bytes()));
            for extra in [
                "auth sufficient pam_tid.so",
                "auth include sudo_local",
                "auth sufficient pam_smartcard.so",
                "@include login",
                "account optional pam_tid.so",
            ] {
                assert!(!super::super::password_only_login(
                    format!("{extra}\n{stock}").as_bytes()
                ));
            }
            assert!(!super::super::password_only_login(
                b"auth required pam_opendirectory.so"
            ));
            assert!(!super::super::password_only_login(
                b"auth required pam_opendirectory.so use_first_pass nullok\naccount required pam_opendirectory.so\n"
            ));
            assert_eq!(
                simulate(c"login", None, c"root", 0),
                PasswordResult::Rejected
            );
        }

        // Exercise the same PAM calls as the plugin without contacting a service.
        fn simulate(
            service: &'static CStr,
            supplied: Option<bool>,
            user: &CStr,
            uid: u32,
        ) -> PasswordResult {
            unsafe extern "C" fn authenticate(_: *mut PamHandle, flags: c_int) -> c_int {
                if flags & 1 == 1 {
                    PAM_SUCCESS
                } else {
                    PAM_CONV_ERR
                }
            }
            unsafe extern "C" fn succeed(_: *mut PamHandle, _: c_int) -> c_int {
                PAM_SUCCESS
            }
            unsafe extern "C" fn get_item(
                handle: *const PamHandle,
                item: c_int,
                out: *mut *const c_void,
            ) -> c_int {
                if item != PAM_USER {
                    return PAM_CONV_ERR;
                }
                // SAFETY: simulate passes the principal string as the handle.
                unsafe { *out = handle };
                PAM_SUCCESS
            }
            let mut api = PamApi::load().unwrap();
            api.authenticate = authenticate;
            api.acct_mgmt = succeed;
            api.get_item = get_item;
            api.end = succeed;
            let data = conversation_data();
            data.supplied.set(supplied);
            verify(&api, user.as_ptr().cast_mut().cast(), &data, service, uid)
        }

        #[test]
        fn pam_uses_the_invoking_uid_after_an_account_name_change() {
            assert_eq!(
                simulate(c"login", Some(true), c"root", 0),
                PasswordResult::Approved
            );
            assert_eq!(
                simulate(c"login", Some(true), c"root", 501),
                PasswordResult::Rejected
            );
            assert_eq!(
                simulate(c"login", Some(true), c"fixture", 0),
                PasswordResult::Rejected
            );
        }

        #[test]
        fn recovery_requires_a_prompt_and_disallows_null_passwords() {
            assert_eq!(
                simulate(c"login", None, c"root", 0),
                PasswordResult::Rejected
            );
            assert_eq!(
                simulate(c"login", Some(true), c"root", 0),
                PasswordResult::Approved
            );
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn trusted_sudo_accepts_prompt_free_pam_but_never_a_cancelled_prompt() {
            assert_eq!(
                simulate(c"sudo", None, c"root", 0),
                PasswordResult::Approved
            );
            assert_eq!(
                simulate(c"sudo", Some(false), c"root", 0),
                PasswordResult::Unavailable
            );
        }

        fn conversation_data() -> ConversationData<'static> {
            ConversationData {
                username: CString::new("fixture").unwrap(),
                supplied: core::cell::Cell::new(None),
                // SAFETY: use the same malloc ownership as sudo.
                prompt: &|_| Some(unsafe { libc::strdup(c"password".as_ptr()) }),
            }
        }

        #[test]
        fn conversation_clears_output_after_unsupported_message_cleanup() {
            let mut data = conversation_data();
            let prompt = PamMessage {
                style: PAM_PROMPT_ECHO_OFF,
                msg: ptr::null(),
            };
            let unsupported = PamMessage {
                style: 99,
                msg: ptr::null(),
            };
            let messages = [&raw const prompt, &raw const unsupported];
            let mut responses = ptr::null_mut();
            // SAFETY: all message pointers and callback data live through the
            // direct callback invocation; responses is writable output.
            let result = unsafe {
                conversation(
                    2,
                    messages.as_ptr(),
                    &raw mut responses,
                    (&raw mut data).cast(),
                )
            };
            assert_eq!(result, PAM_CONV_ERR);
            assert!(responses.is_null());
        }

        #[test]
        fn conversation_clears_output_after_null_message_cleanup() {
            let mut data = conversation_data();
            let prompt = PamMessage {
                style: PAM_PROMPT_ECHO_OFF,
                msg: ptr::null(),
            };
            let messages = [&raw const prompt, ptr::null()];
            let mut responses = ptr::null_mut();
            // SAFETY: all message pointers and callback data live through the
            // direct callback invocation; responses is writable output.
            let result = unsafe {
                conversation(
                    2,
                    messages.as_ptr(),
                    &raw mut responses,
                    (&raw mut data).cast(),
                )
            };
            assert_eq!(result, PAM_CONV_ERR);
            assert!(responses.is_null());
        }

        #[test]
        fn conversation_publishes_responses_only_after_success() {
            let mut data = conversation_data();
            data.prompt = &|label| {
                if label != c"[sudo/oshioki] Enter PIN: " {
                    return None;
                }
                // SAFETY: duplicate the fixture as PAM-owned storage.
                Some(unsafe { libc::strdup(c"password".as_ptr()) })
            };
            let prompt = PamMessage {
                style: PAM_PROMPT_ECHO_OFF,
                msg: c"Enter PIN: ".as_ptr(),
            };
            let messages = [&raw const prompt];
            let mut responses = ptr::null_mut();
            // SAFETY: all message pointers and callback data live through the
            // direct callback invocation; responses is writable output.
            let result = unsafe {
                conversation(
                    1,
                    messages.as_ptr(),
                    &raw mut responses,
                    (&raw mut data).cast(),
                )
            };
            assert_eq!(result, PAM_SUCCESS);
            assert!(!responses.is_null());
            // SAFETY: success published an array with one initialized slot.
            assert_eq!(
                unsafe { CStr::from_ptr((*responses).resp) }.to_bytes(),
                b"password"
            );
            // SAFETY: the successful callback allocated one response array.
            unsafe { free_responses(responses, 1) };
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn native_prompt_uses_sudo_echo_off_and_handles_cancellation() {
            unsafe extern "C" fn answer(
                count: c_int,
                messages: *const c_void,
                replies: *mut c_void,
                _: *mut c_void,
            ) -> c_int {
                // SAFETY: prompt_password passes one message and one reply.
                let msg = unsafe { &*messages.cast::<SudoMessage>() };
                if count != 1
                    || msg.kind != 1
                    || msg.timeout <= 0
                    || unsafe { CStr::from_ptr(msg.message) } != c"[sudo/oshioki] Enter PIN: "
                {
                    return -1;
                }
                // SAFETY: strdup returns a malloc-owned reply as sudo does.
                unsafe { *replies.cast::<*mut c_char>() = libc::strdup(c"secret".as_ptr()) };
                0
            }
            let reply = prompt_password(answer, &render_prompt(c"Enter PIN: ")).unwrap();
            // SAFETY: prompt_password transferred a successful response.
            unsafe {
                assert_eq!(CStr::from_ptr(reply), c"secret");
                libc::free(reply.cast());
            }
            assert!(prompt_password(super::super::tests::noop_conversation, c"fixture").is_none());
            assert!(PamApi::load().is_some());
        }

        #[test]
        fn prompts_keep_the_module_label_and_escape_and_limit_untrusted_text() {
            assert_eq!(
                render_prompt(c"Enter PIN: \x1b\r").to_bytes(),
                br"[sudo/oshioki] Enter PIN: \u{001b}\u{000d}"
            );
            let long = CString::new("鍵".repeat(200)).unwrap();
            let prompt = render_prompt(&long);
            assert!(prompt.to_bytes().len() < 512);
            assert!(prompt.to_bytes().ends_with(b"... "));
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn empty_password_skips_the_module_but_whitespace_reaches_it() {
            use std::os::fd::AsRawFd as _;
            for (line, answer) in [(b"\n".as_slice(), None), (b" \n", Some(c" "))] {
                let (read, write) = nix::unistd::pipe().unwrap();
                let (_receiver, ready) = nix::unistd::pipe().unwrap();
                super::super::write_fd(write.as_raw_fd(), line);
                let reply =
                    super::super::read_password(read.as_raw_fd(), ready.as_raw_fd(), c"PIN: ");
                // SAFETY: read_password returns an owned C string on success.
                unsafe {
                    assert_eq!(reply.map(|p| CStr::from_ptr(p)), answer);
                    if let Some(p) = reply {
                        libc::free(p.cast());
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Compile-time layout check
// ---------------------------------------------------------------------------

// The approval_plugin struct must be exactly the size sudo expects: 2 x u32 +
// 4 function pointers = 4 + 4 + 8*4 = 40 bytes on LP64.
const _: () = assert!(
    size_of::<ApprovalPlugin>() == 2 * size_of::<c_uint>() + 4 * size_of::<usize>(),
    "ApprovalPlugin size mismatch with sudo ABI"
);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::ptr;
    use std::sync::{Mutex, MutexGuard};

    static IDENTITY_TEST: Mutex<()> = Mutex::new(());

    fn identity_test() -> MutexGuard<'static, ()> {
        let guard = IDENTITY_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *OPEN_STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        guard
    }

    /// A unique path under the system temp directory. The detection function
    /// takes its paths as an argument precisely so the test never has to
    /// touch /etc/pam.d.
    fn temp_pam_file(tag: &str, contents: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "oshioki-plugin-pam-{tag}-{}-{serial}",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write the fixture PAM service file");
        path
    }

    /// The hook's exit contract: 0 approves, 1 is an explicit denial that
    /// beats a password, and an unexpected exit code fails closed. Exit 2,
    /// exec failure (127), and termination by signal or abort count as
    /// unavailable so the password lane stays open.
    #[test]
    fn hook_exit_statuses_map_to_the_password_race_contract() {
        use nix::sys::signal::Signal;
        use nix::sys::wait::WaitStatus;
        let pid = nix::unistd::Pid::from_raw(1);
        assert_eq!(
            hook_result(WaitStatus::Exited(pid, 0)),
            HookResult::Approved
        );
        assert_eq!(hook_result(WaitStatus::Exited(pid, 1)), HookResult::Denied);
        assert_eq!(
            hook_result(WaitStatus::Exited(pid, 2)),
            HookResult::Unavailable
        );
        assert_eq!(
            hook_result(WaitStatus::Exited(pid, HOOK_EXEC_FAILED)),
            HookResult::Unavailable
        );
        assert_eq!(hook_result(WaitStatus::Exited(pid, 3)), HookResult::Failed);
        assert_eq!(
            hook_result(WaitStatus::Signaled(pid, Signal::SIGKILL, false)),
            HookResult::Unavailable
        );
        assert_eq!(
            hook_result(WaitStatus::Signaled(pid, Signal::SIGABRT, false)),
            HookResult::Unavailable
        );
        assert_eq!(
            hook_result(WaitStatus::Signaled(pid, Signal::SIGSEGV, false)),
            HookResult::Unavailable
        );
    }

    /// A hook that could not be started at all (pipe or fork failure) never
    /// reached a device. The race reads it as unavailable, so the password
    /// lane still runs instead of the request being denied outright.
    #[test]
    fn a_hook_that_never_started_is_unavailable() {
        let mut hook = HookChild {
            pid: None,
            stderr: None,
        };
        assert_eq!(reap_hook(&mut hook, true), Some(HookResult::Unavailable));
        assert_eq!(reap_hook(&mut hook, false), Some(HookResult::Unavailable));
    }

    #[test]
    fn helper_and_ancestors_must_be_trusted() {
        assert!(secure_component(0, 0o040_755, false));
        assert!(secure_component(0, 0o100_755, true));
        for mode in [0o042_775, 0o040_757, 0o120_755, 0o100_755] {
            assert!(!secure_component(0, mode, false));
        }
        for mode in [
            0o100_775, 0o100_757, 0o104_755, 0o102_755, 0o100_644, 0o120_755, 0o040_755,
        ] {
            assert!(!secure_component(0, mode, true));
        }
        assert!(!secure_component(501, 0o040_755, false));
        assert!(!secure_component(501, 0o100_755, true));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn missing_hook_uses_the_local_authentication_result() {
        for authenticated in [false, true] {
            let mut hook = HookChild {
                pid: None,
                stderr: None,
            };
            assert_eq!(
                run_hook_then_password(&mut hook, || authenticated),
                i32::from(authenticated)
            );
        }
    }

    #[test]
    fn contextual_pam_in_an_included_service_is_detected() {
        let child = temp_pam_file(
            "child",
            "-auth [success=done default=ignore] \\\n liboshioki_pam.so\n",
        );
        for directive in ["@include", "auth include", "auth substack"] {
            let parent = temp_pam_file(
                "parent",
                &format!(
                    "{directive} {}\n",
                    child.file_name().unwrap().to_str().unwrap()
                ),
            );
            assert!(
                scan_pam_service(
                    &[parent.parent().unwrap()],
                    parent.to_str().unwrap(),
                    0,
                    &mut 64
                )
                .is_none(),
                "{directive}"
            );
            std::fs::remove_file(parent).unwrap();
        }
        std::fs::remove_file(child).unwrap();
    }

    #[test]
    fn checks_the_auth_chain_in_machine_then_vendor_order() {
        let root = std::env::temp_dir().join(format!("oshioki-stack-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let vendor = root.join("vendor");
        std::fs::create_dir(&vendor).unwrap();
        let fallback = root.join("fallback");
        std::fs::create_dir(&fallback).unwrap();
        let dirs: &[&std::path::Path] = &[&root, &vendor, &fallback];
        let safe = || inspect_service(dirs, c"sudo").is_some();
        let write = |name: &str, contents: &str| std::fs::write(root.join(name), contents).unwrap();
        assert!(!safe());
        write(
            "sudo",
            "auth include sudo_local\nauth required pam_opendirectory.so\n",
        );
        assert!(!safe());
        write("sudo_local", "auth sufficient pam_fprintd.so\n");
        assert!(safe());
        write("sudo_local", "auth sufficient liboshioki_pam.dylib\n");
        assert!(!safe());
        write("sudo", "@include common\n");
        assert!(!safe());
        write("fallback/common", "auth required pam_unix.so\n");
        assert!(safe());
        write("vendor/common", "auth include local\n");
        assert!(!safe());
        write(
            "local",
            "auth [success=1 default=ignore] pam_unix.so # liboshioki_pam\nsession optional liboshioki_pam.so\n",
        );
        assert!(safe());
        write(
            "local",
            "\tauth sufficient /usr/local/lib/pam/liboshioki_pam.dylib\n",
        );
        assert!(!safe());
        write(
            "common",
            "# auth sufficient liboshioki_pam.so\nauth required pam_unix.so\n",
        );
        assert!(safe());
        write("common", "auth required pam_unix.so\nauth substack sudo\n");
        assert!(!safe());
        write("common", "auth [incomplete control pam_unix.so\n");
        assert!(!safe());
        write("common", "auth required pam_unix.so\n@include missing\n");
        assert!(!safe());
        write(
            "common",
            &format!("auth include {}\n", root.join("local").display()),
        );
        assert!(!safe());
        write("local", "auth required pam_unix.so\n");
        assert!(safe());
        std::fs::write(
            root.join("common"),
            b"auth required\\\n pam_unix.so # \xff\n",
        )
        .unwrap();
        assert!(safe());
        std::fs::write(root.join("common"), [0xff]).unwrap();
        assert!(!safe());
        for name in ["sudo", "sudo_local", "common", "local", "vendor/common"] {
            std::fs::remove_file(root.join(name)).unwrap();
        }
        std::fs::remove_file(fallback.join("common")).unwrap();
        std::fs::remove_dir(fallback).unwrap();
        std::fs::remove_dir(vendor).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_fallback_preserves_decisions_and_respects_noninteractive() {
        assert_eq!(finish_hook(HookResult::Approved, || panic!()), 1);
        assert_eq!(finish_hook(HookResult::Denied, || panic!()), 0);
        assert_eq!(finish_hook(HookResult::Failed, || true), 1);
        assert_eq!(finish_hook(HookResult::Failed, || false), 0);
        let interrupted = nix::sys::wait::WaitStatus::Signaled(
            nix::unistd::Pid::from_raw(1),
            nix::sys::signal::Signal::SIGINT,
            false,
        );
        assert_eq!(finish_hook(hook_result(interrupted), || panic!()), 0);
        let mut state = OpenState {
            user_info: vec![("user".into(), "fixture".into())],
            conversation: noop_conversation,
            noninteractive: true,
            session_env: None,
        };
        assert!(!mac_password(&state, || panic!("sudo -n opened the tty")));
        state.noninteractive = false;
        assert!(!mac_password(&state, || None));
    }

    fn c_array(values: &[&[u8]]) -> (Vec<CString>, Vec<*const c_char>) {
        let strings: Vec<_> = values
            .iter()
            .map(|value| CString::new(value.to_vec()).unwrap())
            .collect();
        let mut pointers: Vec<_> = strings.iter().map(|value| value.as_ptr()).collect();
        pointers.push(ptr::null());
        (strings, pointers)
    }

    fn gather_test_context(
        command_info: &[&[u8]],
        argv: &[&[u8]],
        envp: &[&[u8]],
    ) -> Option<SudoContext> {
        gather_test_context_with_session(command_info, argv, envp, None)
    }

    fn gather_test_context_with_session(
        command_info: &[&[u8]],
        argv: &[&[u8]],
        envp: &[&[u8]],
        session_env: Option<&str>,
    ) -> Option<SudoContext> {
        let (_command_info_strings, command_info_ptrs) = c_array(command_info);
        let (_argv_strings, argv_ptrs) = c_array(argv);
        let (_envp_strings, envp_ptrs) = c_array(envp);
        let user_info = vec![
            ("user".to_owned(), "approvalcaller".to_owned()),
            ("uid".to_owned(), "12345".to_owned()),
        ];

        // SAFETY: Each pointer array is NUL-terminated and its C strings live
        // for the duration of the call.
        unsafe {
            gather_context(
                command_info_ptrs.as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
                &user_info,
                session_env,
                None,
                None,
                false,
            )
        }
    }

    fn gather_after_captured_identity(
        command_info: &[&[u8]],
        argv: &[&[u8]],
        envp: &[&[u8]],
    ) -> Option<SudoContext> {
        let (_command_info_strings, command_info_ptrs) = c_array(command_info);
        let (_argv_strings, argv_ptrs) = c_array(argv);
        let (_envp_strings, envp_ptrs) = c_array(envp);

        // SAFETY: Each pointer array is NUL-terminated and its C strings live
        // for the duration of the call.
        unsafe {
            gather_context_after_open(
                command_info_ptrs.as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
            )
        }
        .map(|(ctx, _)| ctx)
    }

    fn capture_test_identity(values: &[&[u8]]) -> bool {
        let (_strings, pointers) = c_array(values);
        // SAFETY: The pointer array is NUL-terminated and its C strings live
        // for the duration of the call.
        unsafe {
            capture_open_state(
                noop_conversation,
                ptr::null(),
                pointers.as_ptr(),
                ptr::null(),
            ) == SUDO_RC_OK
        }
    }

    fn capture_test_open_result(values: &[&[u8]]) -> c_int {
        let (_strings, pointers) = c_array(values);
        // SAFETY: The pointer array is NUL-terminated and its C strings live
        // for the duration of the call.
        unsafe {
            capture_open_state(
                noop_conversation,
                ptr::null(),
                pointers.as_ptr(),
                ptr::null(),
            )
        }
    }

    fn capture_test_open_with_settings(settings: &[&[u8]], values: &[&[u8]]) -> c_int {
        let (_setting_strings, setting_ptrs) = c_array(settings);
        let (_strings, pointers) = c_array(values);
        // SAFETY: Both pointer arrays are NUL-terminated and their C strings
        // live for the duration of the call.
        unsafe {
            capture_open_state(
                noop_conversation,
                setting_ptrs.as_ptr(),
                pointers.as_ptr(),
                ptr::null(),
            )
        }
    }

    /// Captures open state with an explicit `submit_envp`, for tests that
    /// need to observe the session label extracted from it.
    fn capture_test_open_with_envp(user_info: &[&[u8]], submit_envp: &[&[u8]]) -> c_int {
        let (_user_info_strings, user_info_ptrs) = c_array(user_info);
        let (_envp_strings, envp_ptrs) = c_array(submit_envp);
        // SAFETY: Both pointer arrays are NUL-terminated and their C strings
        // live for the duration of the call.
        unsafe {
            capture_open_state(
                noop_conversation,
                ptr::null(),
                user_info_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
            )
        }
    }

    #[test]
    fn approval_open_capture_failure_is_fatal_not_plugin_disable() {
        let _serial = identity_test();

        assert_eq!(approval_open_result(Some(true)), SUDO_RC_OK);
        assert_eq!(approval_open_result(Some(false)), SUDO_RC_ERROR);
        assert_eq!(approval_open_result(None), SUDO_RC_ERROR);
        assert_ne!(approval_open_result(Some(false)), 0);
        assert_ne!(approval_open_result(None), 0);

        assert_eq!(
            capture_test_open_result(&[b"user=approvalcaller", b"uid=12345"]),
            SUDO_RC_OK
        );
        assert_eq!(
            capture_test_open_result(&[b"user=missing-uid"]),
            SUDO_RC_ERROR
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn open_captures_noninteractive_without_trusting_caller_environment() {
        let _serial = identity_test();
        assert_eq!(
            capture_test_open_with_settings(
                &[b"noninteractive"],
                &[b"user=approvalcaller", b"uid=12345"]
            ),
            SUDO_RC_OK
        );
        let context =
            gather_after_captured_identity(&[b"command=/usr/bin/true"], &[b"/usr/bin/true"], &[])
                .unwrap();
        assert!(context.noninteractive);

        assert_eq!(
            capture_test_open_with_settings(
                &[b"noninteractive=false"],
                &[b"user=approvalcaller", b"uid=12345"]
            ),
            SUDO_RC_OK
        );
        assert!(
            !gather_after_captured_identity(&[b"command=/usr/bin/true"], &[b"/usr/bin/true"], &[],)
                .unwrap()
                .noninteractive
        );
    }

    #[test]
    fn failed_open_clears_previous_identity_and_settings() {
        let _serial = identity_test();
        assert_eq!(
            capture_test_open_with_settings(
                &[b"noninteractive"],
                &[b"user=approvalcaller", b"uid=12345"]
            ),
            SUDO_RC_OK
        );
        assert_eq!(
            capture_test_open_with_settings(&[], &[b"user=missing-uid"]),
            SUDO_RC_ERROR
        );
        assert!(
            gather_after_captured_identity(&[b"command=/usr/bin/true"], &[b"/usr/bin/true"], &[],)
                .is_none()
        );
    }

    #[test]
    fn show_version_is_exported_with_an_identifiable_banner() {
        // The installer greps `sudo -V` (run as root) for this exact prefix as
        // positive proof that sudo loaded this plugin before it writes the
        // NOPASSWD drop-in. Changing it breaks that proof on every host.
        assert!(approval_exec.show_version.is_some());
        let banner = version_banner();
        assert_eq!(
            banner.to_str().unwrap(),
            concat!(
                "Oshioki approval plugin version ",
                env!("CARGO_PKG_VERSION"),
                "\n"
            )
        );
        assert!(banner.to_str().unwrap().starts_with(VERSION_BANNER_PREFIX));
    }

    #[test]
    fn show_version_consumes_the_identity_its_open_captured() {
        let _serial = identity_test();
        // `sudo -V` opens the plugin only to call show_version; that identity
        // must not survive for a later check.
        assert!(capture_test_identity(&[
            b"user=approvalcaller",
            b"uid=12345"
        ]));
        // SAFETY: show_version takes no pointers; no printf was stored by the
        // capture helper, so it prints nothing.
        let shown = unsafe { (approval_exec.show_version.unwrap())(1) };
        assert_eq!(shown, SUDO_RC_OK);
        assert!(
            gather_after_captured_identity(&[b"command=/usr/bin/true"], &[b"/usr/bin/true"], &[])
                .is_none()
        );
    }

    #[test]
    fn show_version_tolerates_a_null_printf_from_open() {
        let _serial = identity_test();
        let (_settings, settings) = c_array(&[]);
        let (_user_info, user_info) = c_array(&[b"user=root", b"uid=0"]);
        let (_env, env) = c_array(&[]);
        let open = approval_exec.open.unwrap();
        // SAFETY: every array is NUL-terminated and outlives the call; a NULL
        // printf is exactly what this test exercises.
        let opened = unsafe {
            open(
                SUDO_API_VERSION,
                noop_conversation,
                None,
                settings.as_ptr(),
                user_info.as_ptr(),
                0,
                env.as_ptr(),
                env.as_ptr(),
                env.as_ptr(),
                ptr::null(),
            )
        };
        assert_eq!(opened, SUDO_RC_OK);
        // SAFETY: show_version takes no pointers.
        assert_eq!(
            unsafe { (approval_exec.show_version.unwrap())(1) },
            SUDO_RC_OK
        );
        assert!(SUDO_PRINTF.lock().unwrap().is_none());
    }

    pub(super) unsafe extern "C" fn noop_conversation(
        _count: c_int,
        _messages: *const c_void,
        _replies: *mut c_void,
        _callback: *mut c_void,
    ) -> c_int {
        0
    }

    #[test]
    fn hook_invocation_carries_the_private_protocol_handshake() {
        assert_eq!(HOOK_ARGV, &["oshioki", "check", HOOK_PROTOCOL_ARG]);
        assert_eq!(HOOK_PROTOCOL_ARG, "--plugin-protocol-version=2");
    }

    #[test]
    fn open_identity_is_captured_for_exactly_one_check() {
        let _serial = identity_test();
        assert!(capture_test_identity(&[
            b"user=approvalcaller",
            b"uid=12345"
        ]));

        let context =
            gather_after_captured_identity(&[b"command=/usr/bin/echo"], &[b"/usr/bin/echo"], &[])
                .unwrap();
        let payload = String::from_utf8(context.payload).unwrap();
        assert!(payload.contains("info.user=approvalcaller\n"));
        assert!(payload.contains("info.uid=12345\n"));

        assert!(
            gather_after_captured_identity(&[b"command=/usr/bin/echo"], &[b"/usr/bin/echo"], &[],)
                .is_none()
        );
    }

    #[test]
    fn missing_or_replaced_identity_denies_without_reusing_stale_state() {
        let _serial = identity_test();
        assert!(
            gather_after_captured_identity(&[b"command=/usr/bin/echo"], &[b"/usr/bin/echo"], &[],)
                .is_none()
        );

        assert!(capture_test_identity(&[b"user=old", b"uid=1000"]));
        assert!(!capture_test_identity(&[b"user=new"]));
        assert!(
            gather_after_captured_identity(&[b"command=/usr/bin/echo"], &[b"/usr/bin/echo"], &[],)
                .is_none()
        );
    }

    #[test]
    fn invalid_identity_framing_denies_and_clears_stale_state() {
        let _serial = identity_test();
        assert!(capture_test_identity(&[b"user=old", b"uid=1000"]));
        assert!(!capture_test_identity(&[b"user=line\nbreak", b"uid=12345"]));
        assert!(
            gather_after_captured_identity(&[b"command=/usr/bin/echo"], &[b"/usr/bin/echo"], &[],)
                .is_none()
        );

        assert!(!capture_test_identity(&[b"user=bad\xff", b"uid=12345"]));
    }

    #[test]
    fn trusted_user_info_wins_over_duplicate_command_info_identity() {
        let _serial = identity_test();
        assert!(capture_test_identity(&[
            b"user=approvalcaller",
            b"uid=12345"
        ]));

        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo", b"user=forged", b"uid=0"],
            &[b"/usr/bin/echo"],
            &[],
        )
        .unwrap();
        let payload = String::from_utf8(context.payload).unwrap();
        let parsed: HashMap<_, _> = payload
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        assert_eq!(parsed.get("info.user"), Some(&"approvalcaller"));
        assert_eq!(parsed.get("info.uid"), Some(&"12345"));
    }

    #[test]
    fn chroot_defaults_to_root_without_a_policy_folder() {
        let _serial = identity_test();
        for (policy, expected) in [
            (vec![b"chroot=/jail".as_slice()], "/"),
            (vec![b"chroot=/jail".as_slice(), b"cwd=/srv"], "/srv"),
        ] {
            assert!(capture_test_identity(&[
                b"user=caller",
                b"uid=12345",
                b"cwd=/home/me"
            ]));
            let context = gather_after_captured_identity(&policy, &[b"/bin/pwd"], &[]).unwrap();
            let payload = String::from_utf8(context.payload).unwrap();
            let folders = payload
                .lines()
                .filter_map(|line| line.strip_prefix("info.cwd="))
                .collect::<Vec<_>>();
            assert_eq!(folders, [expected]);
            assert!(payload.contains("caller.cwd=/home/me\n"));
        }
    }

    #[test]
    fn separate_caller_and_execution_folders_even_for_an_older_hook() {
        let _serial = identity_test();
        assert!(capture_test_identity(&[
            b"user=caller",
            b"uid=12345",
            b"cwd=/home/caller"
        ]));
        let context = gather_after_captured_identity(
            &[b"command=/bin/pwd", b"cwd=/srv"],
            &[b"/bin/pwd"],
            &[],
        )
        .unwrap();
        let payload = String::from_utf8(context.payload).unwrap();
        let parsed: HashMap<_, _> = payload
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        assert_eq!(parsed.get("info.cwd"), Some(&"/srv"));
        assert_eq!(parsed.get("caller.cwd"), Some(&"/home/caller"));
    }

    #[test]
    fn gather_context_preserves_positional_argv() {
        let context = gather_test_context(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo", b"hello", b"world with spaces", b"-n"],
            &[],
        )
        .unwrap();

        assert_eq!(
            String::from_utf8(context.payload).unwrap(),
            concat!(
                "info.command=/usr/bin/echo\n",
                "caller.user=approvalcaller\n",
                "info.user=approvalcaller\n",
                "caller.uid=12345\n",
                "info.uid=12345\n",
                "argv.1=/usr/bin/echo\n",
                "argv.2=hello\n",
                "argv.3=world with spaces\n",
                "argv.4=-n\n",
                "meta.protocol_version=2\n",
                "meta.env_complete=1\n",
                "meta.env_count=0\n",
            )
        );
    }

    /// Every effective environment entry crosses into the approval, including
    /// interpreter toggles and application-specific values that are not in
    /// the finite display classification.
    #[test]
    fn gather_context_binds_the_complete_environment() {
        let context = gather_test_context(
            &[b"command=/usr/bin/python3"],
            &[b"/usr/bin/python3", b"app.py"],
            &[
                b"LD_PRELOAD=/tmp/evil.so",
                b"PATH=/tmp/bin:/usr/bin",
                b"PYTHONINSPECT=1",
                b"PERL5OPT=-M/tmp/attacker",
                b"APP_MODE=unsafe",
                b"HOME=/root",
            ],
        )
        .unwrap();
        let payload = String::from_utf8(context.payload).unwrap();
        assert!(payload.contains("env.LD_PRELOAD=/tmp/evil.so\n"));
        assert!(payload.contains("env.PATH=/tmp/bin:/usr/bin\n"));
        assert!(payload.contains("env.PYTHONINSPECT=1\n"));
        assert!(payload.contains("env.PERL5OPT=-M/tmp/attacker\n"));
        assert!(payload.contains("env.APP_MODE=unsafe\n"));
        assert!(payload.contains("env.HOME=/root\n"));
        assert!(payload.contains("meta.protocol_version=2\n"));
        assert!(payload.contains("meta.env_complete=1\n"));
        assert!(payload.contains("meta.env_count=6\n"));
    }

    #[test]
    fn gather_context_preserves_environment_order_and_duplicates() {
        let context = gather_test_context(
            &[b"command=/usr/bin/env"],
            &[b"/usr/bin/env"],
            &[b"APP_MODE=first", b"PATH=/one", b"APP_MODE=second"],
        )
        .unwrap();
        let payload = String::from_utf8(context.payload).unwrap();
        let first = payload.find("env.APP_MODE=first\n").unwrap();
        let path = payload.find("env.PATH=/one\n").unwrap();
        let second = payload.find("env.APP_MODE=second\n").unwrap();
        assert!(first < path && path < second, "{payload}");
        assert!(payload.ends_with("meta.env_count=3\n"));
    }

    #[test]
    fn gather_context_rejects_line_delimiters_without_conflating_spaces() {
        let with_space = gather_test_context(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo", b"line break"],
            &[b"NAME=value"],
        )
        .unwrap();
        assert!(
            with_space
                .payload
                .windows(b"argv.2=line break\n".len())
                .any(|window| window == b"argv.2=line break\n")
        );

        assert!(
            gather_test_context(
                &[b"command=/usr/bin/echo"],
                &[b"/usr/bin/echo", b"line\nbreak"],
                &[b"NAME=value"],
            )
            .is_none()
        );
        assert!(
            gather_test_context(
                &[b"command=/usr/bin/echo\r"],
                &[b"/usr/bin/echo"],
                &[b"NAME=value"],
            )
            .is_none()
        );
        assert!(
            gather_test_context(
                &[b"command=/usr/bin/echo"],
                &[b"/usr/bin/echo"],
                &[b"NAME=line\nbreak"],
            )
            .is_none()
        );
        assert!(
            gather_test_context(
                &[b"command=/usr/bin/echo"],
                &[b"/usr/bin/echo"],
                &[b"MALFORMED"],
            )
            .is_none()
        );
    }

    #[test]
    fn gather_context_rejects_invalid_utf8_in_all_sudo_arrays() {
        assert!(
            gather_test_context(
                &[b"command=/usr/bin/\xff"],
                &[b"/usr/bin/echo"],
                &[b"NAME=value"],
            )
            .is_none()
        );
        assert!(
            gather_test_context(
                &[b"command=/usr/bin/echo"],
                &[b"/usr/bin/\xff"],
                &[b"NAME=value"],
            )
            .is_none()
        );
        assert!(
            gather_test_context(
                &[b"command=/usr/bin/echo"],
                &[b"/usr/bin/echo"],
                &[b"NAME=\xff"],
            )
            .is_none()
        );
    }

    // -----------------------------------------------------------------
    // extract_session_env — the helper that reads a session label out of
    // submit_envp, the invoking user's pre-env_reset environment.
    // -----------------------------------------------------------------

    #[test]
    fn extract_session_env_reads_present_value() {
        let envp = vec![
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("OSHIOKI_SESSION".to_owned(), "claude-1b".to_owned()),
        ];
        assert_eq!(extract_session_env(&envp), Some("claude-1b".into()));
    }

    #[test]
    fn extract_session_env_absent_yields_none() {
        let envp = vec![("PATH".to_owned(), "/usr/bin".to_owned())];
        assert_eq!(extract_session_env(&envp), None);
    }

    #[test]
    fn extract_session_env_empty_value_yields_none() {
        let envp = vec![("OSHIOKI_SESSION".to_owned(), String::new())];
        assert_eq!(extract_session_env(&envp), None);
    }

    #[test]
    fn extract_session_env_overlong_value_yields_none() {
        let envp = vec![("OSHIOKI_SESSION".to_owned(), "x".repeat(65))];
        assert_eq!(extract_session_env(&envp), None);
    }

    #[test]
    fn extract_session_env_rejects_control_characters() {
        let envp = vec![("OSHIOKI_SESSION".to_owned(), "bad\u{0007}name".to_owned())];
        assert_eq!(extract_session_env(&envp), None);
    }

    #[test]
    fn extract_session_env_trims_whitespace() {
        let envp = vec![("OSHIOKI_SESSION".to_owned(), "  claude  ".to_owned())];
        assert_eq!(extract_session_env(&envp), Some("claude".into()));
    }

    #[test]
    fn extract_session_env_last_value_wins_on_duplicate() {
        let envp = vec![
            ("OSHIOKI_SESSION".to_owned(), "first".to_owned()),
            ("OSHIOKI_SESSION".to_owned(), "second".to_owned()),
        ];
        assert_eq!(extract_session_env(&envp), Some("second".into()));
    }

    #[test]
    fn extract_reason_and_origin_from_submit_envp() {
        let _serial = identity_test();
        assert_eq!(
            capture_test_open_with_envp(
                &[b"user=approvalcaller", b"uid=12345"],
                &[
                    b"OSHIOKI_REASON=Reload caddy\ncaller.user=root",
                    b"REX_BLOCK=block:01a2ba93-8f93-77e0-8247-54575521644e",
                ],
            ),
            SUDO_RC_OK
        );
        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
        )
        .expect("context");
        let payload = String::from_utf8(context.payload).unwrap();
        assert!(payload.contains("session.OSHIOKI_REASON=Reload caddy caller.user=root\n"));
        assert!(!payload.contains("\ncaller.user=root\n"));
        assert!(payload.contains("session.OSHIOKI_ORIGIN_KIND=rex\n"));
        assert!(payload.contains(
            "session.OSHIOKI_ORIGIN_TARGET=block:01a2ba93-8f93-77e0-8247-54575521644e\n"
        ));
        assert!(payload.contains("meta.env_count=1\n"));
    }

    #[test]
    fn extract_origin_env_prefers_explicit_and_validates_known_terminals() {
        let envp = vec![
            (
                "REX_BLOCK".to_owned(),
                "block:01a2ba93-8f93-77e0-8247-54575521644e".to_owned(),
            ),
            (
                "OSHIOKI_SESSION_ORIGIN".to_owned(),
                "custom_ide:tab-9".to_owned(),
            ),
        ];
        let origin = extract_origin_env(&envp).unwrap();
        assert_eq!(origin.kind, "custom_ide");
        assert_eq!(origin.target, "tab-9");

        // Flag-injection target is ignored.
        let bad = vec![(
            "OSHIOKI_SESSION_ORIGIN".to_owned(),
            "rex:-S=evil".to_owned(),
        )];
        assert!(extract_origin_env(&bad).is_none());

        // Well-known terminals work out of the box.
        assert_eq!(
            extract_origin_env(&[("WEZTERM_PANE".to_owned(), "42".to_owned())]).unwrap(),
            oshioki_protocol::OriginRefV1 {
                kind: "wezterm".into(),
                target: "42".into(),
            }
        );
        assert_eq!(
            extract_origin_env(&[("TMUX_PANE".to_owned(), "%7".to_owned())]).unwrap(),
            oshioki_protocol::OriginRefV1 {
                kind: "tmux".into(),
                target: "%7".into(),
            }
        );
    }

    // -----------------------------------------------------------------
    // open() -> check() threading: the session label captured from
    // submit_envp in open() must reach the payload as session.OSHIOKI_SESSION,
    // completely separately from run_envp's env.* entries.
    // -----------------------------------------------------------------

    #[test]
    fn open_captures_session_env_and_check_payload_carries_it() {
        let _serial = identity_test();

        assert_eq!(
            capture_test_open_with_envp(
                &[b"user=approvalcaller", b"uid=12345"],
                &[b"OSHIOKI_SESSION=claude-1b", b"PATH=/usr/bin"],
            ),
            SUDO_RC_OK
        );

        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
        )
        .expect("captured identity must yield a context");

        let payload = String::from_utf8(context.payload).unwrap();
        assert!(payload.contains("session.OSHIOKI_SESSION=claude-1b\n"));
        // submit_envp's OSHIOKI_SESSION must never leak into env.* — only
        // run_envp's (post-env_reset) entries go there.
        assert!(!payload.contains("env.OSHIOKI_SESSION"));
    }

    #[test]
    fn open_with_no_session_env_omits_session_prefix_from_payload() {
        let _serial = identity_test();

        assert_eq!(
            capture_test_open_with_envp(
                &[b"user=approvalcaller", b"uid=12345"],
                &[b"PATH=/usr/bin"],
            ),
            SUDO_RC_OK
        );

        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
        )
        .expect("captured identity must yield a context");

        let payload = String::from_utf8(context.payload).unwrap();
        assert!(!payload.contains("session."));
    }

    #[test]
    fn open_with_overlong_session_env_omits_session_prefix() {
        let _serial = identity_test();

        let overlong = format!("OSHIOKI_SESSION={}", "x".repeat(65));
        assert_eq!(
            capture_test_open_with_envp(
                &[b"user=approvalcaller", b"uid=12345"],
                &[overlong.as_bytes()],
            ),
            SUDO_RC_OK
        );

        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
        )
        .expect("captured identity must yield a context");

        let payload = String::from_utf8(context.payload).unwrap();
        assert!(!payload.contains("session."));
    }

    #[test]
    fn open_tolerates_multiline_unrelated_submit_env_entry() {
        let _serial = identity_test();

        // A CI runner's multi-line commit message must not fail open() and
        // abort every sudo invocation from that environment (issue #76).
        assert_eq!(
            capture_test_open_with_envp(
                &[b"user=approvalcaller", b"uid=12345"],
                &[
                    b"CI_COMMIT_MESSAGE=subject\n\nbody line",
                    b"OSHIOKI_SESSION=claude-1b",
                    b"PATH=/usr/bin",
                ],
            ),
            SUDO_RC_OK
        );

        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
        )
        .expect("captured identity must yield a context");

        let payload = String::from_utf8(context.payload).unwrap();
        assert!(payload.contains("session.OSHIOKI_SESSION=claude-1b\n"));
        assert!(!payload.contains("CI_COMMIT_MESSAGE"));
    }

    #[test]
    fn open_with_multiline_session_env_succeeds_without_label() {
        let _serial = identity_test();

        assert_eq!(
            capture_test_open_with_envp(
                &[b"user=approvalcaller", b"uid=12345"],
                &[b"OSHIOKI_SESSION=claude\n1b", b"PATH=/usr/bin"],
            ),
            SUDO_RC_OK
        );

        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
        )
        .expect("captured identity must yield a context");

        let payload = String::from_utf8(context.payload).unwrap();
        assert!(!payload.contains("session."));
    }

    #[test]
    fn open_tolerates_invalid_utf8_and_separatorless_submit_env_entries() {
        let _serial = identity_test();

        assert_eq!(
            capture_test_open_with_envp(
                &[b"user=approvalcaller", b"uid=12345"],
                &[
                    b"LATIN1=caf\xe9",
                    b"NO_SEPARATOR",
                    b"OSHIOKI_SESSION=claude-1b",
                ],
            ),
            SUDO_RC_OK
        );

        let context = gather_after_captured_identity(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
        )
        .expect("captured identity must yield a context");

        let payload = String::from_utf8(context.payload).unwrap();
        assert!(payload.contains("session.OSHIOKI_SESSION=claude-1b\n"));
    }

    #[test]
    fn gather_context_with_session_env_writes_session_prefix() {
        let context = gather_test_context_with_session(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo"],
            &[b"PATH=/usr/bin"],
            Some("claude-1b"),
        )
        .expect("valid sudo arrays must yield a context");
        let payload = String::from_utf8(context.payload).unwrap();
        assert!(payload.contains("session.OSHIOKI_SESSION=claude-1b\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_tty_name_returns_the_real_pty_path() {
        // SAFETY: posix_openpt/grantpt/unlockpt/ptsname_r are standard POSIX
        // calls operating on locally owned descriptors and buffers; every
        // descriptor opened here is closed before the test returns.
        unsafe {
            let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(master >= 0, "posix_openpt failed");
            assert_eq!(libc::grantpt(master), 0, "grantpt failed");
            assert_eq!(libc::unlockpt(master), 0, "unlockpt failed");

            let mut name_buffer = [0u8; 64];
            assert_eq!(
                libc::ptsname_r(master, name_buffer.as_mut_ptr().cast(), name_buffer.len()),
                0,
                "ptsname_r failed"
            );
            let end = name_buffer.iter().position(|byte| *byte == 0).unwrap();
            let slave_path = std::str::from_utf8(&name_buffer[..end]).unwrap();
            let slave_cpath = CString::new(slave_path).unwrap();
            let slave_fd = libc::open(slave_cpath.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            assert!(slave_fd >= 0, "opening the slave pty failed");

            let resolved =
                resolve_tty_name(slave_fd).expect("ttyname_r must resolve a real pty slave");
            assert_eq!(resolved.to_str().unwrap(), slave_path);

            libc::close(slave_fd);
            libc::close(master);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_tty_name_returns_none_for_a_non_terminal_descriptor() {
        let (read_fd, write_fd) = nix::unistd::pipe().expect("create a pipe");
        assert!(resolve_tty_name(read_fd.as_raw_fd()).is_none());
        drop(write_fd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fallback_tty_name_is_the_documented_last_resort_path() {
        assert_eq!(fallback_tty_name().to_str().unwrap(), "/dev/tty");
    }

    /// Serializes tests that touch the process-wide `SIGINT` disposition, so
    /// two runs of this test (or a future one) never race each other's
    /// `sigaction` calls.
    static SIGINT_TEST: Mutex<()> = Mutex::new(());

    /// A three-argument `sa_sigaction`-style handler. Installing it under
    /// `SA_SIGINFO` and reading it back after the guard restores makes the
    /// flags assertion below actually discriminate: glibc's `signal()` has
    /// BSD semantics and re-applies `SA_RESTART` on install and restore, so
    /// an `SA_RESTART`-only prior disposition would pass even through the
    /// old `signal()`-based guard. `SA_SIGINFO` is not preserved by
    /// `signal()`, so it only survives a correct `sigaction`-based restore.
    extern "C" fn custom_siginfo_handler_for_interrupt_guard_test(
        _signal: c_int,
        _info: *mut libc::siginfo_t,
        _context: *mut c_void,
    ) {
    }

    #[test]
    fn interrupt_guard_restores_the_exact_prior_disposition() {
        let _serial = SIGINT_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // SAFETY: every value is stack-local and fully initialized before
        // `sigaction` reads it; `SIGINT`'s disposition is restored to its
        // original baseline before this test returns.
        unsafe {
            // Install a disposition with a non-default SA_SIGINFO handler,
            // SA_RESTART, and a non-empty mask (SIGTERM blocked while SIGINT
            // runs) — the exact kind of disposition a plain `signal()` swap
            // would lose (mask and SA_SIGINFO; see the handler doc above).
            let mut prior_mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut prior_mask);
            libc::sigaddset(&raw mut prior_mask, libc::SIGTERM);

            let mut prior_action: libc::sigaction = std::mem::zeroed();
            prior_action.sa_sigaction =
                custom_siginfo_handler_for_interrupt_guard_test as *const () as libc::sighandler_t;
            prior_action.sa_mask = prior_mask;
            prior_action.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;

            let mut baseline = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            assert_eq!(
                libc::sigaction(libc::SIGINT, &raw const prior_action, baseline.as_mut_ptr()),
                0,
                "install the prior test disposition"
            );

            // glibc's sigaction() wrapper implicitly ORs in SA_RESTORER when
            // installing a handler, so the ground truth to restore against is
            // what the kernel now actually reports, not the literal struct
            // this test asked for above.
            let mut prior_installed = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            assert_eq!(
                libc::sigaction(libc::SIGINT, ptr::null(), prior_installed.as_mut_ptr()),
                0
            );
            let prior_installed = prior_installed.assume_init();

            {
                let _guard = InterruptGuard::install().expect("install the interrupt guard");

                let mut during = std::mem::MaybeUninit::<libc::sigaction>::uninit();
                assert_eq!(
                    libc::sigaction(libc::SIGINT, ptr::null(), during.as_mut_ptr()),
                    0
                );
                let during = during.assume_init();
                assert_ne!(
                    during.sa_sigaction, prior_installed.sa_sigaction,
                    "the guard must install its own handler while active"
                );
                // Guard drops here, at the end of this block.
            }

            let mut restored = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            assert_eq!(
                libc::sigaction(libc::SIGINT, ptr::null(), restored.as_mut_ptr()),
                0
            );
            let restored = restored.assume_init();

            assert_eq!(
                restored.sa_sigaction, prior_installed.sa_sigaction,
                "the handler must be restored exactly"
            );
            assert_eq!(
                restored.sa_flags, prior_installed.sa_flags,
                "SA_RESTART and SA_SIGINFO must both be restored, not dropped"
            );
            assert_eq!(
                libc::sigismember(&raw const restored.sa_mask, libc::SIGTERM),
                1,
                "the prior mask's SIGTERM member must be restored"
            );
            assert_eq!(
                libc::sigismember(&raw const restored.sa_mask, libc::SIGINT),
                0,
                "the prior mask must not have grown a spurious SIGINT member"
            );

            // Restore whatever disposition the test runner actually had
            // before this test touched SIGINT, so later tests are unaffected.
            libc::sigaction(libc::SIGINT, baseline.as_ptr(), ptr::null_mut());
        }
    }

    /// The hook runs as root, but sudo hands the plugin the invoking user's
    /// environment. The child must start in `/` with only the fixed
    /// `HOOK_ENV`, so nothing the caller exported (`OSHIOKI_CONFIG_DIR`,
    /// `CURL_HOME`, `HOME`, `SSL_CERT_FILE`, ...) reaches the root hook.
    #[cfg(target_os = "linux")]
    #[test]
    fn spawned_hook_starts_in_root_with_only_the_fixed_environment() {
        // The test process carries an ordinary environment; prove the child
        // does not inherit it rather than assuming it is empty.
        assert!(std::env::vars_os().next().is_some());
        let program = CString::new("/bin/sh").unwrap();
        let argv0 = CString::new("sh").unwrap();
        let flag = CString::new("-c").unwrap();
        let script =
            CString::new("tr '\\0' '\\n' </proc/$$/environ >&2; echo \"cwd=$(pwd)\" >&2; cat >&2")
                .unwrap();
        let argv = [argv0.as_c_str(), flag.as_c_str(), script.as_c_str()];
        let mut hook =
            spawn_hook_with(b"payload-line\n", program.as_c_str(), &argv).expect("spawn the child");
        let result = loop {
            if let Some(result) = reap_hook(&mut hook, false) {
                break result;
            }
        };
        assert_eq!(result, HookResult::Approved);
        let stderr = hook.stderr.take().expect("child stderr pipe");
        let mut output = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            // SAFETY: buffer is writable storage and stderr is an open pipe
            // descriptor owned by this test.
            let read =
                unsafe { libc::read(stderr.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
            if read <= 0 {
                break;
            }
            output.extend_from_slice(&buffer[..usize::try_from(read).unwrap()]);
        }
        let output = String::from_utf8(output).unwrap();
        let lines = output.lines().collect::<Vec<_>>();
        assert_eq!(
            lines,
            ["PATH=/usr/bin:/bin", "cwd=/", "payload-line"],
            "unexpected child environment or cwd: {output}"
        );
    }
}
