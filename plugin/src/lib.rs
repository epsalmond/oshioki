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
    _conversation: SudoConv,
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
    unsafe { capture_open_state(settings, user_info, submit_envp) }
}

/// Capture `settings`, `user_info`, and the session label (if any) out of
/// `submit_envp`, and map every failure to sudo's fatal open result.
///
/// # Safety
///
/// All three arrays must satisfy `parse_sudo_array`'s pointer contract.
unsafe fn capture_open_state(
    settings: *const *const c_char,
    user_info: *const *const c_char,
    submit_envp: *const *const c_char,
) -> c_int {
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
        if !has_required_identity(&user_info) {
            return Some(false);
        }
        let noninteractive = settings.iter().any(|(key, value)| {
            key == "noninteractive" && (value.is_empty() || value == "true" || value == "1")
        });
        *state = Some(OpenState {
            user_info,
            noninteractive,
            session_env,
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
            Some(info) => run_hook(&info),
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
) -> Option<SudoContext> {
    let state = OPEN_STATE.lock().ok()?.take()?;
    // SAFETY: The caller supplies the valid sudo arrays required below.
    unsafe {
        gather_context(
            command_info,
            run_argv,
            run_envp,
            &state.user_info,
            state.session_env.as_deref(),
            state.noninteractive,
        )
    }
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

/// Collect all sudo arrays into a single payload we can pipe to the hook.
///
/// # Safety
///
/// `command_info`, `run_argv`, and `run_envp` must be valid, NUL-terminated
/// pointers to NUL-terminated `char *` arrays (standard argv-style). `user_info`
/// must be a validated copy captured by `open`. These conditions are guaranteed
/// by the sudo plugin ABI and `gather_context_after_open`.
unsafe fn gather_context(
    command_info: *const *const c_char,
    run_argv: *const *const c_char,
    run_envp: *const *const c_char,
    user_info: &[(String, String)],
    session_env: Option<&str>,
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
    let has_cwd = info.iter().any(|(key, _)| key == "cwd");
    for (k, v) in user_info {
        push_kv(&mut payload, "caller.", k, v);
        if matches!(k.as_str(), "user" | "uid" | "tty") || (k == "cwd" && !has_cwd) {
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
    #[cfg(target_os = "linux")]
    if !noninteractive {
        push_kv(&mut payload, "meta.", "execution_hint", "1");
    }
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
fn run_hook(ctx: &SudoContext) -> c_int {
    INTERRUPTED.store(false, Ordering::Relaxed);
    let Some(_signals) = InterruptGuard::install() else {
        return 0;
    };
    // A hook that cannot be started (pipe or fork failure) asked no device.
    // It races as unavailable, so the password lane still decides.
    let mut hook = spawn_hook(ctx).unwrap_or_else(|| {
        write_fd(
            libc::STDERR_FILENO,
            b"[sudo/oshioki] could not start the approval hook\n",
        );
        HookChild {
            pid: None,
            stderr: None,
        }
    });

    #[cfg(target_os = "linux")]
    return run_hook_with_password(ctx, &mut hook);

    #[cfg(not(target_os = "linux"))]
    run_hook_without_password(&mut hook)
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

/// The PAM service files that decide whether the contextual PAM module is
/// live for sudo. `/etc/pam.d/sudo_local` is the macOS drop-in the installer
/// edits there; on Linux it simply does not exist and is skipped.
#[cfg(target_os = "linux")]
const SUDO_PAM_SERVICE_FILES: [&str; 2] = ["/etc/pam.d/sudo", "/etc/pam.d/sudo_local"];

/// True when any of `paths` has an uncommented `auth` line naming
/// `liboshioki_pam`, i.e. the contextual PAM lane is live for sudo.
///
/// This plugin's password lane calls `pam_start("sudo", ...)`. If the
/// contextual module were live at the same time, that call would recurse into
/// `liboshioki_pam` and a device approval could satisfy the password branch.
/// The installer's ordering makes the two mutually exclusive, but nothing in
/// the binaries enforced it; this is the binary-side check.
///
/// Plain reads only, no exec, and a read error is treated as "not present":
/// failing open keeps a host whose /etc/pam.d is unreadable on the password
/// lane it already had, and such a host cannot have a live module anyway --
/// the installer would not have been able to write one.
#[cfg(target_os = "linux")]
fn contextual_pam_lane_live(paths: &[&str]) -> bool {
    paths.iter().any(|path| {
        let Ok(contents) = std::fs::read_to_string(path) else {
            return false;
        };
        contents.lines().any(|line| {
            let line = line.trim_start();
            if line.starts_with('#') {
                return false;
            }
            let mut fields = line.split_whitespace();
            fields
                .next()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("auth"))
                && fields.any(|field| field.contains("liboshioki_pam"))
        })
    })
}

#[cfg(target_os = "linux")]
fn run_hook_with_password(ctx: &SudoContext, hook: &mut HookChild) -> c_int {
    // Never run both authentication lanes on one host. The device lane below
    // still runs; only the password lane is refused, and loudly.
    let contextual_pam_live = contextual_pam_lane_live(&SUDO_PAM_SERVICE_FILES);
    if contextual_pam_live {
        write_fd(
            libc::STDERR_FILENO,
            b"[sudo/oshioki] the contextual PAM module is live in the sudo PAM service; \
refusing the approval plugin's password lane (it would recurse into liboshioki_pam). \
Run `install-oshioki-hook --contextual-pam-status` and remove one of the two lanes.\n",
        );
        audit_pam_lane_conflict();
    }
    let mut password = if ctx.noninteractive || contextual_pam_live {
        None
    } else {
        spawn_password_process(&ctx.username)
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

#[cfg(not(target_os = "linux"))]
fn run_hook_without_password(hook: &mut HookChild) -> c_int {
    let deadline = std::time::Instant::now() + PASSWORD_RACE_TIMEOUT;
    loop {
        if INTERRUPTED.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline {
            cancel_hook(hook);
            drain_hook_stderr(hook, None);
            return 0;
        }
        drain_hook_stderr(hook, None);
        if let Some(result) = reap_hook(hook, true) {
            drain_hook_stderr(hook, None);
            return match result {
                HookResult::Approved => 1,
                HookResult::Denied | HookResult::Unavailable | HookResult::Failed => 0,
            };
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Record the refusal above. An operator who sees sudo stop offering a
/// password needs the reason in the authentication log, not only on a tty
/// that may have scrolled.
#[cfg(target_os = "linux")]
fn audit_pam_lane_conflict() {
    let Ok(message) = CString::new(
        "[oshioki] approval plugin password lane refused: liboshioki_pam is live in the sudo PAM service",
    ) else {
        return;
    };
    // SAFETY: message is NUL-terminated and is used as the format string
    // itself; it contains no format directives and no variable input.
    unsafe { libc::syslog(libc::LOG_AUTHPRIV | libc::LOG_WARNING, message.as_ptr()) };
}

#[cfg(target_os = "linux")]
fn audit_password_fallback(username: &str) {
    let Ok(format) = CString::new("[oshioki] password fallback approved for %s") else {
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

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PasswordResult {
    Approved,
    Rejected,
    Unavailable,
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
    prompt_ready: bool,
}

/// Spawn the hook, feed its context, and return its verified child identity.
/// The parent owns the returned pid and must reap it on every path.
fn spawn_hook(ctx: &SudoContext) -> Option<HookChild> {
    let path = CString::new(HOOK_PATH).expect("hook path contains no NUL");
    let arg0 = CString::new(HOOK_ARGV[0]).expect("argv[0] contains no NUL");
    let arg1 = CString::new(HOOK_ARGV[1]).expect("argv[1] contains no NUL");
    let arg2 = CString::new(HOOK_ARGV[2]).expect("argv[2] contains no NUL");
    let hook_args: [&CStr; 3] = [arg0.as_c_str(), arg1.as_c_str(), arg2.as_c_str()];
    spawn_hook_with(&ctx.payload, path.as_c_str(), &hook_args)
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
/// beats a password. A hook that never ran because it could not be executed
/// (127) reached no device, so it is unavailable like exit 2 and leaves the
/// password lane alive; the PAM module treats a spawn failure the same way.
/// A signal or any other status means the hook started and died for a reason
/// this side cannot see, and stays a failure.
fn hook_result(status: nix::sys::wait::WaitStatus) -> HookResult {
    match status {
        nix::sys::wait::WaitStatus::Exited(_, 0) => HookResult::Approved,
        nix::sys::wait::WaitStatus::Exited(_, 1) => HookResult::Denied,
        nix::sys::wait::WaitStatus::Exited(_, 2 | HOOK_EXEC_FAILED) => HookResult::Unavailable,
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
    let mut bytes = [0u8; 16];
    loop {
        // SAFETY: bytes is writable storage and ready is an open pipe
        // descriptor owned by this process.
        let read = unsafe { libc::read(ready_fd, bytes.as_mut_ptr().cast(), bytes.len()) };
        if read > 0 {
            let read = usize::try_from(read).expect("positive ready-pipe read length");
            for state in &bytes[..read] {
                worker.prompt_ready = *state == 1 && worker.pid.is_some();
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
fn redraw_password_prompt(worker: &mut PasswordWorker, execution_hint: bool) {
    if worker.prompt_ready && worker.pid.is_some() && worker.ready.is_some() {
        if execution_hint {
            write_fd(worker.tty.as_raw_fd(), b"Execution details require an updated approver. Use your password if unavailable.\n");
        }
        write_fd(worker.tty.as_raw_fd(), &worker.prompt);
    }
}

fn drain_hook_stderr(
    hook: &mut HookChild,
    #[cfg(target_os = "linux")] password: Option<&mut PasswordWorker>,
    #[cfg(not(target_os = "linux"))] _password: Option<&mut ()>,
) {
    #[cfg(target_os = "linux")]
    let (mut output_seen, mut execution_hint) = (false, false);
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
            #[cfg(not(target_os = "linux"))]
            write_fd(libc::STDERR_FILENO, &bytes[..read]);
            #[cfg(target_os = "linux")]
            {
                // The private display marker can arrive alongside ordinary
                // text. Only the password worker knows if input is still open.
                let mut parts =
                    bytes[..read].split(|b| *b == oshioki_protocol::v1::PRIVATE_EXECUTION_HINT);
                write_fd(libc::STDERR_FILENO, parts.next().unwrap_or_default());
                for part in parts {
                    execution_hint = true;
                    write_fd(libc::STDERR_FILENO, part);
                }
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
        redraw_password_prompt(worker, execution_hint);
    }
}

fn cancel_hook(hook: &mut HookChild) {
    if let Some(pid) = hook.pid {
        // SAFETY: pid was returned by fork and has not been reaped yet.
        unsafe { libc::kill(pid.as_raw(), libc::SIGTERM) };
        reap_after_signal_hook(hook);
    }
}

const CHILD_TERM_GRACE: Duration = Duration::from_millis(250);

fn reap_after_signal_hook(hook: &mut HookChild) {
    let deadline = std::time::Instant::now() + CHILD_TERM_GRACE;
    while hook.pid.is_some() && std::time::Instant::now() < deadline {
        if reap_hook(hook, true).is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let Some(pid) = hook.pid else {
        return;
    };
    // A child that ignores TERM cannot be allowed to hold sudo indefinitely.
    // The pid was retained from fork and is still unreaped, so this kill is
    // scoped to the hook child rather than an unrelated process.
    unsafe { libc::kill(pid.as_raw(), libc::SIGKILL) };
    reap_hook_blocking(hook);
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

fn reap_hook_blocking(hook: &mut HookChild) {
    while hook.pid.is_some() {
        let _ = reap_hook(hook, false);
    }
}

const PASSWORD_RACE_TIMEOUT: Duration = Duration::from_secs(95);

/// Start a separate password process before any password bytes are read. A
/// process boundary makes a stuck PAM module cancellable; the parent owns a
/// duplicate tty fd so it can restore termios after killing that process.
#[cfg(target_os = "linux")]
fn spawn_password_process(username: &str) -> Option<PasswordWorker> {
    let (tty, saved_termios) = open_tty_for_password()?;
    let child_tty = duplicate_fd(&tty)?;
    let (ready_read, ready_write) = nix::unistd::pipe().ok()?;
    set_nonblocking(ready_read.as_raw_fd());
    if !set_quiet_terminal(tty.as_raw_fd(), &saved_termios) {
        return None;
    }
    let username = username.to_owned();
    let prompt = format!("[sudo/oshioki] password for {username}: ").into_bytes();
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
                prompt,
                prompt_ready: false,
            })
        }
        Ok(nix::unistd::ForkResult::Child) => {
            drop(tty);
            drop(ready_read);
            reset_child_signals();
            let result =
                read_and_authenticate_password(&username, child_tty, saved_termios, &ready_write);
            let code = match result {
                PasswordResult::Approved => 0,
                PasswordResult::Rejected => 1,
                PasswordResult::Unavailable => 2,
                PasswordResult::Failed => 3,
            };
            // SAFETY: The child has restored its terminal before exiting.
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct PasswordTtyGuard {
    fd: RawFd,
    saved: libc::termios,
    flush_input: bool,
}

#[cfg(target_os = "linux")]
impl Drop for PasswordTtyGuard {
    fn drop(&mut self) {
        restore_terminal(self.fd, &self.saved, self.flush_input);
    }
}

/// Read one password using a pollable tty and authenticate it through the
/// system's `sudo` PAM service. The parent cancels this process with SIGTERM;
/// the parent-held tty descriptor then restores and flushes input before the
/// plugin returns.
#[cfg(target_os = "linux")]
fn read_and_authenticate_password(
    username: &str,
    tty: OwnedFd,
    saved: libc::termios,
    ready: &OwnedFd,
) -> PasswordResult {
    let fd = tty.as_raw_fd();
    // Resolved once, before any password bytes are read, from the same
    // descriptor the prompt and input are read from -- the terminal PAM
    // should see is this session's, not a generic alias.
    let tty_name = resolve_tty_name(fd).unwrap_or_else(fallback_tty_name);
    let mut tty_file = unsafe { std::fs::File::from_raw_fd(tty.into_raw_fd()) };
    // Declare the file before the guard so Rust drops the guard first; its
    // restore operation therefore always sees a live tty descriptor.
    let mut guard = PasswordTtyGuard {
        fd,
        saved,
        flush_input: false,
    };
    let prompt = format!("[sudo/oshioki] password for {username}: ");
    if tty_file.write_all(prompt.as_bytes()).is_err() || tty_file.flush().is_err() {
        guard.flush_input = true;
        return PasswordResult::Unavailable;
    }
    // The parent set quiet mode before fork. Signal readiness only after the
    // prompt is visible, so a redraw can never precede echo suppression.
    write_fd(ready.as_raw_fd(), &[1]);

    let deadline = std::time::Instant::now() + PASSWORD_RACE_TIMEOUT;
    let mut input = Vec::with_capacity(4096);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            zeroize_bytes(&mut input);
            guard.flush_input = true;
            return PasswordResult::Unavailable;
        }
        let timeout_ms = remaining.as_millis().min(100) as libc::c_int;
        let mut fds = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        // SAFETY: fds points to two initialized pollfd values for this call.
        let polled = unsafe { libc::poll(&raw mut fds, 1, timeout_ms) };
        if polled < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            zeroize_bytes(&mut input);
            guard.flush_input = true;
            return PasswordResult::Unavailable;
        }
        if fds.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let mut bytes = [0u8; 256];
            // SAFETY: bytes is writable storage and fd is open.
            let read = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
            if read <= 0 {
                zeroize_bytes(&mut input);
                guard.flush_input = true;
                return PasswordResult::Unavailable;
            }
            let read = usize::try_from(read).expect("positive read length");
            if read > 4096 - input.len() {
                zeroize_bytes(&mut bytes[..read]);
                zeroize_bytes(&mut input);
                guard.flush_input = true;
                return PasswordResult::Rejected;
            }
            input.extend_from_slice(&bytes[..read]);
            zeroize_bytes(&mut bytes[..read]);
            if let Some(end) = input.iter().position(|byte| *byte == b'\n') {
                // Stop advertising an input reader before handing the line to
                // PAM. The child remains alive while PAM authenticates, but it
                // no longer accepts another password line.
                write_fd(ready.as_raw_fd(), &[0]);
                let password_end = end
                    .checked_sub(1)
                    .filter(|index| input[*index] == b'\r')
                    .unwrap_or(end);
                let result = if input[..password_end].contains(&0) {
                    guard.flush_input = true;
                    PasswordResult::Rejected
                } else {
                    authenticate_password_line(
                        username,
                        &input[..password_end],
                        |username, password| authenticate_with_pam(username, password, &tty_name),
                    )
                };
                zeroize_bytes(&mut input);
                let _ = tty_file.write_all(b"\n");
                let _ = tty_file.flush();
                drop(tty_file);
                return result;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn authenticate_password_line<F>(username: &str, password: &[u8], authenticate: F) -> PasswordResult
where
    F: FnOnce(&str, &[u8]) -> PasswordResult,
{
    // Enter means "skip". Do not send an empty password through PAM, since
    // the host's sudo stack may count it as a failed authentication attempt.
    if password.is_empty() {
        return PasswordResult::Unavailable;
    }
    authenticate(username, password)
}

#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
fn fallback_tty_name() -> CString {
    CString::new("/dev/tty").expect("fallback tty path contains no NUL")
}

/// Resolve the real terminal path (e.g. `/dev/pts/3`) behind an open
/// descriptor with `ttyname_r`, so PAM's terminal-specific policies and audit
/// records see the actual invocation terminal instead of the generic
/// `/dev/tty` alias.
#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn authenticate_with_pam(username: &str, password: &[u8], tty: &CStr) -> PasswordResult {
    pam::authenticate(username, password, tty)
}

#[cfg(target_os = "linux")]
mod pam {
    use super::PasswordResult;
    use alloc::ffi::CString;
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr;

    const PAM_SUCCESS: c_int = 0;
    const PAM_CONV_ERR: c_int = 19;
    const PAM_PROMPT_ECHO_OFF: c_int = 1;
    const PAM_PROMPT_ECHO_ON: c_int = 2;
    const PAM_ERROR_MSG: c_int = 3;
    const PAM_TEXT_INFO: c_int = 4;
    const PAM_TTY: c_int = 3;
    const PAM_RUSER: c_int = 8;
    const PAM_SILENT: c_int = 0x8000;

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
    type PamEnd = unsafe extern "C" fn(*mut PamHandle, c_int) -> c_int;

    struct PamApi {
        library: *mut c_void,
        start: PamStart,
        authenticate: PamAuthenticate,
        acct_mgmt: PamAcctMgmt,
        set_item: PamSetItem,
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
            let name = CString::new("libpam.so.0").ok()?;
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
            let end = symbol(b"pam_end\0");
            if [start, authenticate, acct_mgmt, set_item, end]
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
            // representation used by this Linux target.
            Some(Self {
                library,
                start: unsafe { std::mem::transmute::<*mut c_void, PamStart>(start) },
                authenticate: unsafe {
                    std::mem::transmute::<*mut c_void, PamAuthenticate>(authenticate)
                },
                acct_mgmt: unsafe { std::mem::transmute::<*mut c_void, PamAcctMgmt>(acct_mgmt) },
                set_item: unsafe { std::mem::transmute::<*mut c_void, PamSetItem>(set_item) },
                end: unsafe { std::mem::transmute::<*mut c_void, PamEnd>(end) },
            })
        }
    }

    struct ConversationData {
        username: CString,
        password: Vec<u8>,
    }

    impl Drop for ConversationData {
        fn drop(&mut self) {
            super::zeroize_bytes(&mut self.password);
        }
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
            let data = unsafe { &*(data.cast::<ConversationData>()) };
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
                let source = match unsafe { (*message).style } {
                    PAM_PROMPT_ECHO_OFF => &data.password,
                    PAM_PROMPT_ECHO_ON => data.username.as_bytes_with_nul(),
                    PAM_ERROR_MSG | PAM_TEXT_INFO => continue,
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

    pub(super) fn authenticate(username: &str, password: &[u8], tty: &CStr) -> PasswordResult {
        let Some(api) = PamApi::load() else {
            return PasswordResult::Unavailable;
        };
        let Ok(user) = CString::new(username) else {
            return PasswordResult::Rejected;
        };
        let Ok(pass) = CString::new(password) else {
            return PasswordResult::Rejected;
        };
        let mut data = ConversationData {
            username: user,
            password: pass.into_bytes_with_nul(),
        };
        let conv = PamConv {
            conv: Some(conversation),
            data_ptr: (&raw mut data).cast(),
        };
        let service = CString::new("sudo").expect("PAM service contains no NUL");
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
        if start != PAM_SUCCESS {
            if !handle.is_null() {
                // SAFETY: PAM returned a handle even though startup failed;
                // end it before releasing the dynamically loaded API.
                unsafe { (api.end)(handle, start) };
            }
            return PasswordResult::Rejected;
        }
        if handle.is_null() {
            return PasswordResult::Rejected;
        }
        // Keep the host's sudo PAM service while supplying the same context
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
        // SAFETY: handle was initialized by successful pam_start and the
        // callback remains valid for the lifetime of this handle.
        let auth = unsafe { (api.authenticate)(handle, 0) };
        let account = if auth == PAM_SUCCESS {
            // SAFETY: same live PAM handle and callback data as above.
            unsafe { (api.acct_mgmt)(handle, PAM_SILENT) }
        } else {
            auth
        };
        // SAFETY: handle is ended exactly once after the final PAM operation.
        unsafe { (api.end)(handle, account) };
        if auth == PAM_SUCCESS && account == PAM_SUCCESS {
            PasswordResult::Approved
        } else {
            PasswordResult::Rejected
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn conversation_data() -> ConversationData {
            ConversationData {
                username: CString::new("fixture").unwrap(),
                password: CString::new("password").unwrap().into_bytes_with_nul(),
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
            let prompt = PamMessage {
                style: PAM_PROMPT_ECHO_OFF,
                msg: ptr::null(),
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

        #[test]
        fn empty_password_skips_pam_but_whitespace_reaches_it() {
            let mut calls = 0;
            let empty = super::super::authenticate_password_line("fixture", b"", |_, _| {
                calls += 1;
                PasswordResult::Approved
            });
            assert_eq!(empty, PasswordResult::Unavailable);
            assert_eq!(calls, 0);

            let whitespace =
                super::super::authenticate_password_line("fixture", b" ", |_, password| {
                    calls += 1;
                    assert_eq!(password, b" ");
                    PasswordResult::Rejected
                });
            assert_eq!(whitespace, PasswordResult::Rejected);
            assert_eq!(calls, 1);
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
    #[cfg(target_os = "linux")]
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
    /// beats a password, 2 is unavailable. A hook that could not be executed
    /// at all (`execvp` failed, so the forked child exits 127) never reached
    /// a device and is unavailable too: a missing or non-executable hook must
    /// not take the password lane away. Anything else -- a signal, another
    /// status -- stays a failure.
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
            HookResult::Failed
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

    #[cfg(target_os = "linux")]
    #[test]
    fn contextual_pam_lane_detected_only_on_a_live_auth_line() {
        let live = temp_pam_file(
            "live",
            "#%PAM-1.0\n# BEGIN oshioki pam\nauth       sufficient     /lib/security/liboshioki_pam.so\n# END oshioki pam\n@include common-auth\n",
        );
        let indented = temp_pam_file(
            "indented",
            "\tauth sufficient /usr/local/lib/pam/liboshioki_pam.dylib\n",
        );
        let commented = temp_pam_file(
            "commented",
            "#%PAM-1.0\n#auth      sufficient     liboshioki_pam.so\n  # auth sufficient liboshioki_pam.so\n@include common-auth\n",
        );
        let other_type = temp_pam_file("session", "session    optional       liboshioki_pam.so\n");
        let stock = temp_pam_file(
            "stock",
            "#%PAM-1.0\n@include common-auth\n@include common-account\n",
        );
        let absent =
            std::env::temp_dir().join(format!("oshioki-plugin-pam-absent-{}", std::process::id()));

        let as_str = |path: &std::path::Path| path.to_str().unwrap().to_owned();
        assert!(contextual_pam_lane_live(&[&as_str(&live)]));
        assert!(contextual_pam_lane_live(&[&as_str(&indented)]));
        assert!(!contextual_pam_lane_live(&[&as_str(&commented)]));
        assert!(!contextual_pam_lane_live(&[&as_str(&other_type)]));
        assert!(!contextual_pam_lane_live(&[&as_str(&stock)]));
        // A missing or unreadable file fails open to "not present".
        assert!(!contextual_pam_lane_live(&[&as_str(&absent)]));
        assert!(!contextual_pam_lane_live(&[]));
        // Any one live file in the set is enough: this is the macOS shape,
        // where /etc/pam.d/sudo is stock and sudo_local carries the block.
        assert!(contextual_pam_lane_live(&[
            &as_str(&stock),
            &as_str(&absent),
            &as_str(&live),
        ]));

        for path in [live, indented, commented, other_type, stock] {
            let _ = std::fs::remove_file(path);
        }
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
    }

    fn capture_test_identity(values: &[&[u8]]) -> bool {
        let (_strings, pointers) = c_array(values);
        // SAFETY: The pointer array is NUL-terminated and its C strings live
        // for the duration of the call.
        unsafe { capture_open_state(ptr::null(), pointers.as_ptr(), ptr::null()) == SUDO_RC_OK }
    }

    fn capture_test_open_result(values: &[&[u8]]) -> c_int {
        let (_strings, pointers) = c_array(values);
        // SAFETY: The pointer array is NUL-terminated and its C strings live
        // for the duration of the call.
        unsafe { capture_open_state(ptr::null(), pointers.as_ptr(), ptr::null()) }
    }

    fn capture_test_open_with_settings(settings: &[&[u8]], values: &[&[u8]]) -> c_int {
        let (_setting_strings, setting_ptrs) = c_array(settings);
        let (_strings, pointers) = c_array(values);
        // SAFETY: Both pointer arrays are NUL-terminated and their C strings
        // live for the duration of the call.
        unsafe { capture_open_state(setting_ptrs.as_ptr(), pointers.as_ptr(), ptr::null()) }
    }

    /// Captures open state with an explicit `submit_envp`, for tests that
    /// need to observe the session label extracted from it.
    fn capture_test_open_with_envp(user_info: &[&[u8]], submit_envp: &[&[u8]]) -> c_int {
        let (_user_info_strings, user_info_ptrs) = c_array(user_info);
        let (_envp_strings, envp_ptrs) = c_array(submit_envp);
        // SAFETY: Both pointer arrays are NUL-terminated and their C strings
        // live for the duration of the call.
        unsafe { capture_open_state(ptr::null(), user_info_ptrs.as_ptr(), envp_ptrs.as_ptr()) }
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
        assert!(
            !String::from_utf8(context.payload)
                .unwrap()
                .contains("meta.execution_hint")
        );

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

    unsafe extern "C" fn noop_conversation(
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

    #[cfg(target_os = "linux")]
    #[test]
    fn execution_hint_only_accompanies_a_live_password_prompt() {
        use std::io::Read as _;
        let (reader, tty) = nix::unistd::pipe().unwrap();
        let (ready, writer) = nix::unistd::pipe().unwrap();
        let mut worker = PasswordWorker {
            pid: Some(nix::unistd::Pid::this()),
            tty,
            // SAFETY: termios is a C struct of integers. No terminal is touched.
            saved_termios: unsafe { core::mem::zeroed() },
            terminal_needs_flush: false,
            ready: Some(ready),
            prompt: b"password: ".to_vec(),
            prompt_ready: false,
        };
        set_nonblocking(worker.ready.as_ref().unwrap().as_raw_fd());
        let (read, write) = nix::unistd::pipe().unwrap();
        set_nonblocking(read.as_raw_fd());
        let mut hook = HookChild {
            pid: None,
            stderr: Some(read),
        };
        let marker = [oshioki_protocol::v1::PRIVATE_EXECUTION_HINT];
        let mut signal = || {
            write_fd(write.as_raw_fd(), &marker);
            drain_hook_stderr(&mut hook, Some(&mut worker));
        };
        signal();
        write_fd(writer.as_raw_fd(), &[1]);
        signal();
        write_fd(writer.as_raw_fd(), &[0]);
        signal();
        drop(worker);
        let mut output = String::new();
        std::fs::File::from(reader)
            .read_to_string(&mut output)
            .unwrap();
        assert_eq!(
            output,
            "Execution details require an updated approver. Use your password if unavailable.\npassword: "
        );
    }

    #[test]
    fn gather_context_preserves_positional_argv() {
        let context = gather_test_context(
            &[b"command=/usr/bin/echo"],
            &[b"/usr/bin/echo", b"hello", b"world with spaces", b"-n"],
            &[],
        )
        .unwrap();

        let payload = String::from_utf8(context.payload).unwrap();
        assert_eq!(
            payload.contains("meta.execution_hint=1\n"),
            cfg!(target_os = "linux")
        );
        assert_eq!(
            payload.replace("meta.execution_hint=1\n", ""),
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
