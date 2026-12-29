//! Windows UAC elevation target inspection and context enrichment.
//!
//! Portable parsing helpers live in safe Rust and are covered by Linux unit
//! tests. Win32 process, Authenticode, version-resource, and registry lookups
//! stay isolated inside the `#[cfg(windows)]` `imp` module.

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use oshioki_protocol::{
    ObservedUacTargetV1, TrustedUacContextV1, UAC_REQUEST_TYPE, UAC_WIRE_VERSION, UacRequestKindV1,
    UacRequestV1, UacTargetV1, UacTrustStateV1,
};
use rand::RngCore as _;

use crate::uac_etw::UacScanEvent;

const UAC_REQUEST_LIFETIME_SECS: i64 = 90;

const SHELL_OR_INTERPRETER_BASENAMES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wt.exe",
    "bash.exe",
    "wsl.exe",
];

/// Sanitizes an optional Windows metadata string for `UacRequestV1` fields
/// that forbid ASCII control characters.
pub fn sanitize_no_control(value: Option<String>, max_bytes: usize) -> Option<String> {
    let text = value?;
    let cleaned: String = text
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(truncate_utf8(trimmed, max_bytes))
}

/// Sanitizes an optional command-line field (strips NUL characters only).
pub fn sanitize_no_nul(value: Option<String>, max_bytes: usize) -> Option<String> {
    let text = value?;
    let cleaned = text.replace('\0', "");
    if cleaned.is_empty() {
        return None;
    }
    Some(truncate_utf8(&cleaned, max_bytes))
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Maps `AMSI_UAC_TRUST_STATE` (`0=Trusted`, `1=Untrusted`, `2=Blocked`).
pub fn map_trust_state(raw: u8) -> UacTrustStateV1 {
    match raw {
        0 => UacTrustStateV1::Trusted,
        1 => UacTrustStateV1::Untrusted,
        2 => UacTrustStateV1::Blocked,
        _ => UacTrustStateV1::Unknown,
    }
}

/// Parses a Windows `Zone.Identifier` alternate data stream (`ZoneId`,
/// `HostUrl`, `ReferrerUrl`).
pub fn parse_zone_identifier(contents: &str) -> (Option<u32>, Option<String>, Option<String>) {
    let mut zone_id = None;
    let mut host_url = None;
    let mut referrer_url = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('[') || line.starts_with(';') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("ZoneId") {
            zone_id = val.parse::<u32>().ok();
        } else if key.eq_ignore_ascii_case("HostUrl") {
            host_url = sanitize_no_control(Some(val.to_owned()), 8 * 1024);
        } else if key.eq_ignore_ascii_case("ReferrerUrl") {
            referrer_url = sanitize_no_control(Some(val.to_owned()), 8 * 1024);
        }
    }
    (zone_id, host_url, referrer_url)
}

/// Tokenizes a Windows command line respecting double-quoted segments.
fn split_windows_cmdline(cmdline: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in cmdline.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_msi_flag(token: &str) -> bool {
    let Some(flag) = token.strip_prefix('/').or_else(|| token.strip_prefix('-')) else {
        return false;
    };
    flag.eq_ignore_ascii_case("i")
        || flag.eq_ignore_ascii_case("package")
        || flag.eq_ignore_ascii_case("x")
        || flag.eq_ignore_ascii_case("a")
        || flag.eq_ignore_ascii_case("j")
        || flag.eq_ignore_ascii_case("ju")
        || flag.eq_ignore_ascii_case("jm")
}

fn strip_attached_msi_flag(token: &str) -> Option<&str> {
    let rest = token
        .strip_prefix('/')
        .or_else(|| token.strip_prefix('-'))?;
    for prefix in ["package", "i", "x", "a"] {
        if rest
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
            && let Some(tail) = rest.get(prefix.len()..)
        {
            let tail = tail.trim_matches('"');
            if !tail.is_empty() && tail.to_ascii_lowercase().ends_with(".msi") {
                return Some(tail);
            }
        }
    }
    None
}

/// Extracts the target `.msi` package path from an `msiexec.exe` command line
/// (handling `/i`, `/package`, `/x`, `/a`, `-i`, quoted paths, etc.).
pub fn extract_msi_path_from_cmdline(cmdline: &str) -> Option<String> {
    let tokens = split_windows_cmdline(cmdline);
    let mut expect_path = false;
    for token in &tokens {
        let trimmed = token.trim_matches('"');
        if expect_path {
            expect_path = false;
            if !trimmed.is_empty() && !trimmed.starts_with('/') && !trimmed.starts_with('-') {
                return Some(trimmed.to_owned());
            }
        }
        if is_msi_flag(trimmed) {
            expect_path = true;
            continue;
        }
        if let Some(attached) = strip_attached_msi_flag(trimmed) {
            return Some(attached.to_owned());
        }
    }
    // Fallback: any standalone token ending in `.msi`.
    tokens
        .into_iter()
        .map(|t| t.trim_matches('"').to_owned())
        .find(|t| t.to_ascii_lowercase().ends_with(".msi"))
}

/// Returns whether `path` refers to a known Windows shell or script
/// interpreter binary (`cmd.exe`, `powershell.exe`, `pwsh.exe`, etc.).
pub fn is_shell_or_interpreter_path(path: &str) -> bool {
    let basename = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .trim_matches('"')
        .to_ascii_lowercase();
    SHELL_OR_INTERPRETER_BASENAMES.contains(&basename.as_str())
}

/// Returns whether `path` refers to `msiexec.exe` (case-insensitive basename).
pub fn is_msiexec_path(path: &str) -> bool {
    let basename = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .trim_matches('"');
    basename.eq_ignore_ascii_case("msiexec.exe")
}

/// Normalizes a PE `OriginalFilename` string by trimming whitespace/quotes and
/// stripping a trailing `.mui` suffix used by split MUI system resources.
pub fn normalize_original_filename(name: &str) -> &str {
    let trimmed = name.trim().trim_matches('"');
    if let Some((prefix, suffix)) = trimmed.rsplit_once('.')
        && suffix.eq_ignore_ascii_case("mui")
    {
        prefix
    } else {
        trimmed
    }
}

/// Classifies an executable by both its path and PE `OriginalFilename` version
/// string, returning `(is_shell_or_interpreter, is_msiexec)`.
///
/// Renamed copies of `msiexec.exe` (`OriginalFilename` matches `msiexec.exe`
/// while the file path does not) are flagged as both `is_msiexec` (so any
/// `.msi` target is extracted and inspected) and `is_shell_or_interpreter` (so
/// the approver warns even when no `.msi` path is present on the command line).
pub fn classify_exe_role(path: &str, original_filename: Option<&str>) -> (bool, bool) {
    let orig = original_filename.map(normalize_original_filename);
    let path_is_msiexec = is_msiexec_path(path);
    let orig_is_msiexec = orig.is_some_and(is_msiexec_path);
    let is_shell = is_shell_or_interpreter_path(path)
        || orig.is_some_and(is_shell_or_interpreter_path)
        || (orig_is_msiexec && !path_is_msiexec);
    let is_msiexec = path_is_msiexec || orig_is_msiexec;
    (is_shell, is_msiexec)
}

/// Builds a best-effort `ObservedUacTargetV1` solely from an ETW `UacScan`
/// event without touching the filesystem or registry.
///
/// Used when binary enrichment times out (for example, an attacker-held oplock)
/// or hits the enrichment concurrency limit so ETW-reported executable paths,
/// command lines, MSI metadata, and COM CLSIDs are never blanked.
pub fn fallback_target_from_scan(scan: Option<UacScanEvent>) -> ObservedUacTargetV1 {
    let Some(ev) = scan else {
        return ObservedUacTargetV1::Unavailable {
            reason: Some("UAC scan metadata was not received from ETW".into()),
        };
    };
    let trust_state = map_trust_state(ev.trust_state);
    let caller_pid = (ev.requestor_pid != 0).then_some(ev.requestor_pid);

    let (request_kind, is_shell_or_interpreter) = match ev.request_type {
        // AMSI_UAC_REQUEST_TYPE_EXE (0)
        0 => {
            let app_name = sanitize_no_control(ev.exe_application_name, 64 * 1024)
                .unwrap_or_else(|| "<unknown>".into());
            let cmdline = sanitize_no_nul(ev.exe_command_line, 64 * 1024);
            let dll_param = sanitize_no_nul(ev.exe_dll_param, 64 * 1024);
            let is_shell = is_shell_or_interpreter_path(&app_name);
            (
                UacRequestKindV1::Exe {
                    application_name: app_name,
                    command_line: cmdline,
                    dll_param,
                },
                is_shell,
            )
        }
        // AMSI_UAC_REQUEST_TYPE_COM (1)
        1 => {
            let clsid = sanitize_no_control(ev.com_clsid, 128)
                .unwrap_or_else(|| "{00000000-0000-0000-0000-000000000000}".into());
            let server_binary = sanitize_no_control(ev.com_server_binary, 64 * 1024);
            let requestor = sanitize_no_control(ev.com_requestor, 1024);
            let is_shell = server_binary
                .as_deref()
                .is_some_and(is_shell_or_interpreter_path);
            (
                UacRequestKindV1::Com {
                    clsid,
                    friendly_name: None,
                    server_binary,
                    requestor,
                },
                is_shell,
            )
        }
        // AMSI_UAC_REQUEST_TYPE_MSI (2)
        2 => {
            let msi_path = sanitize_no_control(ev.msi_path, 64 * 1024);
            (
                UacRequestKindV1::Msi {
                    action: sanitize_no_control(ev.msi_action, 1024),
                    package_name: sanitize_no_control(ev.msi_package_name, 1024),
                    product_name: sanitize_no_control(ev.msi_product_name, 1024),
                    publisher: sanitize_no_control(ev.msi_publisher, 1024),
                    version: sanitize_no_control(ev.msi_version, 1024),
                    path: msi_path,
                },
                false,
            )
        }
        // AMSI_UAC_REQUEST_TYPE_AX (3)
        3 => {
            let src = sanitize_no_control(ev.activex_local_install_source, 64 * 1024);
            (
                UacRequestKindV1::ActiveX {
                    local_install_source: src,
                },
                false,
            )
        }
        // AMSI_UAC_REQUEST_TYPE_PACKAGED_APP (4)
        4 => {
            let app_name = sanitize_no_control(ev.packaged_app_name, 1024);
            let cmdline = sanitize_no_nul(ev.packaged_app_command_line, 64 * 1024);
            let is_shell = app_name
                .as_deref()
                .is_some_and(is_shell_or_interpreter_path);
            (
                UacRequestKindV1::PackagedApp {
                    application_name: app_name,
                    command_line: cmdline,
                    package_family_name: sanitize_no_control(ev.packaged_app_family_name, 1024),
                    application_id: sanitize_no_control(ev.packaged_app_id, 1024),
                },
                is_shell,
            )
        }
        other => {
            return ObservedUacTargetV1::Unavailable {
                reason: Some(format!("unrecognized AMSI UAC request type ({other})")),
            };
        }
    };

    ObservedUacTargetV1::Available(UacTargetV1 {
        request_kind,
        trust_state,
        binary: None,
        msi_package: None,
        caller_pid,
        caller_chain: Vec::new(),
        is_shell_or_interpreter,
    })
}

/// Returns whether `path` is a strict local drive-letter absolute path
/// (`[A-Za-z]:\...`), rejecting UNC shares (`\\server\share`), `WebDAV` paths,
/// Win32 device/extended prefixes (`\\.\`, `\\?\`), relative paths, NUL bytes,
/// and embedded alternate-data-stream colons.
pub fn is_safe_local_disk_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() <= 3 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    if bytes.contains(&0) {
        return false;
    }
    // Reject additional colons (e.g. NTFS alternate data stream syntax) in target paths.
    if bytes[2..].contains(&b':') {
        return false;
    }
    true
}

/// Bounds-checks a pointer and byte length returned by `VerQueryValueW`
/// strictly inside `block` before reading from it.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn ver_slice_in_block(
    block: &[u8],
    ptr: *const std::ffi::c_void,
    byte_len: usize,
) -> Option<&[u8]> {
    if ptr.is_null() || byte_len == 0 {
        return None;
    }
    let base = block.as_ptr() as usize;
    let addr = ptr as usize;
    let offset = addr.checked_sub(base)?;
    let end = offset.checked_add(byte_len)?;
    block.get(offset..end)
}

/// Returns whether `exe_path` matches `%SystemRoot%\System32\consent.exe`
/// case-insensitively after stripping an optional `\\?\` prefix.
pub fn is_consent_exe_path(exe_path: &str, system_root: &str) -> bool {
    let normalized_exe = exe_path.strip_prefix(r"\\?\").unwrap_or(exe_path);
    let normalized_root = system_root
        .strip_prefix(r"\\?\")
        .unwrap_or(system_root)
        .trim_end_matches('\\');
    if normalized_root.is_empty() {
        return false;
    }
    let expected = format!(r"{normalized_root}\System32\consent.exe");
    normalized_exe.eq_ignore_ascii_case(&expected)
}

/// Builds and validates a `UacRequestV1` from trusted host metadata and
/// observed target information.
#[allow(clippy::too_many_arguments)]
pub fn build_uac_request(
    host: &str,
    session_id: u32,
    requesting_user: Option<String>,
    requesting_sid: Option<String>,
    target_admin_account: &str,
    secure_desktop: bool,
    observed: ObservedUacTargetV1,
    issued_at: i64,
) -> Result<UacRequestV1> {
    let mut nonce = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let request = UacRequestV1 {
        version: UAC_WIRE_VERSION,
        request_type: UAC_REQUEST_TYPE.into(),
        request_id: uuid::Uuid::new_v4().to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        trusted: TrustedUacContextV1 {
            host: host.to_owned(),
            session_id,
            requesting_user: sanitize_no_control(requesting_user, 256),
            requesting_sid: sanitize_no_control(requesting_sid, 256),
            target_admin_account: target_admin_account.to_owned(),
            secure_desktop,
        },
        observed,
        issued_at,
        expires_at: issued_at.saturating_add(UAC_REQUEST_LIFETIME_SECS),
    };
    request.validate()?;
    Ok(request)
}

#[cfg(windows)]
pub use imp::{
    VerifiedConsentPeer, enrich_target, inspect_binary, is_system_consent_process,
    resolve_requesting_user, verify_consent_peer, wait_process_exit,
};

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::{
        collections::{HashMap, HashSet},
        ffi::c_void,
        fmt::Write as _,
        fs::OpenOptions,
        io::{self, Read as _, Seek as _, SeekFrom},
        os::windows::{
            fs::OpenOptionsExt as _,
            io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
        },
        ptr::{null, null_mut},
        time::Duration,
    };

    use anyhow::{Context as _, Result, bail};
    use oshioki_protocol::{
        MAX_UAC_CALLER_CHAIN_LEN, ObservedUacTargetV1, UacBinaryInfoV1, UacProcessEntryV1,
        UacRequestKindV1, UacSignatureStatusV1, UacTargetV1,
    };
    use sha2::{Digest as _, Sha256};
    use windows_sys::Win32::{
        Foundation::{
            ERROR_SUCCESS, FILETIME, HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
        },
        Security::{
            Authorization::ConvertSidToStringSidW,
            Cryptography::{
                CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                CERT_SHA1_HASH_PROP_ID,
                Catalog::{
                    CATALOG_INFO, CryptCATAdminAcquireContext2,
                    CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
                    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
                    CryptCATCatalogInfoFromContext,
                },
                CertGetCertificateContextProperty, CertGetNameStringW,
            },
            GetTokenInformation, ImpersonateLoggedOnUser, IsWellKnownSid, LookupAccountSidW,
            RevertToSelf, TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
            WinTrust::{
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
                WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
                WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
                WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
                WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
                WTHelperProvDataFromStateData, WinVerifyTrust,
            },
        },
        Storage::FileSystem::{
            FILE_SHARE_READ, FILE_TYPE_DISK, GetDriveTypeW, GetFileType, GetFileVersionInfoSizeW,
            GetFileVersionInfoW, GetFinalPathNameByHandleW, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, VOLUME_NAME_DOS, VerQueryValueW,
        },
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegOpenKeyExW,
                RegQueryValueExW,
            },
            RemoteDesktop::{
                WTS_CURRENT_SERVER_HANDLE, WTSDomainName, WTSFreeMemory,
                WTSQuerySessionInformationW, WTSQueryUserToken, WTSUserName,
            },
            Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
                SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS,
                SERVICE_STATUS_PROCESS,
            },
            SystemInformation::GetSystemWindowsDirectoryW,
            Threading::{
                GetProcessTimes, INFINITE, OpenProcess, OpenProcessToken,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
                WaitForSingleObject,
            },
        },
    };

    use super::{
        classify_exe_role, extract_msi_path_from_cmdline, is_consent_exe_path, is_msiexec_path,
        is_safe_local_disk_path, is_shell_or_interpreter_path, map_trust_state,
        normalize_original_filename, parse_zone_identifier, sanitize_no_control, sanitize_no_nul,
        ver_slice_in_block,
    };
    use crate::uac_etw::UacScanEvent;

    /// Maximum file size hashed for SHA-256 (256 MiB).
    const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;
    /// Maximum `Zone.Identifier` stream bytes read (16 KiB).
    const MAX_ZONE_ID_BYTES: usize = 16 * 1024;
    /// `TRUST_E_NOSIGNATURE` (`0x800B0100`).
    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32.cast_signed();
    /// Win32 `GetDriveTypeW` constants for local (non-remote) drives.
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;

    /// Authenticated `consent.exe` pipe peer with a live `PROCESS_SYNCHRONIZE`
    /// handle and creation timestamp so the service can detect exact exit and
    /// reject stale PID-reuse ETW records.
    pub struct VerifiedConsentPeer {
        pub consent_pid: u32,
        pub creation_time_100ns: i64,
        pub process_handle: OwnedHandle,
    }

    fn filetime_to_i64(ft: FILETIME) -> i64 {
        let raw = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
        i64::try_from(raw).unwrap_or(i64::MAX)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn query_process_image(handle: HANDLE) -> Option<String> {
        let mut buf = vec![0_u16; 1024];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `handle` is a live process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
        if unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &raw mut len) } == 0 {
            return None;
        }
        let used = (len as usize).min(buf.len());
        Some(String::from_utf16_lossy(&buf[..used]))
    }

    fn is_token_local_system(token: HANDLE) -> bool {
        let mut buffer = [0_u64; 32];
        let mut len = 0_u32;
        let Ok(buf_len) = u32::try_from(size_of_val(&buffer)) else {
            return false;
        };
        // SAFETY: reading `TokenUser` into aligned `buffer`.
        if unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast::<c_void>(),
                buf_len,
                &raw mut len,
            )
        } == 0
        {
            return false;
        }
        // SAFETY: `buffer` holds a valid `TOKEN_USER`.
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if sid.is_null() {
            return false;
        }
        // SAFETY: `sid` points into `buffer`, live for this call.
        unsafe { IsWellKnownSid(sid, WinLocalSystemSid) != 0 }
    }

    /// Returns whether `pid` is currently `%SystemRoot%\System32\consent.exe`
    /// running with a `WinLocalSystemSid` process token. Used by the ETW
    /// callback to reject spoofed `UacScan` events from unprivileged emitters.
    pub fn is_system_consent_process(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: limited read-only query of the event emitter process.
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_h.is_null() {
            return false;
        }
        // SAFETY: owned process handle.
        let proc_h = unsafe { OwnedHandle::from_raw_handle(proc_h.cast()) };
        let Some(image) = query_process_image(proc_h.as_raw_handle().cast()) else {
            return false;
        };
        let Ok(root) = system_root_dir() else {
            return false;
        };
        if !is_consent_exe_path(&image, &root) {
            return false;
        }
        let mut tok: HANDLE = null_mut();
        // SAFETY: opening emitter token for `TOKEN_QUERY`.
        if unsafe { OpenProcessToken(proc_h.as_raw_handle().cast(), TOKEN_QUERY, &raw mut tok) }
            == 0
            || tok.is_null()
        {
            return false;
        }
        // SAFETY: owned token handle.
        let tok = unsafe { OwnedHandle::from_raw_handle(tok.cast()) };
        is_token_local_system(tok.as_raw_handle().cast())
    }

    fn system_root_dir() -> Result<String> {
        let mut buf = vec![0_u16; 512];
        let cap = u32::try_from(buf.len())?;
        // SAFETY: `buf` is writable for `cap` UTF-16 code units.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), cap) };
        if len == 0 || len >= cap {
            return Err(io::Error::last_os_error()).context("query SystemRoot");
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }

    fn appinfo_service_pid() -> Result<u32> {
        // SAFETY: opening local Service Control Manager for read-only connect.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return Err(io::Error::last_os_error()).context("OpenSCManagerW");
        }
        let service_name = wide("Appinfo");
        // SAFETY: `scm` is live and `service_name` is NUL-terminated.
        let svc = unsafe { OpenServiceW(scm, service_name.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: closing SCM handle.
            unsafe {
                CloseServiceHandle(scm);
            }
            return Err(err).context("OpenServiceW(Appinfo)");
        }
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0_u32;
        let ok = unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&raw mut ssp).cast::<u8>(),
                u32::try_from(size_of::<SERVICE_STATUS_PROCESS>())?,
                &raw mut needed,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: closing service and SCM handles.
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            return Err(err).context("QueryServiceStatusEx(Appinfo)");
        }
        if ssp.dwProcessId == 0 {
            bail!("Appinfo service has no active process ID");
        }
        Ok(ssp.dwProcessId)
    }

    fn snapshot_processes() -> HashMap<u32, (u32, String)> {
        let mut map = HashMap::new();
        // SAFETY: read-only process snapshot.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        // SAFETY: `snap` is a new owned kernel handle.
        let snap = unsafe { OwnedHandle::from_raw_handle(snap.cast()) };
        let Ok(struct_size) = u32::try_from(size_of::<PROCESSENTRY32W>()) else {
            return map;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: struct_size,
            ..Default::default()
        };
        // SAFETY: `snap` is live and `entry.dwSize` is initialized.
        let mut ok = unsafe { Process32FirstW(snap.as_raw_handle().cast(), &raw mut entry) };
        while ok != 0 {
            let exe_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..exe_len]);
            map.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));
            entry.dwSize = struct_size;
            // SAFETY: same live snapshot and valid `PROCESSENTRY32W`.
            ok = unsafe { Process32NextW(snap.as_raw_handle().cast(), &raw mut entry) };
        }
        map
    }

    /// Verifies that `consent_pid` is `%SystemRoot%\System32\consent.exe`
    /// spawned directly by the `Appinfo` service, and keeps an owned
    /// `PROCESS_SYNCHRONIZE` handle to track its exit.
    pub fn verify_consent_peer(consent_pid: u32) -> Result<VerifiedConsentPeer> {
        if consent_pid == 0 {
            bail!("invalid consent.exe PID");
        }
        // SAFETY: opening target process for limited query + exit wait.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                consent_pid,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error()).context("open consent.exe process");
        }
        // SAFETY: `handle` was just opened and is owned here.
        let process_handle = unsafe { OwnedHandle::from_raw_handle(handle.cast()) };

        let image = query_process_image(process_handle.as_raw_handle().cast())
            .context("query consent.exe image path")?;
        let root = system_root_dir()?;
        if !is_consent_exe_path(&image, &root) {
            bail!("pipe peer is not System32\\consent.exe");
        }

        let appinfo_pid = appinfo_service_pid()?;
        let procs = snapshot_processes();
        let Some(&(parent_pid, _)) = procs.get(&consent_pid) else {
            bail!("consent.exe not found in process table");
        };
        if parent_pid != appinfo_pid {
            bail!("consent.exe parent PID does not match Appinfo service");
        }

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `process_handle` has `PROCESS_QUERY_LIMITED_INFORMATION` and all out pointers are valid.
        if unsafe {
            GetProcessTimes(
                process_handle.as_raw_handle().cast(),
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("query consent.exe creation time");
        }

        Ok(VerifiedConsentPeer {
            consent_pid,
            creation_time_100ns: filetime_to_i64(creation),
            process_handle,
        })
    }

    /// Waits for `handle` to signal process exit, up to `timeout` (or forever
    /// if `None`). Returns `true` if the process exited.
    pub fn wait_process_exit(handle: &OwnedHandle, timeout: Option<Duration>) -> bool {
        let millis = timeout.map_or(INFINITE, |d| {
            u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
        });
        // SAFETY: `handle` is a live process handle opened with `PROCESS_SYNCHRONIZE`.
        unsafe { WaitForSingleObject(handle.as_raw_handle().cast(), millis) == WAIT_OBJECT_0 }
    }

    /// Resolves `(DOMAIN\User, SID)` from `requestor_pid`'s process token,
    /// falling back to the logged-in Terminal Services session user token for
    /// `session_id`.
    pub fn resolve_requesting_user(
        requestor_pid: Option<u32>,
        session_id: u32,
    ) -> (Option<String>, Option<String>) {
        if let Some(pid) = requestor_pid
            && pid != 0
            && let Some((user, sid)) = resolve_user_from_pid(pid)
        {
            return (Some(user), Some(sid));
        }
        if let Some((user, sid)) = resolve_user_from_session_token(session_id) {
            return (Some(user), Some(sid));
        }
        (resolve_user_from_session(session_id), None)
    }

    fn resolve_user_from_token(token: HANDLE) -> Option<(String, String)> {
        let mut buffer = [0_u64; 32];
        let mut len = 0_u32;
        let buf_len = u32::try_from(size_of_val(&buffer)).ok()?;
        // SAFETY: reading `TokenUser` into aligned `buffer`.
        if unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast::<c_void>(),
                buf_len,
                &raw mut len,
            )
        } == 0
        {
            return None;
        }
        // SAFETY: `buffer` holds a valid `TOKEN_USER`.
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if sid.is_null() {
            return None;
        }
        let mut raw_sid_text = null_mut();
        // SAFETY: formatting live SID into LocalAlloc UTF-16 string.
        if unsafe { ConvertSidToStringSidW(sid, &raw mut raw_sid_text) } == 0 {
            return None;
        }
        // SAFETY: `raw_sid_text` is NUL-terminated LocalAlloc string.
        let sid_str = unsafe {
            let mut n = 0;
            while *raw_sid_text.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(raw_sid_text, n));
            LocalFree(raw_sid_text.cast());
            s
        };

        let mut name = [0_u16; 256];
        let mut name_len = 256_u32;
        let mut domain = [0_u16; 256];
        let mut domain_len = 256_u32;
        let mut use_kind = 0;
        // SAFETY: looking up account name for `sid`.
        let user = if unsafe {
            LookupAccountSidW(
                null(),
                sid,
                name.as_mut_ptr(),
                &raw mut name_len,
                domain.as_mut_ptr(),
                &raw mut domain_len,
                &raw mut use_kind,
            )
        } != 0
        {
            let dom = String::from_utf16_lossy(&domain[..(domain_len as usize).min(domain.len())]);
            let usr = String::from_utf16_lossy(&name[..(name_len as usize).min(name.len())]);
            if dom.is_empty() {
                usr
            } else {
                format!("{dom}\\{usr}")
            }
        } else {
            sid_str.clone()
        };
        Some((user, sid_str))
    }

    fn resolve_user_from_pid(pid: u32) -> Option<(String, String)> {
        // SAFETY: opening requestor process for token query.
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_h.is_null() {
            return None;
        }
        // SAFETY: owned process handle.
        let proc_h = unsafe { OwnedHandle::from_raw_handle(proc_h.cast()) };
        let mut tok: HANDLE = null_mut();
        // SAFETY: `proc_h` is live and `tok` is a valid out pointer.
        if unsafe { OpenProcessToken(proc_h.as_raw_handle().cast(), TOKEN_QUERY, &raw mut tok) }
            == 0
            || tok.is_null()
        {
            return None;
        }
        // SAFETY: owned token handle.
        let tok = unsafe { OwnedHandle::from_raw_handle(tok.cast()) };
        resolve_user_from_token(tok.as_raw_handle().cast())
    }

    fn resolve_user_from_session_token(session_id: u32) -> Option<(String, String)> {
        let mut tok: HANDLE = null_mut();
        // SAFETY: `OshiokiElevation` runs as `LocalSystem` with `SE_TCB_NAME`.
        if unsafe { WTSQueryUserToken(session_id, &raw mut tok) } == 0 || tok.is_null() {
            return None;
        }
        // SAFETY: owned token handle.
        let tok = unsafe { OwnedHandle::from_raw_handle(tok.cast()) };
        resolve_user_from_token(tok.as_raw_handle().cast())
    }

    fn wts_query_string(session_id: u32, info_class: i32) -> Option<String> {
        let mut ptr: *mut u16 = null_mut();
        let mut bytes = 0_u32;
        // SAFETY: querying WTS session string for `session_id`.
        if unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session_id,
                info_class,
                &raw mut ptr,
                &raw mut bytes,
            )
        } == 0
            || ptr.is_null()
        {
            return None;
        }
        // SAFETY: WTS allocated a NUL-terminated UTF-16 string of `bytes` bytes.
        let result = unsafe {
            let max_units = (bytes as usize) / 2;
            let slice = std::slice::from_raw_parts(ptr, max_units);
            let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let s = String::from_utf16_lossy(&slice[..len]);
            WTSFreeMemory(ptr.cast::<c_void>());
            s
        };
        (!result.is_empty()).then_some(result)
    }

    fn resolve_user_from_session(session_id: u32) -> Option<String> {
        let user = wts_query_string(session_id, WTSUserName)?;
        match wts_query_string(session_id, WTSDomainName) {
            Some(domain) => Some(format!("{domain}\\{user}")),
            None => Some(user),
        }
    }

    fn walk_caller_chain(start_pid: u32) -> Vec<UacProcessEntryV1> {
        if start_pid == 0 {
            return Vec::new();
        }
        let procs = snapshot_processes();
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut current = start_pid;
        while current != 0 && chain.len() < MAX_UAC_CALLER_CHAIN_LEN && seen.insert(current) {
            let Some(&(parent_pid, ref fallback_name)) = procs.get(&current) else {
                break;
            };
            // Try full path via OpenProcess; fall back to Toolhelp image name.
            let full_image = {
                // SAFETY: limited read-only query of ancestor process image path.
                let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, current) };
                if h.is_null() {
                    None
                } else {
                    // SAFETY: owned process handle.
                    let owned = unsafe { OwnedHandle::from_raw_handle(h.cast()) };
                    query_process_image(owned.as_raw_handle().cast())
                }
            };
            if let Some(image) = sanitize_no_control(
                Some(full_image.unwrap_or_else(|| fallback_name.clone())),
                64 * 1024,
            ) {
                chain.push(UacProcessEntryV1 {
                    pid: current,
                    image,
                });
            }
            if parent_pid == current {
                break;
            }
            current = parent_pid;
        }
        chain
    }

    fn hash_file_bounded(file: &mut std::fs::File) -> Option<String> {
        let meta = file.metadata().ok()?;
        if meta.len() > MAX_HASH_BYTES {
            return None;
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; 64 * 1024];
        let mut total = 0_u64;
        loop {
            let read = file.read(&mut buf).ok()?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > MAX_HASH_BYTES {
                return None;
            }
            hasher.update(&buf[..read]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        Some(hex)
    }

    fn extract_cert_details(cert: *const CERT_CONTEXT) -> Option<UacSignatureStatusV1> {
        if cert.is_null() {
            return None;
        }
        let get_name = |flags: u32| -> Option<String> {
            let mut buf = [0_u16; 256];
            // SAFETY: `cert` is a live `CERT_CONTEXT` and `buf` holds 256 UTF-16 units.
            let len = unsafe {
                CertGetNameStringW(
                    cert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    flags,
                    null(),
                    buf.as_mut_ptr(),
                    256,
                )
            };
            if len <= 1 {
                return None;
            }
            let used = ((len as usize) - 1).min(buf.len());
            sanitize_no_control(Some(String::from_utf16_lossy(&buf[..used])), 1024)
        };
        let publisher = get_name(0)?;
        let issuer = get_name(CERT_NAME_ISSUER_FLAG);

        let mut hash = [0_u8; 20];
        let mut hash_len = 20_u32;
        // SAFETY: reading 20-byte SHA-1 thumbprint from live `CERT_CONTEXT`.
        let thumbprint = if unsafe {
            CertGetCertificateContextProperty(
                cert,
                CERT_SHA1_HASH_PROP_ID,
                hash.as_mut_ptr().cast::<c_void>(),
                &raw mut hash_len,
            )
        } != 0
            && hash_len == 20
        {
            let mut hex = String::with_capacity(40);
            for b in hash {
                let _ = write!(hex, "{b:02X}");
            }
            Some(hex)
        } else {
            None
        };

        Some(UacSignatureStatusV1::Verified {
            publisher,
            issuer,
            thumbprint,
        })
    }

    fn extract_signer_from_wvt_state(state_data: HANDLE) -> Option<UacSignatureStatusV1> {
        if state_data.is_null() {
            return None;
        }
        // SAFETY: `state_data` is live between `WTD_STATEACTION_VERIFY` and `WTD_STATEACTION_CLOSE`.
        unsafe {
            let prov_data = WTHelperProvDataFromStateData(state_data);
            if prov_data.is_null() {
                return None;
            }
            let sgnr = WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0);
            if sgnr.is_null() {
                return None;
            }
            let prov_cert = WTHelperGetProvCertFromChain(sgnr, 0);
            if prov_cert.is_null() {
                return None;
            }
            extract_cert_details((*prov_cert).pCert)
        }
    }

    #[allow(clippy::too_many_lines)]
    fn verify_catalog_signature(
        path_w: &[u16],
        file_handle: HANDLE,
    ) -> Option<UacSignatureStatusV1> {
        let mut cat_admin: isize = 0;
        let sha256_alg = wide("SHA256");
        // SAFETY: acquiring SHA-256 catalog admin context.
        if unsafe {
            CryptCATAdminAcquireContext2(&raw mut cat_admin, null(), sha256_alg.as_ptr(), null(), 0)
        } == 0
        {
            return None;
        }

        let mut hash_len = 0_u32;
        // SAFETY: probing catalog hash length for `file_handle`.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                file_handle,
                &raw mut hash_len,
                null_mut(),
                0,
            );
        }
        if hash_len == 0 || hash_len > 256 {
            // SAFETY: releasing catalog admin context.
            unsafe {
                CryptCATAdminReleaseContext(cat_admin, 0);
            }
            return None;
        }
        let mut hash_buf = vec![0_u8; hash_len as usize];
        // SAFETY: computing file catalog hash.
        if unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                file_handle,
                &raw mut hash_len,
                hash_buf.as_mut_ptr(),
                0,
            )
        } == 0
        {
            // SAFETY: releasing catalog admin context.
            unsafe {
                CryptCATAdminReleaseContext(cat_admin, 0);
            }
            return None;
        }

        let mut prev_cat: isize = 0;
        // SAFETY: enumerating matching catalog context for `hash_buf`.
        let cat_ctx = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                cat_admin,
                hash_buf.as_ptr(),
                hash_len,
                0,
                &raw mut prev_cat,
            )
        };
        if cat_ctx == 0 {
            // SAFETY: releasing catalog admin context.
            unsafe {
                CryptCATAdminReleaseContext(cat_admin, 0);
            }
            return None;
        }

        let mut cat_info = CATALOG_INFO {
            cbStruct: u32::try_from(size_of::<CATALOG_INFO>()).unwrap_or(0),
            wszCatalogFile: [0; 260],
        };
        let mut verified = None;
        // SAFETY: querying catalog file path from `cat_ctx`.
        if unsafe { CryptCATCatalogInfoFromContext(cat_ctx, &raw mut cat_info, 0) } != 0 {
            let mut member_tag = String::with_capacity(hash_buf.len() * 2);
            for b in &hash_buf {
                let _ = write!(member_tag, "{b:02X}");
            }
            let tag_w = wide(&member_tag);
            let mut wci = WINTRUST_CATALOG_INFO {
                cbStruct: u32::try_from(size_of::<WINTRUST_CATALOG_INFO>()).unwrap_or(0),
                dwCatalogVersion: 0,
                pcwszCatalogFilePath: cat_info.wszCatalogFile.as_ptr(),
                pcwszMemberTag: tag_w.as_ptr(),
                pcwszMemberFilePath: path_w.as_ptr(),
                hMemberFile: file_handle,
                pbCalculatedFileHash: hash_buf.as_mut_ptr(),
                cbCalculatedFileHash: hash_len,
                pcCatalogContext: null_mut(),
                hCatAdmin: cat_admin,
            };
            let mut wtd = WINTRUST_DATA {
                cbStruct: u32::try_from(size_of::<WINTRUST_DATA>()).unwrap_or(0),
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_CATALOG,
                Anonymous: WINTRUST_DATA_0 {
                    pCatalog: &raw mut wci,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
                ..Default::default()
            };
            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            // SAFETY: invoking `WinVerifyTrust` against the resolved Windows catalog.
            let status = unsafe {
                WinVerifyTrust(null_mut(), &raw mut action, (&raw mut wtd).cast::<c_void>())
            };
            if status == 0 {
                verified = Some(extract_signer_from_wvt_state(wtd.hWVTStateData).unwrap_or(
                    UacSignatureStatusV1::Verified {
                        publisher: "Verified Catalog Publisher".into(),
                        issuer: None,
                        thumbprint: None,
                    },
                ));
            }
            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: releasing `hWVTStateData` allocated by `WTD_STATEACTION_VERIFY`.
            unsafe {
                WinVerifyTrust(null_mut(), &raw mut action, (&raw mut wtd).cast::<c_void>());
            }
        }

        // SAFETY: releasing catalog context and admin context.
        unsafe {
            CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
            CryptCATAdminReleaseContext(cat_admin, 0);
        }
        verified
    }

    fn verify_authenticode(path_w: &[u16], file_handle: HANDLE) -> UacSignatureStatusV1 {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: u32::try_from(size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
            pcwszFilePath: path_w.as_ptr(),
            hFile: file_handle,
            pgKnownSubject: null_mut(),
        };
        let mut wtd = WINTRUST_DATA {
            cbStruct: u32::try_from(size_of::<WINTRUST_DATA>()).unwrap_or(0),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &raw mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `wtd` and `file_info` stay live across `WinVerifyTrust`.
        let status =
            unsafe { WinVerifyTrust(null_mut(), &raw mut action, (&raw mut wtd).cast::<c_void>()) };

        // Extract signer certificate strictly from the verified `hWVTStateData`
        // handle without reopening the target file by path.
        let result = if status == 0 {
            extract_signer_from_wvt_state(wtd.hWVTStateData).unwrap_or(
                UacSignatureStatusV1::Verified {
                    publisher: "Verified Publisher".into(),
                    issuer: None,
                    thumbprint: None,
                },
            )
        } else if status == TRUST_E_NOSIGNATURE {
            if let Some(cat_verified) = verify_catalog_signature(path_w, file_handle) {
                cat_verified
            } else {
                UacSignatureStatusV1::Unsigned
            }
        } else {
            UacSignatureStatusV1::Invalid {
                reason: format!("WinVerifyTrust failed (0x{:08X})", status.cast_unsigned()),
            }
        };

        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: closing WVT state handle allocated during `WTD_STATEACTION_VERIFY`.
        unsafe {
            WinVerifyTrust(null_mut(), &raw mut action, (&raw mut wtd).cast::<c_void>());
        }
        result
    }

    struct VersionStrings {
        product_name: Option<String>,
        file_description: Option<String>,
        company_name: Option<String>,
        file_version: Option<String>,
        original_filename: Option<String>,
    }

    fn query_version_strings(path_w: &[u16]) -> VersionStrings {
        let empty = VersionStrings {
            product_name: None,
            file_description: None,
            company_name: None,
            file_version: None,
            original_filename: None,
        };
        let mut dummy = 0_u32;
        // SAFETY: probing version resource size for `path_w`.
        let size = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &raw mut dummy) };
        if size == 0 || size > 1024 * 1024 {
            return empty;
        }
        let mut block = vec![0_u8; size as usize];
        // SAFETY: reading version resource into `block`.
        if unsafe {
            GetFileVersionInfoW(
                path_w.as_ptr(),
                0,
                size,
                block.as_mut_ptr().cast::<c_void>(),
            )
        } == 0
        {
            return empty;
        }

        // Determine translation (lang/codepage), defaulting to US English Unicode.
        let mut trans_ptr: *mut c_void = null_mut();
        let mut trans_len = 0_u32;
        let trans_sub = wide(r"\VarFileInfo\Translation");
        // SAFETY: querying `\VarFileInfo\Translation` inside `block`.
        let (lang, cp) = if unsafe {
            VerQueryValueW(
                block.as_ptr().cast::<c_void>(),
                trans_sub.as_ptr(),
                &raw mut trans_ptr,
                &raw mut trans_len,
            )
        } != 0
            && let Some(bytes) = ver_slice_in_block(&block, trans_ptr, trans_len as usize)
            && bytes.len() >= 4
        {
            (
                u16::from_le_bytes([bytes[0], bytes[1]]),
                u16::from_le_bytes([bytes[2], bytes[3]]),
            )
        } else {
            (0x0409, 0x04B0)
        };

        let query_field = |field: &str| -> Option<String> {
            let sub = wide(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{field}"));
            let mut val_ptr: *mut c_void = null_mut();
            let mut val_len = 0_u32;
            // SAFETY: querying UTF-16 string value inside `block`.
            if unsafe {
                VerQueryValueW(
                    block.as_ptr().cast::<c_void>(),
                    sub.as_ptr(),
                    &raw mut val_ptr,
                    &raw mut val_len,
                )
            } == 0
                || val_ptr.is_null()
                || val_len == 0
            {
                return None;
            }
            let byte_len = (val_len as usize).checked_mul(size_of::<u16>())?;
            let bytes = ver_slice_in_block(&block, val_ptr, byte_len)?;
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&c| c != 0)
                .collect();
            sanitize_no_control(Some(String::from_utf16_lossy(&units)), 1024)
        };

        VersionStrings {
            product_name: query_field("ProductName"),
            file_description: query_field("FileDescription"),
            company_name: query_field("CompanyName"),
            file_version: query_field("FileVersion"),
            original_filename: query_field("OriginalFilename"),
        }
    }

    /// RAII guard that reverts thread impersonation on every exit path and
    /// aborts the process if `RevertToSelf` ever fails (mirroring `win.rs`).
    struct UserImpersonationGuard;

    impl Drop for UserImpersonationGuard {
        fn drop(&mut self) {
            // SAFETY: no preconditions; reverting thread impersonation back to `SYSTEM`.
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }

    fn try_impersonate_pid(pid: u32) -> Option<UserImpersonationGuard> {
        if pid == 0 {
            return None;
        }
        // SAFETY: opening requestor process for token query + duplicate.
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_h.is_null() {
            return None;
        }
        // SAFETY: owned process handle.
        let proc_h = unsafe { OwnedHandle::from_raw_handle(proc_h.cast()) };
        let mut tok: HANDLE = null_mut();
        // SAFETY: opening primary token with `TOKEN_QUERY | TOKEN_DUPLICATE` for `ImpersonateLoggedOnUser`.
        if unsafe {
            OpenProcessToken(
                proc_h.as_raw_handle().cast(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &raw mut tok,
            )
        } == 0
            || tok.is_null()
        {
            return None;
        }
        // SAFETY: owned token handle.
        let tok = unsafe { OwnedHandle::from_raw_handle(tok.cast()) };
        // SAFETY: `tok` is a valid primary token opened with `TOKEN_QUERY | TOKEN_DUPLICATE`.
        if unsafe { ImpersonateLoggedOnUser(tok.as_raw_handle().cast()) } == 0 {
            return None;
        }
        Some(UserImpersonationGuard)
    }

    fn try_impersonate_session(session_id: u32) -> Option<UserImpersonationGuard> {
        let mut tok: HANDLE = null_mut();
        // SAFETY: `OshiokiElevation` runs as `LocalSystem` with `SE_TCB_NAME`.
        if unsafe { WTSQueryUserToken(session_id, &raw mut tok) } == 0 || tok.is_null() {
            return None;
        }
        // SAFETY: owned primary token handle returned by `WTSQueryUserToken`.
        let tok = unsafe { OwnedHandle::from_raw_handle(tok.cast()) };
        // SAFETY: `tok` is a valid primary user token for `session_id`.
        if unsafe { ImpersonateLoggedOnUser(tok.as_raw_handle().cast()) } == 0 {
            return None;
        }
        Some(UserImpersonationGuard)
    }

    fn try_impersonate_requestor(
        requestor_pid: Option<u32>,
        session_id: u32,
    ) -> Option<UserImpersonationGuard> {
        requestor_pid
            .and_then(try_impersonate_pid)
            .or_else(|| try_impersonate_session(session_id))
    }

    fn is_local_non_remote_drive(path: &str) -> bool {
        let Some(drive) = path.as_bytes().first().copied() else {
            return false;
        };
        if !drive.is_ascii_alphabetic() {
            return false;
        }
        let root_w = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
        // SAFETY: `root_w` is a NUL-terminated 3-char drive root (`X:\`).
        let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        matches!(
            drive_type,
            DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK
        )
    }

    fn is_disk_handle(file: &std::fs::File) -> bool {
        // SAFETY: `file` is a live open handle.
        unsafe { GetFileType(file.as_raw_handle().cast()) == FILE_TYPE_DISK }
    }

    fn final_path_is_local_disk(file: &std::fs::File) -> bool {
        let mut buf = vec![0_u16; 1024];
        let cap = u32::try_from(buf.len()).unwrap_or(1024);
        // SAFETY: `file` is a live open handle and `buf` holds `cap` UTF-16 units.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle().cast(),
                buf.as_mut_ptr(),
                cap,
                VOLUME_NAME_DOS,
            )
        };
        if len == 0 || len >= cap {
            return false;
        }
        let resolved = String::from_utf16_lossy(&buf[..len as usize]);
        let stripped = resolved.strip_prefix(r"\\?\").unwrap_or(&resolved);
        is_safe_local_disk_path(stripped) && is_local_non_remote_drive(stripped)
    }

    fn open_safe_local_disk_file(path: &str) -> Option<std::fs::File> {
        if !is_safe_local_disk_path(path) || !is_local_non_remote_drive(path) {
            return None;
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(path)
            .ok()?;
        if !is_disk_handle(&file) || !final_path_is_local_disk(&file) {
            return None;
        }
        Some(file)
    }

    fn read_zone_identifier(path: &str) -> (Option<u32>, Option<String>, Option<String>) {
        if !is_safe_local_disk_path(path) || !is_local_non_remote_drive(path) {
            return (None, None, None);
        }
        let ads_path = format!("{path}:Zone.Identifier");
        let Ok(mut file) = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(&ads_path)
        else {
            return (None, None, None);
        };
        if !is_disk_handle(&file) {
            return (None, None, None);
        }
        let mut buf = vec![0_u8; MAX_ZONE_ID_BYTES];
        let Ok(n) = file.read(&mut buf) else {
            return (None, None, None);
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        parse_zone_identifier(&text)
    }

    /// Inspects one executable or `.msi` file for SHA-256, Authenticode,
    /// version resources, and `Zone.Identifier` Mark-of-the-Web metadata under
    /// the desktop session user's token (failing closed if impersonation is
    /// unavailable).
    pub fn inspect_binary(path: &str, session_id: u32) -> UacBinaryInfoV1 {
        inspect_binary_for_requestor(path, None, session_id).0
    }

    fn inspect_binary_for_requestor(
        path: &str,
        requestor_pid: Option<u32>,
        session_id: u32,
    ) -> (UacBinaryInfoV1, Option<String>) {
        let sanitized_path = sanitize_no_control(Some(path.to_owned()), 64 * 1024)
            .unwrap_or_else(|| path.to_owned());
        let unavailable = || UacBinaryInfoV1 {
            path: sanitized_path.clone(),
            sha256: None,
            signature: UacSignatureStatusV1::Unavailable,
            product_name: None,
            file_description: None,
            company_name: None,
            file_version: None,
            zone_id: None,
            host_url: None,
            referrer_url: None,
        };

        // Reject any non-local-disk or remote-drive path BEFORE touching the filesystem.
        if !is_safe_local_disk_path(path) || !is_local_non_remote_drive(path) {
            return (unavailable(), None);
        }

        let path_w = wide(path);
        // Open user-referenced files strictly under the requesting user's token
        // (requestor process first, falling back to session user token). Never
        // fall open to opening attacker-controlled paths as `SYSTEM`.
        let (opened, ver, (zone_id, host_url, referrer_url)) = {
            let Some(_impersonation) = try_impersonate_requestor(requestor_pid, session_id) else {
                return (unavailable(), None);
            };
            let Some(file) = open_safe_local_disk_file(path) else {
                return (unavailable(), None);
            };
            let ver = query_version_strings(&path_w);
            let zone = read_zone_identifier(path);
            (file, ver, zone)
        };

        let mut file = opened;
        let sha256 = hash_file_bounded(&mut file);
        let _ = file.seek(SeekFrom::Start(0));
        let signature = verify_authenticode(&path_w, file.as_raw_handle().cast());

        (
            UacBinaryInfoV1 {
                path: sanitized_path,
                sha256,
                signature,
                product_name: ver.product_name,
                file_description: ver.file_description,
                company_name: ver.company_name,
                file_version: ver.file_version,
                zone_id,
                host_url,
                referrer_url,
            },
            ver.original_filename,
        )
    }

    fn lookup_com_friendly_name(clsid: &str) -> Option<String> {
        let key_path = wide(&format!(r"SOFTWARE\Classes\CLSID\{clsid}"));
        let mut key: HKEY = null_mut();
        // SAFETY: read-only open of HKLM\SOFTWARE\Classes\CLSID\{...}.
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                key_path.as_ptr(),
                0,
                KEY_READ,
                &raw mut key,
            )
        } != ERROR_SUCCESS
        {
            return None;
        }
        let mut reg_type = 0_u32;
        let mut buf = [0_u16; 256];
        let mut byte_len = u32::try_from(size_of_val(&buf)).unwrap_or(512);
        // SAFETY: querying default `(Default)` string value from `key`.
        let status = unsafe {
            RegQueryValueExW(
                key,
                null(),
                null(),
                &raw mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &raw mut byte_len,
            )
        };
        // SAFETY: closing opened registry key.
        unsafe {
            RegCloseKey(key);
        }
        if status != ERROR_SUCCESS || reg_type != REG_SZ {
            return None;
        }
        let units = (byte_len as usize / 2).min(buf.len());
        let len = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
        sanitize_no_control(Some(String::from_utf16_lossy(&buf[..len])), 1024)
    }

    /// Converts an ETW `UacScanEvent` (if received) into a rich
    /// `ObservedUacTargetV1` with binary inspection, MSI extraction, COM
    /// lookup, and ancestor process chain.
    #[allow(clippy::too_many_lines)]
    pub fn enrich_target(scan: Option<UacScanEvent>, session_id: u32) -> ObservedUacTargetV1 {
        let Some(ev) = scan else {
            return ObservedUacTargetV1::Unavailable {
                reason: Some("UAC scan metadata was not received from ETW".into()),
            };
        };
        let trust_state = map_trust_state(ev.trust_state);
        let caller_pid = (ev.requestor_pid != 0).then_some(ev.requestor_pid);
        let caller_chain = caller_pid.map_or_else(Vec::new, walk_caller_chain);

        let inspect = |path: &str| inspect_binary_for_requestor(path, caller_pid, session_id);
        let (request_kind, binary, msi_package, is_shell_or_interpreter) = match ev.request_type {
            // AMSI_UAC_REQUEST_TYPE_EXE (0)
            0 => {
                let app_name = sanitize_no_control(ev.exe_application_name, 64 * 1024)
                    .unwrap_or_else(|| "<unknown>".into());
                let cmdline = sanitize_no_nul(ev.exe_command_line, 64 * 1024);
                let dll_param = sanitize_no_nul(ev.exe_dll_param, 64 * 1024);
                let (bin, orig_filename) = if app_name == "<unknown>" {
                    (None, None)
                } else {
                    let (info, orig) = inspect(&app_name);
                    (Some(info), orig)
                };
                let (is_shell, is_msiexec) = classify_exe_role(&app_name, orig_filename.as_deref());
                let msi_pkg = if is_msiexec
                    && let Some(ref cmd) = cmdline
                    && let Some(msi_path) = extract_msi_path_from_cmdline(cmd)
                {
                    Some(inspect(&msi_path).0)
                } else {
                    None
                };
                (
                    UacRequestKindV1::Exe {
                        application_name: app_name,
                        command_line: cmdline,
                        dll_param,
                    },
                    bin,
                    msi_pkg,
                    is_shell,
                )
            }
            // AMSI_UAC_REQUEST_TYPE_COM (1)
            1 => {
                let clsid = sanitize_no_control(ev.com_clsid, 128)
                    .unwrap_or_else(|| "{00000000-0000-0000-0000-000000000000}".into());
                let friendly_name = lookup_com_friendly_name(&clsid);
                let server_binary = sanitize_no_control(ev.com_server_binary, 64 * 1024);
                let requestor = sanitize_no_control(ev.com_requestor, 1024);
                let (bin, orig_filename) = match server_binary.as_deref() {
                    Some(path) => {
                        let (info, orig) = inspect(path);
                        (Some(info), orig)
                    }
                    None => (None, None),
                };
                let is_shell = server_binary
                    .as_deref()
                    .is_some_and(is_shell_or_interpreter_path)
                    || orig_filename.as_deref().is_some_and(|orig| {
                        let norm = normalize_original_filename(orig);
                        is_shell_or_interpreter_path(norm) || is_msiexec_path(norm)
                    });
                (
                    UacRequestKindV1::Com {
                        clsid,
                        friendly_name,
                        server_binary,
                        requestor,
                    },
                    bin,
                    None,
                    is_shell,
                )
            }
            // AMSI_UAC_REQUEST_TYPE_MSI (2)
            2 => {
                let msi_path = sanitize_no_control(ev.msi_path, 64 * 1024);
                let msi_pkg = msi_path.as_deref().map(|path| inspect(path).0);
                (
                    UacRequestKindV1::Msi {
                        action: sanitize_no_control(ev.msi_action, 1024),
                        package_name: sanitize_no_control(ev.msi_package_name, 1024),
                        product_name: sanitize_no_control(ev.msi_product_name, 1024),
                        publisher: sanitize_no_control(ev.msi_publisher, 1024),
                        version: sanitize_no_control(ev.msi_version, 1024),
                        path: msi_path,
                    },
                    None,
                    msi_pkg,
                    false,
                )
            }
            // AMSI_UAC_REQUEST_TYPE_AX (3)
            3 => {
                let src = sanitize_no_control(ev.activex_local_install_source, 64 * 1024);
                let (bin, orig_filename) = match src.as_deref() {
                    Some(path) => {
                        let (info, orig) = inspect(path);
                        (Some(info), orig)
                    }
                    None => (None, None),
                };
                let is_shell = orig_filename.as_deref().is_some_and(|orig| {
                    let norm = normalize_original_filename(orig);
                    is_shell_or_interpreter_path(norm) || is_msiexec_path(norm)
                });
                (
                    UacRequestKindV1::ActiveX {
                        local_install_source: src,
                    },
                    bin,
                    None,
                    is_shell,
                )
            }
            // AMSI_UAC_REQUEST_TYPE_PACKAGED_APP (4)
            4 => {
                let app_name = sanitize_no_control(ev.packaged_app_name, 1024);
                let cmdline = sanitize_no_nul(ev.packaged_app_command_line, 64 * 1024);
                let is_shell = app_name
                    .as_deref()
                    .is_some_and(is_shell_or_interpreter_path);
                (
                    UacRequestKindV1::PackagedApp {
                        application_name: app_name,
                        command_line: cmdline,
                        package_family_name: sanitize_no_control(ev.packaged_app_family_name, 1024),
                        application_id: sanitize_no_control(ev.packaged_app_id, 1024),
                    },
                    None,
                    None,
                    is_shell,
                )
            }
            other => {
                return ObservedUacTargetV1::Unavailable {
                    reason: Some(format!("unrecognized AMSI UAC request type ({other})")),
                };
            }
        };

        ObservedUacTargetV1::Available(UacTargetV1 {
            request_kind,
            trust_state,
            binary,
            msi_package,
            caller_pid,
            caller_chain,
            is_shell_or_interpreter,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oshioki_protocol::{UacRequestKindV1, UacTargetV1};

    #[test]
    fn parses_zone_identifier_ini_streams() {
        let sample = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.org/downloads\r\nHostUrl=https://cdn.example.org/app.exe\r\n";
        let (zone, host, referrer) = parse_zone_identifier(sample);
        assert_eq!(zone, Some(3));
        assert_eq!(host.as_deref(), Some("https://cdn.example.org/app.exe"));
        assert_eq!(referrer.as_deref(), Some("https://example.org/downloads"));

        assert_eq!(parse_zone_identifier(""), (None, None, None));
        assert_eq!(
            parse_zone_identifier("ZoneId=notanumber\n"),
            (None, None, None)
        );
    }

    #[test]
    fn extracts_msi_paths_from_msiexec_command_lines() {
        assert_eq!(
            extract_msi_path_from_cmdline(
                r#"msiexec.exe /i "C:\Users\alice\Downloads\setup v1.msi" /qn"#
            )
            .as_deref(),
            Some(r"C:\Users\alice\Downloads\setup v1.msi")
        );
        assert_eq!(
            extract_msi_path_from_cmdline(r"msiexec /package C:\Temp\app.msi").as_deref(),
            Some(r"C:\Temp\app.msi")
        );
        assert_eq!(
            extract_msi_path_from_cmdline(r"msiexec.exe -x C:\Temp\old.msi").as_deref(),
            Some(r"C:\Temp\old.msi")
        );
        assert_eq!(
            extract_msi_path_from_cmdline(r#"msiexec /i"C:\Temp\tight.msi""#).as_deref(),
            Some(r"C:\Temp\tight.msi")
        );
        assert_eq!(extract_msi_path_from_cmdline("msiexec.exe /?"), None);
        // Multi-byte UTF-8 arguments must never panic on non-char-boundary slicing.
        assert_eq!(extract_msi_path_from_cmdline("msiexec.exe /é"), None);
        assert_eq!(extract_msi_path_from_cmdline("msiexec.exe -é"), None);
        assert_eq!(extract_msi_path_from_cmdline("msiexec.exe /🚀"), None);
        assert_eq!(
            extract_msi_path_from_cmdline("msiexec.exe /packä.msi"),
            Some("/packä.msi".into())
        );
        assert_eq!(
            extract_msi_path_from_cmdline(r#"msiexec.exe /é /i "C:\Temp\café.msi""#).as_deref(),
            Some(r"C:\Temp\café.msi")
        );
    }

    #[test]
    fn rejects_non_local_disk_paths() {
        for safe in [
            r"C:\Windows\System32\cmd.exe",
            r"d:\Installers\app.msi",
            r"Z:\dir\sub\tool.exe",
        ] {
            assert!(
                is_safe_local_disk_path(safe),
                "expected safe local path: {safe}"
            );
        }
        for unsafe_path in [
            "",
            r"C:\",
            r"\\server\share\evil.exe",
            r"\\attacker@80\dav\x.msi",
            r"\\?\UNC\attacker\share\x.msi",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\\.\pipe\oshioki-uac",
            r"\\.\PhysicalDrive0",
            "cmd.exe",
            r".\setup.msi",
            r"..\setup.msi",
            r"\Windows\System32\cmd.exe",
            r"C:relative.exe",
            r"C:/Windows/System32/cmd.exe",
            "C:\\Temp\\evil.exe\0.txt",
            r"C:\Temp\evil.exe:Zone.Identifier",
        ] {
            assert!(
                !is_safe_local_disk_path(unsafe_path),
                "expected rejection for path: {unsafe_path:?}"
            );
        }
    }

    #[test]
    fn ver_slice_in_block_enforces_strict_bounds() {
        let block = [0x11_u8, 0x22, 0x33, 0x44, 0x55, 0x66];
        let base = block.as_ptr().cast::<std::ffi::c_void>();
        assert_eq!(ver_slice_in_block(&block, base, 4), Some(&block[0..4]));
        assert_eq!(
            ver_slice_in_block(&block, block[2..].as_ptr().cast(), 4),
            Some(&block[2..6])
        );
        // Out of bounds length, before-start pointer, zero length, null, and overflow all rejected.
        assert_eq!(ver_slice_in_block(&block, base, 7), None);
        assert_eq!(
            ver_slice_in_block(&block, block[2..].as_ptr().cast(), 5),
            None
        );
        assert_eq!(ver_slice_in_block(&block, base, 0), None);
        assert_eq!(ver_slice_in_block(&block, std::ptr::null(), 4), None);
        assert_eq!(ver_slice_in_block(&block, base, usize::MAX), None);
        let outside = [0_u8; 4];
        assert_eq!(ver_slice_in_block(&block, outside.as_ptr().cast(), 2), None);
    }

    #[test]
    fn identifies_shells_and_interpreters() {
        for path in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"C:\Windows\System32\WSCRIPT.EXE",
            r"C:\Windows\System32\cscript.exe",
            r"C:\Windows\System32\mshta.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\regsvr32.exe",
            r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\wt.exe",
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Windows\System32\wsl.exe",
        ] {
            assert!(is_shell_or_interpreter_path(path), "expected shell: {path}");
        }
        assert!(!is_shell_or_interpreter_path(
            r"C:\Program Files\App\installer.exe"
        ));
        assert!(!is_shell_or_interpreter_path(
            r"C:\Windows\System32\msiexec.exe"
        ));
    }

    #[test]
    fn classifies_renamed_shells_and_msiexec_via_original_filename() {
        assert_eq!(
            classify_exe_role(r"C:\Temp\updater.exe", Some("PowerShell.EXE")),
            (true, false)
        );
        assert_eq!(
            classify_exe_role(r"C:\Temp\helper.exe", Some("Cmd.Exe.MUI")),
            (true, false)
        );
        assert_eq!(
            classify_exe_role(r"C:\Temp\setup.exe", Some("msiexec.exe")),
            (true, true)
        );
        assert_eq!(
            classify_exe_role(r"C:\Temp\setup.exe", Some("msiexec.exe.mui")),
            (true, true)
        );
        assert_eq!(
            classify_exe_role(r"C:\Windows\System32\msiexec.exe", Some("msiexec.exe")),
            (false, true)
        );
        assert_eq!(
            classify_exe_role(r"C:\Program Files\App\installer.exe", Some("installer.exe")),
            (false, false)
        );
    }

    #[test]
    fn fallback_target_from_scan_preserves_etw_fields_without_binary_info() {
        assert!(matches!(
            fallback_target_from_scan(None),
            ObservedUacTargetV1::Unavailable { .. }
        ));

        let exe_scan = UacScanEvent {
            consent_pid: 555,
            event_timestamp_100ns: 1000,
            requestor_pid: 4200,
            request_type: 0,
            trust_state: 1,
            exe_application_name: Some(r"C:\Temp\oplock_shell.exe".into()),
            exe_command_line: Some(r#""C:\Temp\oplock_shell.exe" /c whoami"#.into()),
            ..Default::default()
        };
        let ObservedUacTargetV1::Available(exe_target) = fallback_target_from_scan(Some(exe_scan))
        else {
            panic!("expected Available target");
        };
        assert_eq!(exe_target.trust_state, UacTrustStateV1::Untrusted);
        assert_eq!(exe_target.caller_pid, Some(4200));
        assert!(exe_target.binary.is_none());
        assert!(exe_target.msi_package.is_none());
        assert!(!exe_target.is_shell_or_interpreter);
        assert_eq!(
            exe_target.request_kind,
            UacRequestKindV1::Exe {
                application_name: r"C:\Temp\oplock_shell.exe".into(),
                command_line: Some(r#""C:\Temp\oplock_shell.exe" /c whoami"#.into()),
                dll_param: None,
            }
        );

        let com_scan = UacScanEvent {
            requestor_pid: 900,
            request_type: 1,
            trust_state: 0,
            com_clsid: Some("{3AD05575-8857-4850-9277-11B85BDB8E09}".into()),
            com_server_binary: Some(r"C:\Windows\System32\cmd.exe".into()),
            ..Default::default()
        };
        let ObservedUacTargetV1::Available(com_target) = fallback_target_from_scan(Some(com_scan))
        else {
            panic!("expected Available COM target");
        };
        assert!(com_target.is_shell_or_interpreter);
        assert!(com_target.binary.is_none());
        assert_eq!(
            com_target.request_kind,
            UacRequestKindV1::Com {
                clsid: "{3AD05575-8857-4850-9277-11B85BDB8E09}".into(),
                friendly_name: None,
                server_binary: Some(r"C:\Windows\System32\cmd.exe".into()),
                requestor: None,
            }
        );
    }

    #[test]
    fn builds_valid_uac_request_v1() {
        let target = ObservedUacTargetV1::Available(UacTargetV1 {
            request_kind: UacRequestKindV1::Exe {
                application_name: r"C:\Windows\System32\cmd.exe".into(),
                command_line: Some("cmd.exe /k whoami".into()),
                dll_param: None,
            },
            trust_state: map_trust_state(0),
            binary: None,
            msi_package: None,
            caller_pid: Some(1234),
            caller_chain: Vec::new(),
            is_shell_or_interpreter: true,
        });
        let req = build_uac_request(
            "workstation",
            1,
            Some(r"WORKSTATION\alice".into()),
            Some("S-1-5-21-1-2-3-1001".into()),
            "oshioki-admin",
            true,
            target,
            10_000,
        )
        .unwrap();
        assert_eq!(req.version, UAC_WIRE_VERSION);
        assert_eq!(req.request_type, UAC_REQUEST_TYPE);
        assert_eq!(req.expires_at, 10_090);
        assert!(req.raw_json().is_ok());
    }
}
