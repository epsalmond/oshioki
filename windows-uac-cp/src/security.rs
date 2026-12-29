//! Win32 host-process verification, desktop/session inspection, and
//! Negotiate credential serialization for `oshioki_uac_cp.dll`.
#![allow(unsafe_code)]

use std::{ffi::c_void, ptr::null_mut};

use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, LocalFree},
    Security::{
        Authentication::Identity::{
            LSA_STRING, LsaConnectUntrusted, LsaDeregisterLogonProcess,
            LsaLookupAuthenticationPackage,
        },
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        Credentials::CredPackAuthenticationBufferW,
        GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
    },
    System::{
        Com::{CoTaskMemAlloc, CoTaskMemFree},
        RemoteDesktop::ProcessIdToSessionId,
        StationsAndDesktops::{GetThreadDesktop, GetUserObjectInformationW, UOI_NAME},
        SystemInformation::GetSystemWindowsDirectoryW,
        Threading::{
            GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenProcessToken,
            QueryFullProcessImageNameW,
        },
    },
};
use zeroize::Zeroizing;

use crate::protocol::{is_consent_exe_path, is_secure_desktop_name};

struct OwnedWinHandle(HANDLE);

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned Win32 kernel handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by Advapi32 via LocalAlloc.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Verifies that the current host process is running as `NT AUTHORITY\SYSTEM`
/// AND its canonical image path is `%SystemRoot%\System32\consent.exe`.
///
/// This blocks loading in `LogonUI.exe`, `CredentialUIBroker.exe`, `mstsc.exe`,
/// `Get-Credential`, and arbitrary `CredUIPromptForWindowsCredentials` callers.
pub fn is_local_system_consent_exe() -> bool {
    is_current_token_local_system() && is_current_image_consent_exe()
}

fn is_current_token_local_system() -> bool {
    let mut token: HANDLE = null_mut();
    // SAFETY: `GetCurrentProcess()` is a valid pseudo-handle and `token` is a valid out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return false;
    }
    let token = OwnedWinHandle(token);
    let mut buffer = [0_u64; 32];
    let mut length = 0_u32;
    let Ok(buf_len) = u32::try_from(size_of_val(&buffer)) else {
        return false;
    };
    // SAFETY: `token.0` is live and `buffer` is writable for `buf_len` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            buf_len,
            &raw mut length,
        )
    };
    if ok == 0 {
        return false;
    }
    // SAFETY: on success `buffer` begins with `TOKEN_USER` whose SID points into `buffer`.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if sid.is_null() {
        return false;
    }
    // SAFETY: `sid` is owned by `buffer`, which is live for this call.
    unsafe { IsWellKnownSid(sid, WinLocalSystemSid) != 0 }
}

fn is_current_image_consent_exe() -> bool {
    let mut exe_buf = vec![0_u16; 1024];
    let mut exe_len = u32::try_from(exe_buf.len()).unwrap_or(1024);
    // SAFETY: `GetCurrentProcess()` is valid and `exe_buf` has capacity `exe_len`.
    if unsafe {
        QueryFullProcessImageNameW(
            GetCurrentProcess(),
            0,
            exe_buf.as_mut_ptr(),
            &raw mut exe_len,
        )
    } == 0
    {
        return false;
    }
    let used = (exe_len as usize).min(exe_buf.len());
    let exe_path = String::from_utf16_lossy(&exe_buf[..used]);

    let mut root_buf = vec![0_u16; 512];
    let root_cap = u32::try_from(root_buf.len()).unwrap_or(512);
    // SAFETY: `root_buf` is writable for `root_cap` UTF-16 code units.
    let root_len = unsafe { GetSystemWindowsDirectoryW(root_buf.as_mut_ptr(), root_cap) };
    if root_len == 0 || root_len >= root_cap {
        return false;
    }
    let system_root = String::from_utf16_lossy(&root_buf[..root_len as usize]);
    is_consent_exe_path(&exe_path, &system_root)
}

/// Verifies that the connected named pipe handle is owned by `WinLocalSystemSid`.
pub fn verify_pipe_owner_is_system(handle: HANDLE) -> bool {
    let mut owner = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is an open kernel handle and out pointers are valid.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 {
        return false;
    }
    let _guard = OwnedDescriptor(descriptor);
    if owner.is_null() {
        return false;
    }
    // SAFETY: `owner` points into `descriptor`, held alive by `_guard`.
    unsafe { IsWellKnownSid(owner, WinLocalSystemSid) != 0 }
}

/// Returns the current Terminal Services session ID for `consent.exe`.
pub fn current_session_id() -> u32 {
    let mut session_id = 0_u32;
    // SAFETY: `GetCurrentProcessId()` is valid and `session_id` is a valid out pointer.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut session_id) };
    if ok != 0 { session_id } else { 0 }
}

/// Returns whether the calling thread is currently attached to the `Winlogon`
/// secure desktop.
pub fn current_thread_on_secure_desktop() -> bool {
    // SAFETY: `GetCurrentThreadId()` is valid.
    let desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    if desktop.is_null() {
        return false;
    }
    let mut name_buf = [0_u16; 128];
    let mut needed = 0_u32;
    let Ok(byte_cap) = u32::try_from(size_of_val(&name_buf)) else {
        return false;
    };
    // SAFETY: `desktop` is a valid desktop handle and `name_buf` is writable for `byte_cap` bytes.
    let ok = unsafe {
        GetUserObjectInformationW(
            desktop,
            UOI_NAME,
            name_buf.as_mut_ptr().cast::<c_void>(),
            byte_cap,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return false;
    }
    let u16_len = (needed as usize / 2).min(name_buf.len());
    let name = String::from_utf16_lossy(&name_buf[..u16_len]);
    is_secure_desktop_name(&name)
}

/// Looks up the `Negotiate` LSA authentication package ID.
pub fn lookup_negotiate_package_id() -> Option<u32> {
    let mut lsa_handle: HANDLE = null_mut();
    // SAFETY: `lsa_handle` is a valid out pointer.
    let status = unsafe { LsaConnectUntrusted(&raw mut lsa_handle) };
    if status != 0 || lsa_handle.is_null() {
        return None;
    }
    let mut pkg_name = *b"Negotiate";
    let pkg_len = u16::try_from(pkg_name.len()).ok()?;
    let lsa_name = LSA_STRING {
        Length: pkg_len,
        MaximumLength: pkg_len,
        Buffer: pkg_name.as_mut_ptr(),
    };
    let mut auth_package = 0_u32;
    // SAFETY: `lsa_handle` is live and `lsa_name` points to `pkg_name` for the call.
    let lookup_status = unsafe {
        LsaLookupAuthenticationPackage(lsa_handle, &raw const lsa_name, &raw mut auth_package)
    };
    // SAFETY: `lsa_handle` was returned by `LsaConnectUntrusted` and is closed once.
    unsafe {
        LsaDeregisterLogonProcess(lsa_handle);
    }
    if lookup_status == 0 {
        Some(auth_package)
    } else {
        None
    }
}

/// Packs `(username, password)` into a COM-owned (`CoTaskMemAlloc`) buffer via
/// `CredPackAuthenticationBufferW` and immediately zeroizes temporary copies.
pub fn pack_negotiate_credentials(username: &str, password: &str) -> Option<(*mut u8, u32)> {
    let mut user_w: Zeroizing<Vec<u16>> =
        Zeroizing::new(username.encode_utf16().chain([0]).collect());
    let mut pass_w: Zeroizing<Vec<u16>> =
        Zeroizing::new(password.encode_utf16().chain([0]).collect());

    let mut cb_packed = 0_u32;
    // SAFETY: probing required size with null output buffer and NUL-terminated UTF-16 strings.
    let first = unsafe {
        CredPackAuthenticationBufferW(
            0,
            user_w.as_mut_ptr(),
            pass_w.as_mut_ptr(),
            null_mut(),
            &raw mut cb_packed,
        )
    };
    if first != 0 || cb_packed == 0 {
        return None;
    }
    // SAFETY: reading thread-local Win32 error code immediately after failed call.
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }

    // SAFETY: allocating `cb_packed` bytes for COM caller ownership (`CoTaskMemFree`).
    let raw_buf = unsafe { CoTaskMemAlloc(cb_packed as usize) }.cast::<u8>();
    if raw_buf.is_null() {
        return None;
    }
    // SAFETY: `raw_buf` is valid for `cb_packed` writable bytes; input buffers are NUL-terminated.
    let ok = unsafe {
        CredPackAuthenticationBufferW(
            0,
            user_w.as_mut_ptr(),
            pass_w.as_mut_ptr(),
            raw_buf,
            &raw mut cb_packed,
        )
    };
    if ok == 0 {
        // SAFETY: freeing the COM allocation on failure.
        unsafe {
            CoTaskMemFree(raw_buf.cast::<c_void>());
        }
        return None;
    }
    Some((raw_buf, cb_packed))
}

/// Allocates a NUL-terminated UTF-16 string via `CoTaskMemAlloc` for COM out parameters.
pub fn co_task_mem_wide(text: &str) -> *mut u16 {
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let byte_len = wide.len().saturating_mul(size_of::<u16>());
    // SAFETY: allocating `byte_len` bytes via COM allocator.
    let ptr = unsafe { CoTaskMemAlloc(byte_len) }.cast::<u16>();
    if ptr.is_null() {
        return null_mut();
    }
    // SAFETY: `ptr` is valid for `wide.len()` `u16` elements and does not overlap `wide`.
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
    }
    ptr
}

/// Allocates an uninitialized struct of type `T` via `CoTaskMemAlloc` and writes `value`.
pub fn co_task_mem_box<T>(value: T) -> *mut T {
    // SAFETY: allocating `size_of::<T>()` bytes via COM allocator.
    let ptr = unsafe { CoTaskMemAlloc(size_of::<T>()) }.cast::<T>();
    if ptr.is_null() {
        return null_mut();
    }
    // SAFETY: `ptr` is valid and properly allocated for `T`.
    unsafe {
        std::ptr::write(ptr, value);
    }
    ptr
}
