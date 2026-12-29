//! Synchronous `SYSTEM`-only named-pipe client used by the Credential Provider
//! background worker thread, with immediate `CancelIoEx` cancellation support.
#![allow(unsafe_code)]

use std::{
    io::{self, Read, Write},
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        CreateFileW, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        WriteFile,
    },
    System::IO::CancelIoEx,
};

use crate::{protocol::UAC_PIPE_NAME, security::verify_pipe_owner_is_system};

/// Owned Win32 named-pipe client handle.
pub struct UacPipeClient {
    handle: HANDLE,
}

// SAFETY: Win32 file/pipe handles are safe to transfer across threads; our
// worker thread owns reads/writes while `CancelIoEx` is documented thread-safe.
unsafe impl Send for UacPipeClient {}

impl UacPipeClient {
    /// Connects to `\\.\pipe\oshioki-uac` (or `-dev`), verifies that the pipe
    /// server is owned by `WinLocalSystemSid`, and returns the client handle.
    pub fn connect(cancelled: &AtomicBool) -> io::Result<Self> {
        let wide_name: Vec<u16> = UAC_PIPE_NAME.encode_utf16().chain([0]).collect();
        let deadline = Instant::now() + Duration::from_secs(3);

        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "UAC prompt cancelled",
                ));
            }
            // SAFETY: `wide_name` is NUL-terminated and outlives the call.
            let handle = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                if !verify_pipe_owner_is_system(handle) {
                    // SAFETY: closing untrusted pipe handle immediately before any I/O.
                    unsafe {
                        CloseHandle(handle);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "UAC pipe is not owned by SYSTEM",
                    ));
                }
                return Ok(Self { handle });
            }
            // SAFETY: querying thread-local Win32 error immediately after failure.
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            return Err(io::Error::from_raw_os_error(err.cast_signed()));
        }
    }

    /// Returns the raw handle as `isize` for `cancel_handle`.
    pub fn raw_handle(&self) -> isize {
        self.handle as isize
    }
}

/// Cancels any pending synchronous or overlapped I/O on a live pipe handle.
///
/// The caller must guarantee the handle has not yet been closed (e.g. by
/// holding the shared state mutex while reading `pipe_handle` and invoking
/// `cancel_handle` before the worker clears `pipe_handle` and drops `UacPipeClient`).
pub fn cancel_handle(raw: isize) {
    if raw != 0 {
        // SAFETY: caller guarantees `raw` is a live HANDLE owned by the worker
        // thread and synchronized via the shared mutex.
        unsafe {
            CancelIoEx(raw as HANDLE, null());
        }
    }
}

impl Drop for UacPipeClient {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: `self.handle` is owned exclusively by `Self`.
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = null_mut();
        }
    }
}

impl Read for UacPipeClient {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut read_bytes = 0_u32;
        // SAFETY: `self.handle` is live and `buf` is writable for `len` bytes.
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                len,
                &raw mut read_bytes,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            // ERROR_BROKEN_PIPE (109) represents clean EOF on Windows named pipes.
            if err.raw_os_error() == Some(109) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(read_bytes as usize)
    }
}

impl Write for UacPipeClient {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut written = 0_u32;
        // SAFETY: `self.handle` is live and `buf` is readable for `len` bytes.
        let ok = unsafe { WriteFile(self.handle, buf.as_ptr(), len, &raw mut written, null_mut()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
