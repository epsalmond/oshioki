//! The Win32 calls the pipe needs. This is the crate's only unsafe code.
#![allow(unsafe_code)]

use std::{
    ffi::c_void,
    fmt::Write as _,
    io,
    os::windows::{
        fs::OpenOptionsExt as _,
        io::{AsRawHandle as _, FromRawHandle as _, IntoRawHandle as _, OwnedHandle},
    },
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, HANDLE, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, LookupAccountSidW, PSECURITY_DESCRIPTOR, RevertToSelf,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION},
    System::{
        JobObjects::{AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject},
        Pipes::ImpersonateNamedPipeClient,
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

use crate::{PIPE_NAME, approval::Caller};

/// Read and write, without `FILE_CREATE_PIPE_INSTANCE`: a caller that could
/// create instances could impersonate the service to other callers.
const CLIENT_ACCESS: u32 = 0x0012_019b;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

pub fn is_sid(text: &str) -> bool {
    text.strip_prefix("S-1-").is_some_and(|rest| {
        !rest.is_empty() && rest.split('-').all(|part| part.parse::<u64>().is_ok())
    })
}

/// Creates one pipe instance that only `SYSTEM`, administrators, and the
/// `allowed` account SIDs can open.
pub fn create_pipe(allowed: &[String], first: bool) -> Result<NamedPipeServer> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in allowed {
        if !is_sid(sid) {
            bail!("not an account SID: {sid}");
        }
        write!(sddl, "(A;;{CLIENT_ACCESS:#x};;;{sid})")?;
    }
    let sddl = wide(&sddl);
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is NUL-terminated and outlives the call.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error()).context("build the pipe permissions");
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())?,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: `attributes` and its descriptor are valid for the whole call,
    // and Windows copies the descriptor into the pipe object.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(PIPE_NAME, (&raw mut attributes).cast::<c_void>())
    };
    // SAFETY: the descriptor was allocated by the conversion above.
    unsafe { LocalFree(descriptor) };
    pipe.context("create the elevation pipe")
}

/// Undoes impersonation on every exit path. Continuing under the caller's
/// identity would be unsound, so a failed revert ends the process.
struct Impersonation;
impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: no preconditions.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Asks Windows who is on the other end. Call after reading from the pipe;
/// Windows refuses to impersonate before that.
pub fn caller(pipe: &NamedPipeServer) -> Result<Caller> {
    let mut token: HANDLE = null_mut();
    {
        // SAFETY: the handle is a live server end of a named pipe.
        if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle().cast()) } == 0 {
            return Err(io::Error::last_os_error()).context("identify the caller");
        }
        let _impersonation = Impersonation;
        // SAFETY: `token` is a valid out pointer; the thread handle is a pseudo-handle.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error()).context("open the caller's token");
        }
    }
    // SAFETY: `token` was just opened and is owned here.
    let token = unsafe { OwnedHandle::from_raw_handle(token.cast()) };
    // u64 storage keeps TOKEN_USER aligned.
    let mut buffer = [0_u64; 32];
    let mut length = 0_u32;
    // SAFETY: the buffer is writable for the size given.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle().cast(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            u32::try_from(size_of_val(&buffer))?,
            &raw mut length,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error()).context("read the caller's token");
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points
    // into the same buffer, which outlives every use below.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut text = null_mut();
    // SAFETY: `sid` is valid and `text` receives a LocalAlloc string.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
        return Err(io::Error::last_os_error()).context("format the caller's SID");
    }
    // SAFETY: Windows returned a NUL-terminated string.
    let formatted = unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        let formatted = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        formatted
    };
    let rid = formatted
        .rsplit('-')
        .next()
        .and_then(|part| part.parse().ok())
        .context("the caller's SID has no account ID")?;

    let mut name = [0_u16; 256];
    let mut name_length = 256_u32;
    let mut domain = [0_u16; 256];
    let mut domain_length = 256_u32;
    let mut kind = 0;
    // SAFETY: both buffers are writable for the lengths given.
    let found = unsafe {
        LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &raw mut name_length,
            domain.as_mut_ptr(),
            &raw mut domain_length,
            &raw mut kind,
        )
    };
    let user = if found == 0 {
        formatted
    } else {
        String::from_utf16_lossy(&name[..name_length as usize])
    };
    Ok(Caller { user, rid })
}

/// Opens the service's pipe. The service may learn who we are, but may not
/// act as us.
pub fn connect() -> io::Result<NamedPipeClient> {
    let give_up = Instant::now() + Duration::from_secs(5);
    loop {
        let opened = std::fs::OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(PIPE_NAME);
        match opened {
            // SAFETY: the handle is an overlapped pipe client we own.
            Ok(file) => return unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) },
            Err(error)
                if error.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY).ok()
                    && Instant::now() < give_up =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
}

/// Groups the command with everything it starts, so an abandoned request can
/// be stopped as a whole. Closing the job leaves the processes running: a
/// command may legitimately start something that outlives it.
pub struct Job(OwnedHandle);

impl Job {
    pub fn containing(child: &tokio::process::Child) -> Result<Self> {
        // SAFETY: null attributes and name are allowed.
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error()).context("create a job object");
        }
        // SAFETY: the handle was just created and is owned here.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle.cast()) });
        let process = child.raw_handle().context("the command already exited")?;
        // SAFETY: both handles are live.
        if unsafe { AssignProcessToJobObject(handle, process.cast()) } == 0 {
            return Err(io::Error::last_os_error()).context("track the command's processes");
        }
        Ok(job)
    }

    pub fn terminate(&self) {
        // SAFETY: the job handle is live. Failure means it already ended.
        unsafe { TerminateJobObject(self.0.as_raw_handle().cast(), 1) };
    }
}
