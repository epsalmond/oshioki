//! Win32 pipe, state directory and child process boundaries. This is the crate's only unsafe code.
#![allow(unsafe_code)]

use std::{
    ffi::c_void,
    fmt::Write as _,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt as _,
        fs::{MetadataExt as _, OpenOptionsExt as _},
        io::{AsRawHandle as _, FromRawHandle as _, IntoRawHandle as _, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_service::{
    service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceFailureActions,
        ServiceFailureResetPeriod,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, HANDLE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
        },
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl,
        GetTokenInformation, IsValidAcl, IsWellKnownSid, LookupAccountSidW, OBJECT_INHERIT_ACE,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SE_DACL_PROTECTED,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::{
        CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, READ_CONTROL,
        SECURITY_IDENTIFICATION,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient},
        SystemServices::ACCESS_ALLOWED_ACE_TYPE,
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

use crate::{PIPE_NAME, UAC_PIPE_NAME, approval::Caller};

/// Read and write, without `FILE_CREATE_PIPE_INSTANCE`: a caller that could
/// create instances could impersonate the service to other callers.
const CLIENT_ACCESS: u32 = 0x0012_019b;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Returns `true` when creating the first pipe instance failed with an error
/// that can occur briefly while a previous service process finishes draining
/// its pipe handles during a rapid restart.
pub fn is_transient_pipe_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|io_error| {
            io_error.kind() == io::ErrorKind::PermissionDenied
                || io_error.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok()
                || io_error.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY).ok()
        })
    })
}

/// Configures SCM automatic restart recovery for the running elevation service.
/// Call only after reporting `ServiceState::Running` so startup failures still
/// abort `StartServices` immediately for Windows Installer rollback.
pub fn configure_service_recovery(service_name: &str) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("open the service control manager")?;
    let service = manager
        .open_service(
            service_name,
            ServiceAccess::START | ServiceAccess::CHANGE_CONFIG,
        )
        .context("open the elevation service for recovery configuration")?;
    let actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
        ]),
    };
    service
        .update_failure_actions(actions)
        .context("configure service failure actions")?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .context("enable failure actions on non-crash exits")?;
    Ok(())
}

/// Creates one `SYSTEM`-only pipe instance for the Windows Desktop UAC
/// Credential Provider (`consent.exe`). Administrators (`BA`) are explicitly
/// excluded from this DACL.
pub fn create_uac_pipe(first: bool) -> Result<NamedPipeServer> {
    with_security("O:SYD:P(A;;GA;;;SY)", |attributes| {
        // SAFETY: the descriptor and attributes stay live through the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    UAC_PIPE_NAME,
                    std::ptr::from_mut(attributes).cast::<c_void>(),
                )
        }
        .context("create the UAC approval pipe")
    })
}

/// Queries the connected named-pipe client's process ID via
/// `GetNamedPipeClientProcessId`.
pub fn pipe_client_pid(pipe: &NamedPipeServer) -> Result<u32> {
    let mut pid = 0_u32;
    // SAFETY: `pipe` is a live connected named-pipe server handle and `pid` is a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle().cast(), &raw mut pid) } == 0 {
        return Err(io::Error::last_os_error()).context("query UAC pipe client PID");
    }
    Ok(pid)
}

/// Creates one pipe instance that only `SYSTEM`, administrators, and the
/// `allowed` account SIDs can open.
pub fn create_pipe(allowed: &[String], first: bool) -> Result<NamedPipeServer> {
    let mut sddl = String::from("O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in allowed {
        if !crate::enrollment::is_account_sid(sid) {
            bail!("not an account SID: {sid}");
        }
        write!(sddl, "(A;;{CLIENT_ACCESS:#x};;;{sid})")?;
    }
    with_security(&sddl, |attributes| {
        // SAFETY: the descriptor and attributes stay live through the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    PIPE_NAME,
                    std::ptr::from_mut(attributes).cast::<c_void>(),
                )
        }
        .context("create the elevation pipe")
    })
}

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: owned LocalAlloc storage returned by Advapi32.
        unsafe { LocalFree(self.0) };
    }
}

fn with_security<T>(
    sddl: &str,
    create: impl FnOnce(&mut SECURITY_ATTRIBUTES) -> Result<T>,
) -> Result<T> {
    let sddl = wide(sddl);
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
        return Err(io::Error::last_os_error()).context("build the security descriptor");
    }
    let descriptor = Descriptor(descriptor);
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())?,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    create(&mut attributes)
}

fn is_trusted(sid: PSID) -> bool {
    // SAFETY: the SID is from a security descriptor held by the caller.
    !sid.is_null()
        && unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
}

/// Never send arguments to a pipe created by a regular user while the
/// service is down. Check the connected handle, before the first write.
fn verify_server(file: &File) -> io::Result<()> {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the file handle and both out pointers are valid for this call.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result.cast_signed()));
    }
    let _guard = Descriptor(descriptor);
    // SAFETY: the owner SID belongs to the live descriptor.
    if owner.is_null() || unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the pipe is not owned by SYSTEM",
        ));
    }
    Ok(())
}

/// `ProgramData` is writable by other users. Never adopt a pre-created
/// directory, junction or file on the strength of its name or owner alone.
fn check_private(path: &Path, directory: bool) -> Result<()> {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.is_dir() != directory
    {
        bail!("unexpected file type in the Oshioki state");
    }
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: every output points into the descriptor or is unused.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut acl,
            null_mut(),
            &raw mut descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result.cast_signed()))
            .context("inspect state permissions");
    }
    let guard = Descriptor(descriptor);
    // SAFETY: the descriptor owns this DACL and all of its ACEs.
    if !is_trusted(owner) || acl.is_null() || unsafe { IsValidAcl(acl) } == 0 {
        bail!("untrusted state owner or missing permissions");
    }
    if directory {
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: the descriptor is live and the outputs are initialized above.
        if unsafe { GetSecurityDescriptorControl(guard.0, &raw mut control, &raw mut revision) }
            == 0
            || control & SE_DACL_PROTECTED == 0
        {
            bail!("the state directory inherits permissions");
        }
    }
    // SAFETY: IsValidAcl succeeded and the descriptor is still held.
    let count = unsafe { (*acl).AceCount };
    if count == 0 {
        bail!("state permissions are empty");
    }
    for i in 0..u32::from(count) {
        let mut ace = null_mut();
        // SAFETY: the index is in bounds and GetAce returns a pointer into the DACL.
        if unsafe { GetAce(acl, i, &raw mut ace) } == 0 {
            return Err(io::Error::last_os_error()).context("read state permissions");
        }
        // SAFETY: all ACEs start with ACE_HEADER. Read SidStart only on a basic allow ACE.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        let both = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || (directory && u32::from(header.AceFlags) & both != both)
            || !is_trusted(unsafe {
                (&raw mut (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast()
            })
        {
            bail!("only SYSTEM and Administrators may access Oshioki state");
        }
    }
    Ok(())
}

pub fn state_directory() -> Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os("ProgramData").context("ProgramData is unset")?)
        .join(crate::STATE_NAME);
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // Set the private DACL at creation. No interval with inherited read access.
    with_security("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", |attributes| {
        // SAFETY: the terminated path and attributes outlive the call.
        if unsafe { CreateDirectoryW(wide.as_ptr(), attributes) } == 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
        Ok(())
    })?;
    check_private(&path, true).context("insecure state directory")?;
    for name in [
        "config.env",
        "devices.json",
        "owner.json",
        "service.log",
        ".lifecycle.lock",
    ] {
        let child = path.join(name);
        match std::fs::symlink_metadata(&child) {
            Ok(_) => check_private(&child, false).with_context(|| format!("insecure {name}"))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path)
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
pub fn caller(pipe: &NamedPipeServer, allowed: &[String]) -> Result<Caller> {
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
    if !allowed.contains(&formatted) {
        bail!("the caller is not an allowed account");
    }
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
        format!(
            "{}\\{}",
            String::from_utf16_lossy(&domain[..domain_length as usize]),
            String::from_utf16_lossy(&name[..name_length as usize])
        )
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
            Ok(file) => {
                verify_server(&file)?;
                // SAFETY: the handle is an overlapped pipe client we own.
                return unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) };
            }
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
/// be stopped as a whole. The last handle closing terminates the job.
pub struct Job(OwnedHandle);

impl Job {
    fn containing(child: &tokio::process::Child) -> Result<Self> {
        // SAFETY: null attributes and name are allowed.
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error()).context("create a job object");
        }
        // SAFETY: the handle was just created and is owned here.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle.cast()) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the buffer is the complete structure for this information class.
        if unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle().cast(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                u32::try_from(size_of_val(&limits))?,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("set child lifetime");
        }
        let process = child.raw_handle().context("the command already exited")?;
        // SAFETY: both handles are live.
        if unsafe { AssignProcessToJobObject(handle, process.cast()) } == 0 {
            return Err(io::Error::last_os_error()).context("track the command's processes");
        }
        Ok(job)
    }
}

/// Spawn suspended so the child cannot start a process before job
/// assignment. Stable Rust exposes the process handle but not its initial
/// thread. Match the suspended thread's owner again after opening it.
pub fn start_in_job(command: &mut tokio::process::Command) -> Result<(tokio::process::Child, Job)> {
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First,
                Thread32Next,
            },
            Threading::{
                CREATE_NO_WINDOW, CREATE_SUSPENDED, GetProcessIdOfThread, OpenThread, ResumeThread,
                THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
            },
        },
    };

    let child = command
        .kill_on_drop(true)
        .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED)
        .spawn()
        .context("start the command")?;
    let job = Job::containing(&child)?;
    let pid = child.id().context("the command exited")?;
    // SAFETY: the snapshot is read-only and the process id argument is ignored for threads.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: the snapshot is a new owned kernel handle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot.cast()) };
    let size = u32::try_from(size_of::<THREADENTRY32>())?;
    let mut entry = THREADENTRY32 {
        dwSize: size,
        ..Default::default()
    };
    // SAFETY: the snapshot is live, the output buffer has the advertised size.
    let mut read = unsafe { Thread32First(snapshot.as_raw_handle().cast(), &raw mut entry) };
    while read != 0 {
        if entry.dwSize >= 16 && entry.th32OwnerProcessID == pid {
            // SAFETY: the thread ID comes from the snapshot. Failure returns null.
            let thread = unsafe {
                OpenThread(
                    THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME,
                    0,
                    entry.th32ThreadID,
                )
            };
            if thread.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            // SAFETY: OpenThread gave us an owned handle.
            let thread = unsafe { OwnedHandle::from_raw_handle(thread.cast()) };
            // SAFETY: the handle is live, and both accesses were requested.
            if unsafe {
                GetProcessIdOfThread(thread.as_raw_handle().cast()) == pid
                    && ResumeThread(thread.as_raw_handle().cast()) == 1
            } {
                return Ok((child, job));
            }
            bail!("the suspended command could not be resumed");
        }
        entry.dwSize = size;
        // SAFETY: same live snapshot and complete output buffer as above.
        read = unsafe { Thread32Next(snapshot.as_raw_handle().cast(), &raw mut entry) };
    }
    bail!("the command's initial thread was not found");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_pipe_errors_match_only_teardown_races() {
        let busy = anyhow::Error::new(io::Error::from_raw_os_error(
            i32::try_from(ERROR_PIPE_BUSY).unwrap(),
        ))
        .context("create the elevation pipe");
        let denied = anyhow::Error::new(io::Error::from_raw_os_error(
            i32::try_from(ERROR_ACCESS_DENIED).unwrap(),
        ))
        .context("create the elevation pipe");
        let perm = anyhow::Error::new(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe draining",
        ));
        let not_found = anyhow::Error::new(io::Error::new(io::ErrorKind::NotFound, "missing"));
        let config = anyhow::anyhow!("not an account SID: S-1-5-18");

        assert!(is_transient_pipe_error(&busy));
        assert!(is_transient_pipe_error(&denied));
        assert!(is_transient_pipe_error(&perm));
        assert!(!is_transient_pipe_error(&not_found));
        assert!(!is_transient_pipe_error(&config));
    }
}
