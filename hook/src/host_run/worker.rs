use super::{PATH_VALUE, REQUEST_BYTES, SOCKET_TIMEOUT, checked_text};
use anyhow::{Context as _, Result, ensure};
use run_nix::fcntl::{
    AtFlags, FcntlArg, FdFlag, OFlag, OpenHow, ResolveFlag, SealFlag, fcntl, openat2,
};
use run_nix::sys::{
    prctl::{set_dumpable, set_keepcaps, set_no_new_privs},
    stat::{Mode, fchmod},
};
use run_nix::unistd::{
    AccessFlags, Gid, Uid, access, execveat, fchdir, geteuid, getpid, setgroups, setresgid,
    setresuid,
};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recv, recvmsg, sendmsg,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, IoSlice, IoSliceMut, Read as _, Write as _},
    mem::MaybeUninit,
    os::{
        fd::{AsFd as _, AsRawFd as _, OwnedFd},
        unix::{fs::MetadataExt as _, net::UnixDatagram, process::ExitStatusExt as _},
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

const EXECUTABLE_LIMIT: u64 = 32 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
pub(super) struct Snapshot {
    pub(super) command: String,
    pub(super) digest: String,
    pub(super) writable: bool,
    pub(super) interpreter: Option<String>,
}

pub(super) struct Prepared {
    pub(super) directory: File,
    pub(super) program: File,
    cwd_path: String,
    pub(super) snapshot: Snapshot,
}

impl Prepared {
    pub(super) fn open(cwd: &str, command: &str) -> Result<Self> {
        checked_text(cwd)?;
        checked_text(command)?;
        let directory = open_absolute(Path::new(cwd), OFlag::O_DIRECTORY)?;
        // O_PATH checks the ancestors, but does not require search access
        // on the final directory itself.
        access(&fd_path(std::process::id(), &directory), AccessFlags::X_OK)?;
        let command_path = Path::new(command);
        let (source, command) = if command_path.is_absolute() {
            (
                open_absolute(command_path, OFlag::empty())?,
                command.to_owned(),
            )
        } else if command.contains('/') {
            validate_components(command_path)?;
            (
                open_from(&directory, command_path, OFlag::empty())?,
                Path::new(cwd).join(command_path).display().to_string(),
            )
        } else {
            let path = Path::new("/usr/bin").join(command);
            let source = open_absolute(&path, OFlag::empty())?;
            (source, path.display().to_string())
        };
        let metadata = source.metadata()?;
        ensure!(
            metadata.is_file() && metadata.mode() & 0o005 == 0o005,
            "the program must be a regular, publicly readable and executable file"
        );
        ensure!(metadata.len() <= EXECUTABLE_LIMIT, "program exceeds 32 MiB");

        // Reopen the pinned regular file, never the caller's pathname. Read
        // the exact bytes that will be sealed and signed, even if a writer
        // concurrently modifies the source inode.
        let mut bytes = Vec::new();
        let pinned = fd_path(std::process::id(), &source);
        access(&pinned, AccessFlags::X_OK)?;
        File::open(pinned)?
            .take(EXECUTABLE_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= EXECUTABLE_LIMIT,
            "program exceeds 32 MiB"
        );
        let interpreter = interpreter_for(&bytes)?;
        let mut program = memfd("oshioki-run-program")?;
        program.write_all(&bytes)?;
        seal(&program, true)?;
        let digest = format!("{:x}", Sha256::digest(&bytes));
        Ok(Self {
            directory,
            program,
            cwd_path: cwd.to_owned(),
            snapshot: Snapshot {
                command,
                digest,
                writable: metadata.uid() != 0 || metadata.mode() & 0o022 != 0,
                interpreter,
            },
        })
    }
}

fn validate_components(path: &Path) -> Result<()> {
    ensure!(
        !path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::Prefix(_))),
        "paths cannot contain parent-directory components"
    );
    Ok(())
}

fn open_absolute(path: &Path, flags: OFlag) -> Result<File> {
    ensure!(path.is_absolute(), "expected an absolute path");
    validate_components(path)?;
    let relative = path.strip_prefix("/")?;
    let relative = if relative.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative
    };
    open_from(&File::open("/")?, relative, flags)
}

fn open_from(dir: &File, path: &Path, flags: OFlag) -> Result<File> {
    Ok(openat2(
        dir,
        path,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_CLOEXEC | flags)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .context("open host path without symlinks")?
    .into())
}

fn interpreter_for(bytes: &[u8]) -> Result<Option<String>> {
    if bytes.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    let header = bytes
        .strip_prefix(b"#!")
        .context("expected ELF or a shebang script")?;
    let newline = header
        .iter()
        .position(|&byte| byte == b'\n')
        .filter(|&index| index < 253)
        .context("missing or overlong shebang")?;
    let interpreter = std::str::from_utf8(&header[..newline])?.trim_matches([' ', '\t']);
    ensure!(
        matches!(
            interpreter,
            "/bin/sh" | "/bin/bash" | "/usr/bin/dash" | "/usr/bin/bash"
        ),
        "the shebang must name a supported host shell without interpreter arguments"
    );
    Ok(Some(interpreter.to_owned()))
}

fn memfd(name: &str) -> Result<File> {
    use run_nix::sys::memfd::{MFdFlags, memfd_create};

    Ok(memfd_create(name, MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING)?.into())
}

fn seal(file: &File, executable: bool) -> Result<()> {
    if executable {
        fchmod(file, Mode::from_bits_truncate(0o555))?;
    }
    fcntl(
        file,
        FcntlArg::F_ADD_SEALS(
            SealFlag::F_SEAL_WRITE
                | SealFlag::F_SEAL_GROW
                | SealFlag::F_SEAL_SHRINK
                | SealFlag::F_SEAL_SEAL,
        ),
    )?;
    Ok(())
}

fn fd_path(pid: u32, fd: &File) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/fd/{}", fd.as_raw_fd()))
}

#[derive(Serialize, Deserialize)]
struct Handoff {
    directory: PathBuf,
    cwd_path: String,
    program: PathBuf,
    status: PathBuf,
    argv: Vec<String>,
    uid: u32,
    gid: u32,
    script: bool,
}

pub(super) struct Launch {
    pub(super) child: tokio::process::Child,
    // These descriptors must survive until the worker has reopened them.
    _handoff: File,
    status: File,
}

impl Launch {
    pub(super) fn start(
        cwd: &Prepared,
        target: &nix::unistd::User,
        argv: &[String],
    ) -> Result<Self> {
        Self::start_with(&std::env::current_exe()?, cwd, target, argv)
    }

    pub(super) fn start_with(
        helper: &Path,
        cwd: &Prepared,
        target: &nix::unistd::User,
        argv: &[String],
    ) -> Result<Self> {
        let pid = std::process::id();
        let status = memfd("oshioki-run-status")?;
        let mut handoff = memfd("oshioki-run-handoff")?;
        serde_json::to_writer(
            &mut handoff,
            &Handoff {
                directory: fd_path(pid, &cwd.directory),
                cwd_path: cwd.cwd_path.clone(),
                program: fd_path(pid, &cwd.program),
                status: fd_path(pid, &status),
                argv: argv.to_vec(),
                uid: target.uid.as_raw(),
                gid: target.gid.as_raw(),
                script: cwd.snapshot.interpreter.is_some(),
            },
        )?;
        seal(&handoff, false)?;
        let child = tokio::process::Command::new("/usr/bin/unshare")
            .args(["--pid", "--fork", "--kill-child=SIGKILL", "--"])
            .arg(helper)
            .arg("run-worker")
            .arg("supervise")
            .arg(fd_path(pid, &handoff))
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("start host-run process namespace")?;
        Ok(Self {
            child,
            _handoff: handoff,
            status,
        })
    }

    pub(super) fn exit_code(&self) -> Result<i32> {
        let code = fs::read_to_string(fd_path(std::process::id(), &self.status))?;
        code.parse().context("host-run command did not execute")
    }
}

#[derive(clap::Args)]
pub(crate) struct WorkerArgs {
    #[command(subcommand)]
    operation: Operation,
}

#[derive(clap::Subcommand)]
enum Operation {
    Prepare { uid: u32, gid: u32 },
    Supervise { handoff: PathBuf },
    Execute { handoff: PathBuf },
}

pub(crate) fn worker(args: &WorkerArgs) -> Result<i32> {
    ensure!(
        geteuid().is_root(),
        "host-run workers need the privileged broker"
    );
    match &args.operation {
        Operation::Prepare { uid, gid } => prepare_files(*uid, *gid).map(|()| 0),
        Operation::Supervise { handoff } => execute(handoff, true),
        Operation::Execute { handoff } => execute(handoff, false),
    }
}

fn execute(path: &Path, supervise: bool) -> Result<i32> {
    let handoff: Handoff = serde_json::from_reader(File::open(path)?)?;
    let mut status = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&handoff.status)?;
    if supervise {
        ensure!(getpid().as_raw() == 1, "host-run supervisor must be PID 1");
        // The only writer is owned by the broker. Even broker death closes
        // the pipe and causes PID 1 to exit, which kills all descendants.
        std::thread::spawn(|| {
            let _ = io::stdin().read(&mut [0; 1]);
            std::process::exit(125);
        });
        let exit = Command::new(std::env::current_exe()?)
            .arg("run-worker")
            .arg("execute")
            .arg(path)
            .env_clear()
            .stdin(Stdio::null())
            .status()?;
        // An exec failure leaves a marker. Record a program exit code only
        // when the subordinate worker successfully exec'd the program.
        if fs::read_to_string(&handoff.status)? == "ready" {
            status.set_len(0)?;
            write!(
                status,
                "{}",
                exit.code()
                    .unwrap_or_else(|| 128 + exit.signal().unwrap_or(0))
            )?;
        }
        return Ok(0);
    }

    if let Err(error) = run_program(handoff, &mut status) {
        status.write_all(b"exec failed")?;
        eprintln!("host-run worker: {}", super::super::display_error(&error));
        return Ok(125);
    }
    unreachable!("exec returns only on error");
}

fn run_program(handoff: Handoff, status: &mut File) -> Result<()> {
    let directory = File::open(handoff.directory)?;
    let program = File::open(handoff.program)?;
    let argv = handoff
        .argv
        .into_iter()
        .map(CString::new)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let environment = [CString::new(format!("PATH={PATH_VALUE}"))?];

    drop_privileges(handoff.uid, handoff.gid)?;
    // A pinned descriptor must not let the target skip search permissions
    // on the approved path's ancestors. Demand the same directory when
    // resolving that path with the exact target credentials.
    let actual = open_absolute(Path::new(&handoff.cwd_path), OFlag::O_DIRECTORY)?;
    ensure!(
        super::same_file(&directory, &actual)?,
        "working directory changed"
    );
    fchdir(&directory)?;
    // Keep the script descriptor alive across exec so that the kernel's
    // shebang interpreter can reopen /dev/fd/N. ELF needs no inherited fd.
    if handoff.script {
        fcntl(&program, FcntlArg::F_SETFD(FdFlag::empty()))?;
    }
    status.write_all(b"ready")?;
    match execveat(&program, c"", &argv, &environment, AtFlags::AT_EMPTY_PATH) {
        Ok(never) => match never {},
        Err(error) => Err(error.into()),
    }
}

fn drop_privileges(uid: u32, gid: u32) -> Result<()> {
    ensure!(uid != 0 && gid != 0, "refusing privileged target");
    let uid = Uid::from_raw(uid);
    let gid = Gid::from_raw(gid);
    setgroups(&[])?;
    set_no_new_privs()?;
    set_keepcaps(false)?;
    setresgid(gid, gid, gid)?;
    setresuid(uid, uid, uid)?;
    set_dumpable(false)?;
    Ok(())
}

pub(super) async fn snapshot_as(
    helper: &Path,
    target: &nix::unistd::User,
    cwd: &str,
    command: &str,
) -> Result<Prepared> {
    // Only the trusted helper inherits the second end of this socket. The
    // controller never opens a sandbox-specified path under broker credentials.
    let (broker, worker) = UnixDatagram::pair()?;
    broker.set_nonblocking(true)?;
    let input = serde_json::to_vec(&(cwd, command))?;
    ensure!(
        input.len() <= REQUEST_BYTES,
        "snapshot request exceeds its size limit"
    );
    broker.send(&input)?;
    let mut child = tokio::process::Command::new(helper)
        .args(["run-worker", "prepare"])
        .arg(target.uid.to_string())
        .arg(target.gid.to_string())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(worker)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    ensure!(
        tokio::time::timeout(SOCKET_TIMEOUT, child.wait())
            .await??
            .success(),
        "command or working directory is unavailable to the target account"
    );
    receive_snapshot(&broker, cwd)
}

fn prepare_files(uid: u32, gid: u32) -> Result<()> {
    drop_privileges(uid, gid)?;
    let mut data = vec![0; REQUEST_BYTES];
    let socket = io::stdin();
    let (size, _) = recv(&socket, &mut data[..], RecvFlags::empty())?;
    let (cwd, command): (String, String) = serde_json::from_slice(&data[..size])?;
    let prepared = Prepared::open(&cwd, &command)?;
    let description = serde_json::to_vec(&prepared.snapshot)?;
    let files = [prepared.directory.as_fd(), prepared.program.as_fd()];
    let mut bytes = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = SendAncillaryBuffer::new(&mut bytes);
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&files)),
        "cannot send snapshot descriptors"
    );
    sendmsg(
        &socket,
        &[IoSlice::new(&description)],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

fn receive_snapshot(socket: &UnixDatagram, cwd: &str) -> Result<Prepared> {
    let mut data = vec![0; REQUEST_BYTES];
    let mut bytes = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut bytes);
    let message = recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut data)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    ensure!(
        !message
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
        "truncated snapshot"
    );
    let mut descriptors = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(files) = message {
            descriptors.extend(files);
        }
    }
    let [directory, program]: [OwnedFd; 2] = descriptors
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected two snapshot descriptors"))?;
    Ok(Prepared {
        directory: directory.into(),
        program: program.into(),
        cwd_path: cwd.to_owned(),
        snapshot: serde_json::from_slice(&data[..message.bytes])?,
    })
}
