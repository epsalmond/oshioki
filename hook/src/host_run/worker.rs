use super::{PATH_VALUE, checked_text};
use anyhow::{Context as _, Result, ensure};
use run_nix::fcntl::{
    AtFlags, FcntlArg, FdFlag, OFlag, OpenHow, ResolveFlag, SealFlag, fcntl, openat2,
};
use run_nix::sys::{
    prctl::{set_keepcaps, set_no_new_privs},
    stat::{Mode, fchmod},
};
use run_nix::unistd::{
    Gid, Uid, execveat, fchdir, geteuid, getpid, setgroups, setresgid, setresuid,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    os::{
        fd::AsRawFd as _,
        unix::{fs::MetadataExt as _, process::ExitStatusExt as _},
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

const EXECUTABLE_LIMIT: u64 = 32 * 1024 * 1024;

pub(super) struct Prepared {
    pub(super) directory: File,
    pub(super) program: File,
    pub(super) command: String,
    cwd_path: String,
    pub(super) digest: String,
    pub(super) writable: bool,
    pub(super) interpreter: Option<String>,
}

impl Prepared {
    pub(super) fn open(cwd: &str, command: &str) -> Result<Self> {
        checked_text(cwd)?;
        checked_text(command)?;
        let directory = open_absolute(Path::new(cwd), OFlag::O_DIRECTORY)?;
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
        File::open(fd_path(std::process::id(), &source))?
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
            command,
            cwd_path: cwd.to_owned(),
            digest,
            writable: metadata.uid() != 0 || metadata.mode() & 0o022 != 0,
            interpreter,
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
                script: cwd.interpreter.is_some(),
            },
        )?;
        seal(&handoff, false)?;
        let child = tokio::process::Command::new("/usr/bin/unshare")
            .args(["--pid", "--fork", "--kill-child=SIGKILL", "--"])
            .arg(helper)
            .arg("run-worker")
            .arg("--supervise")
            .arg("--handoff")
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
    #[arg(long)]
    handoff: PathBuf,
    #[arg(long)]
    supervise: bool,
}

pub(crate) fn worker(args: WorkerArgs) -> Result<i32> {
    ensure!(
        geteuid().is_root(),
        "host-run workers need the privileged broker"
    );
    let handoff: Handoff = serde_json::from_reader(File::open(&args.handoff)?)?;
    let mut status = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&handoff.status)?;
    if args.supervise {
        ensure!(getpid().as_raw() == 1, "host-run supervisor must be PID 1");
        // The only writer is owned by the broker. Even broker death closes
        // the pipe and causes PID 1 to exit, which kills all descendants.
        std::thread::spawn(|| {
            let _ = io::stdin().read(&mut [0; 1]);
            std::process::exit(125);
        });
        let exit = Command::new(std::env::current_exe()?)
            .arg("run-worker")
            .arg("--handoff")
            .arg(&args.handoff)
            .env_clear()
            .stdin(Stdio::null())
            .status()?;
        // An exec failure leaves a marker. Record a program exit code only
        // when the subordinate worker successfully exec'd the program.
        if status.metadata()?.len() == 0 {
            write!(
                status,
                "{}",
                exit.code()
                    .unwrap_or_else(|| 128 + exit.signal().unwrap_or(0))
            )?;
        }
        return Ok(0);
    }

    if let Err(error) = run_program(handoff) {
        status.write_all(b"exec failed")?;
        eprintln!("host-run worker: {}", super::super::display_error(&error));
        return Ok(125);
    }
    unreachable!("exec returns only on error");
}

fn run_program(handoff: Handoff) -> Result<()> {
    let uid = Uid::from_raw(handoff.uid);
    let gid = Gid::from_raw(handoff.gid);
    ensure!(
        !uid.is_root() && gid.as_raw() != 0,
        "refusing privileged target"
    );
    let directory = File::open(handoff.directory)?;
    let program = File::open(handoff.program)?;
    let argv = handoff
        .argv
        .into_iter()
        .map(CString::new)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let environment = [CString::new(format!("PATH={PATH_VALUE}"))?];

    setgroups(&[])?;
    set_no_new_privs()?;
    set_keepcaps(false)?;
    setresgid(gid, gid, gid)?;
    setresuid(uid, uid, uid)?;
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
    match execveat(&program, c"", &argv, &environment, AtFlags::AT_EMPTY_PATH) {
        Ok(never) => match never {},
        Err(error) => Err(error.into()),
    }
}
