use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use nix::unistd::{Gid, User, chown, geteuid};
use oshioki_protocol::{DeviceKindV1, EnvEntryV1, RequestV1};
use run_nix::{
    errno::Errno,
    sys::socket::{MsgFlags, getsockopt, recv, sockopt::PeerPidfd},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File},
    future::{Future, pending},
    os::{
        fd::AsRawFd as _,
        unix::fs::{MetadataExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{
        UnixListener, UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};
use uuid::Uuid;

mod store;
#[cfg(test)]
pub(super) mod tests;
mod worker;
use store::{Capture, ResultRecord, Store};
use worker::{Launch, Prepared};
pub(super) use worker::{WorkerArgs, worker};

const SOCKET: &str = "/run/oshioki/run.sock";
const PATH_VALUE: &str = super::sudo_lane::PATH;
const REQUEST_BYTES: usize = 16 * 1024;
const RESPONSE_BYTES: usize = 1024 * 1024 + 4096;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const RUN_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const CONNECTION_LIMIT: usize = 16;

#[derive(clap::Args)]
pub(super) struct RunArgs {
    /// Assert the administrator-configured target account.
    #[arg(long = "as")]
    as_user: Option<String>,
    /// Absolute host working directory, defaulting to the current directory.
    #[arg(long)]
    cwd: Option<String>,
    /// Program and arguments. Use -- before the program.
    #[arg(last = true, required = true, num_args = 1..)]
    argv: Vec<String>,
}

#[derive(clap::Args)]
pub(super) struct ServiceArgs {
    #[arg(long)]
    socket: PathBuf,
    #[arg(long)]
    results: PathBuf,
    #[arg(long)]
    sandbox_pid: u32,
    #[arg(long)]
    sandbox_uid: u32,
    #[arg(long)]
    sandbox_gid: u32,
    #[arg(long)]
    sandbox_name: String,
    #[arg(long)]
    run_as: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Principal {
    sandbox: String,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Input {
    RunV1 {
        as_user: Option<String>,
        cwd: String,
        argv: Vec<String>,
    },
    GetV1 {
        id: Uuid,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    Exited,
    Denied,
    Expired,
    Unavailable,
    Cancelled,
    TimedOut,
}

impl Disposition {
    fn code(self) -> i32 {
        match self {
            Self::Exited => 0,
            Self::Denied => 120,
            Self::Expired => 121,
            Self::Unavailable => 122,
            Self::Cancelled => 130,
            Self::TimedOut => 124,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Output {
    Accepted { id: Uuid },
    Chunk { stderr: bool, base64: String },
    Finished { disposition: Disposition, code: i32 },
    Result { record: Box<ResultRecord> },
}

async fn read_frame<T: DeserializeOwned>(
    reader: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> Result<T> {
    let length = reader.read_u32().await? as usize;
    ensure!(length <= limit, "host-run frame exceeds its size limit");
    let mut content = vec![0; length];
    reader.read_exact(&mut content).await?;
    Ok(serde_json::from_slice(&content)?)
}

async fn write_frame<T: Serialize>(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &T,
    limit: usize,
) -> Result<()> {
    let bytes = serde_json::to_vec(message)?;
    ensure!(
        bytes.len() <= limit,
        "host-run frame exceeds its size limit"
    );
    writer.write_u32(u32::try_from(bytes.len())?).await?;
    writer.write_all(&bytes).await?;
    Ok(())
}

async fn send(writer: &mut OwnedWriteHalf, output: Output) -> Result<()> {
    timeout(SOCKET_TIMEOUT, write_frame(writer, &output, RESPONSE_BYTES)).await?
}

pub(super) async fn client_run(args: RunArgs) -> i32 {
    let result = async {
        let cwd = match args.cwd {
            Some(cwd) => cwd,
            None => std::env::current_dir()?
                .into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("current directory is not UTF-8"))?,
        };
        let mut stream = connect(Input::RunV1 {
            as_user: args.as_user,
            cwd,
            argv: args.argv,
        })
        .await?;
        let mut accepted = false;
        loop {
            match read_frame(&mut stream, RESPONSE_BYTES).await? {
                Output::Accepted { id } if !accepted => {
                    eprintln!("Oshioki host-run request {id}");
                    accepted = true;
                }
                Output::Chunk { stderr, base64 } if accepted => {
                    let bytes = STANDARD.decode(base64)?;
                    if stderr {
                        let mut stderr = tokio::io::stderr();
                        stderr.write_all(&bytes).await?;
                        stderr.flush().await?;
                    } else {
                        let mut stdout = tokio::io::stdout();
                        stdout.write_all(&bytes).await?;
                        stdout.flush().await?;
                    }
                }
                Output::Finished { disposition, code } => {
                    if disposition != Disposition::Exited {
                        eprintln!("Oshioki host run {disposition:?}");
                    }
                    return Ok(code);
                }
                _ => anyhow::bail!("unexpected broker response"),
            }
        }
    };
    tokio::select! {
        result = result => client_exit(result),
        _ = tokio::signal::ctrl_c() => Disposition::Cancelled.code(),
    }
}

pub(super) async fn client_result(id: Uuid) -> i32 {
    let result = async {
        let mut stream = connect(Input::GetV1 { id }).await?;
        let Output::Result { record } =
            timeout(SOCKET_TIMEOUT, read_frame(&mut stream, RESPONSE_BYTES)).await??
        else {
            anyhow::bail!("result unavailable");
        };
        println!("{}", serde_json::to_string_pretty(&record)?);
        Ok(0)
    };
    client_exit(result.await)
}

async fn connect(input: Input) -> Result<UnixStream> {
    let socket = std::env::var_os("OSHIOKI_RUN_SOCKET").unwrap_or_else(|| SOCKET.into());
    let mut stream = timeout(SOCKET_TIMEOUT, UnixStream::connect(socket)).await??;
    ensure!(
        stream.peer_cred()?.uid() == 0,
        "broker socket peer is not root"
    );
    timeout(
        SOCKET_TIMEOUT,
        write_frame(&mut stream, &input, REQUEST_BYTES),
    )
    .await??;
    Ok(stream)
}

fn client_exit(result: Result<i32>) -> i32 {
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!(
                "Oshioki host run unavailable: {}",
                super::display_error(&error)
            );
            Disposition::Unavailable.code()
        }
    }
}

struct Sandbox {
    principal: Principal,
    mount: File,
    pid: File,
}

impl Sandbox {
    fn new(args: &ServiceArgs) -> Result<Self> {
        ensure!(
            args.sandbox_uid != 0 && args.sandbox_gid != 0 && args.sandbox_pid != 0,
            "sandbox needs dedicated non-root host credentials and a host PID"
        );
        checked_text(&args.sandbox_name)?;
        ensure!(args.sandbox_name.len() <= 64, "sandbox name is too long");
        let namespace = PathBuf::from(format!("/proc/{}/ns", args.sandbox_pid));
        let mount = File::open(namespace.join("mnt"))?;
        let pid = File::open(namespace.join("pid"))?;
        ensure!(
            !same_file(&mount, &File::open("/proc/self/ns/mnt")?)?
                && !same_file(&pid, &File::open("/proc/self/ns/pid")?)?,
            "sandbox must have its own mount and PID namespaces"
        );
        Ok(Self {
            principal: Principal {
                sandbox: args.sandbox_name.clone(),
                uid: args.sandbox_uid,
                gid: args.sandbox_gid,
            },
            mount,
            pid,
        })
    }

    fn authenticate(&self, stream: &UnixStream) -> Result<i32> {
        let credentials = stream.peer_cred()?;
        ensure!(
            credentials.uid() == self.principal.uid && credentials.gid() == self.principal.gid,
            "unrecognized sandbox credentials"
        );
        let pid = credentials
            .pid()
            .filter(|pid| *pid > 0)
            .context("missing peer PID")?;
        let peer_pidfd =
            getsockopt(stream, PeerPidfd).context("bind sandbox identity to peer process")?;
        let peer = PathBuf::from(format!("/proc/{pid}/ns"));
        ensure!(
            same_file(&self.mount, &File::open(peer.join("mnt"))?)?
                && same_file(&self.pid, &File::open(peer.join("pid"))?)?,
            "unrecognized sandbox namespaces"
        );
        // After opening the namespace descriptors, check that the peer
        // tied to the socket is still the live process for this PID.
        let fd_info = fs::read_to_string(format!("/proc/self/fdinfo/{}", peer_pidfd.as_raw_fd()))?;
        ensure!(
            fd_info.lines().any(|line| line
                .strip_prefix("Pid:")
                .is_some_and(|value| value.trim().parse::<i32>() == Ok(pid))),
            "sandbox peer exited during authentication"
        );
        Ok(pid)
    }
}

fn same_file(left: &File, right: &File) -> Result<bool> {
    let left = left.metadata()?;
    let right = right.metadata()?;
    Ok((left.dev(), left.ino()) == (right.dev(), right.ino()))
}

pub(super) fn checked_text(text: &str) -> Result<()> {
    ensure!(
        !text.is_empty() && text.bytes().all(|byte| (b' '..=b'~').contains(&byte)),
        "host-run names and paths must use printable ASCII"
    );
    Ok(())
}

struct Broker {
    sandbox: Sandbox,
    target: User,
    store: Store,
    run_slot: Semaphore,
}

pub(super) async fn service(args: ServiceArgs) -> Result<()> {
    ensure!(geteuid().is_root(), "the host-run broker must run as root");
    let sandbox = Sandbox::new(&args)?;
    let target = User::from_name(&args.run_as)?.context("unknown host-run target account")?;
    checked_text(&target.name)?;
    ensure!(
        !target.uid.is_root()
            && target.gid.as_raw() != 0
            && target.uid.as_raw() != args.sandbox_uid
            && target.gid.as_raw() != args.sandbox_gid,
        "host-run target requires separate non-root credentials"
    );
    let store = Store::open(args.results)?;
    let parent = args.socket.parent().context("missing socket directory")?;
    store::check_host_directory(parent)?;
    let listener = UnixListener::bind(&args.socket).context("bind host-run socket")?;
    let socket = SocketPath(args.socket);
    chown(&socket.0, None, Some(Gid::from_raw(args.sandbox_gid)))?;
    fs::set_permissions(&socket.0, fs::Permissions::from_mode(0o660))?;
    let broker = Arc::new(Broker {
        sandbox,
        target,
        store,
        run_slot: Semaphore::new(1),
    });
    serve(listener, broker).await
}

struct SocketPath(PathBuf);

impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn retention(store: &Store) -> Result<()> {
    loop {
        let next = store.prune()?;
        let expires = async {
            match next {
                Some(duration) => sleep(duration).await,
                None => pending().await,
            }
        };
        tokio::select! {
            () = expires => {}
            () = store.changed.notified() => {}
        }
    }
}

async fn serve(listener: UnixListener, broker: Arc<Broker>) -> Result<()> {
    let mut connections = JoinSet::new();
    let permits = Arc::new(Semaphore::new(CONNECTION_LIMIT));
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let expiry = retention(&broker.store);
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(expiry, interrupt);
    loop {
        tokio::select! {
            result = &mut expiry => return result,
            _ = terminate.recv() => break,
            result = &mut interrupt => {
                result?;
                break;
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            peer = listener.accept() => {
                let (stream, _) = peer?;
                if let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                    let broker = Arc::clone(&broker);
                    connections.spawn(async move {
                        let _permit = permit;
                        let _ = broker.connection(stream).await;
                    });
                }
            }
        }
    }
    connections.shutdown().await;
    Ok(())
}

impl Broker {
    async fn connection(&self, stream: UnixStream) -> Result<()> {
        let pid = self.sandbox.authenticate(&stream)?;
        let (mut reader, mut writer) = stream.into_split();
        let input = timeout(SOCKET_TIMEOUT, read_frame(&mut reader, REQUEST_BYTES)).await??;
        match input {
            Input::GetV1 { id } => {
                if let Ok(record) = self.store.get(id, &self.sandbox.principal) {
                    return send(
                        &mut writer,
                        Output::Result {
                            record: Box::new(record),
                        },
                    )
                    .await;
                }
            }
            Input::RunV1 { as_user, cwd, argv } => {
                if let Ok(_slot) = self.run_slot.try_acquire() {
                    let prepared = tokio::select! {
                        biased;
                        () = client_lost(&mut reader) => return Ok(()),
                        result = self.prepare(pid, as_user.as_deref(), &cwd, argv) => result,
                    };
                    match prepared {
                        Ok((request, prepared)) => {
                            return self
                                .handle_run(&mut reader, &mut writer, request, prepared)
                                .await;
                        }
                        Err(error) => {
                            tracing::debug!(detail = %super::display_error(&error), "rejected host-run input");
                        }
                    }
                }
            }
        }
        send(&mut writer, finished(Disposition::Unavailable)).await
    }

    async fn prepare(
        &self,
        pid: i32,
        as_user: Option<&str>,
        cwd: &str,
        argv: Vec<String>,
    ) -> Result<(RequestV1, Prepared)> {
        ensure!(
            as_user.is_none_or(|name| name == self.target.name),
            "target account is not authorized for this sandbox"
        );
        ensure!(
            !argv.is_empty() && argv.len() <= 256,
            "invalid argument count"
        );
        for argument in &argv {
            if !argument.is_empty() {
                checked_text(argument)?;
            }
        }
        let prepared =
            worker::snapshot_as(&std::env::current_exe()?, &self.target, cwd, &argv[0]).await?;
        let request = request_for(
            &self.sandbox.principal,
            &self.target,
            pid,
            cwd,
            argv,
            &prepared,
        )?;
        Ok((request, prepared))
    }

    async fn handle_run(
        &self,
        reader: &mut OwnedReadHalf,
        writer: &mut OwnedWriteHalf,
        request: RequestV1,
        prepared: Prepared,
    ) -> Result<()> {
        let id = Uuid::parse_str(&request.request_id)?;
        send(writer, Output::Accepted { id }).await?;
        let verdict = wait_for_approval(reader, &request, Box::pin(approve(&request))).await;

        let mut record = ResultRecord {
            owner: self.sandbox.principal.clone(),
            request,
            approved: verdict.is_none(),
            started_at: None,
            finished_at: super::now(),
            disposition: verdict.unwrap_or(Disposition::Unavailable),
            exit_code: verdict.unwrap_or(Disposition::Unavailable).code(),
            stdout: Capture::default(),
            stderr: Capture::default(),
        };
        if record.approved {
            if record.request.expires_at <= super::now() {
                record.disposition = Disposition::Expired;
                record.exit_code = Disposition::Expired.code();
            } else {
                run_prepared(reader, writer, &mut record, &prepared, &self.target).await;
            }
        }
        record.finished_at = super::now();
        self.store.put(&record)?;
        self.store.changed.notify_one();
        send(
            writer,
            Output::Finished {
                disposition: record.disposition,
                code: record.exit_code,
            },
        )
        .await
    }
}

fn request_for(
    principal: &Principal,
    target: &User,
    pid: i32,
    cwd: &str,
    argv: Vec<String>,
    prepared: &Prepared,
) -> Result<RequestV1> {
    let issued_at = super::now();
    let mut nonce = [0_u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let dir = prepared.directory.metadata()?;
    let mut notes = vec![format!(
        "Directory device {} inode {}",
        dir.dev(),
        dir.ino()
    )];
    if let Some(interpreter) = &prepared.snapshot.interpreter {
        notes.push(format!("Host shebang interpreter {interpreter}"));
    }
    if prepared.snapshot.writable {
        notes.push("WARNING: A writable executable is being run from a sealed snapshot.".into());
    }
    notes.push("Working-directory contents and files opened at runtime remain live.".into());
    let request = RequestV1 {
        version: oshioki_protocol::VERSION_V1,
        request_id: Uuid::new_v4().to_string(),
        nonce: super::URL_SAFE_NO_PAD.encode(nonce),
        host: super::hostname(),
        user: format!(
            "sandbox {} (host gid {gid}, pid {pid})",
            principal.sandbox,
            gid = principal.gid
        ),
        uid: principal.uid,
        runas_uid: target.uid.as_raw(),
        cwd: cwd.to_owned(),
        tty: None,
        command: format!(
            "Host run {} as {} (uid {}, gid {}, no supplementary groups). Sealed executable SHA-256 {}.",
            serde_json::to_string(&prepared.snapshot.command)?,
            serde_json::to_string(&target.name)?,
            target.uid,
            target.gid,
            prepared.snapshot.digest,
        ),
        argv,
        pid_chain: notes,
        env: vec![EnvEntryV1 {
            name: "PATH".into(),
            value: PATH_VALUE.into(),
        }],
        session: Some(principal.sandbox.clone()),
        issued_at,
        expires_at: issued_at + i64::try_from(super::APPROVAL_TIMEOUT.as_secs())?,
    };
    request.validate()?;
    Ok(request)
}

async fn approve(request: &RequestV1) -> Result<()> {
    let directory = Path::new(super::DEFAULT_CONFIG_DIR);
    let snapshot = super::registry::decision_snapshot(directory)
        .await
        .map_err(|error| super::host_fault("read the device registry", &error))?;
    let browsers: Vec<_> = snapshot
        .registry
        .devices
        .into_iter()
        .filter(|device| device.active && device.kind == DeviceKindV1::Webauthn)
        .collect();
    if browsers.is_empty() {
        return Err(super::approval_unavailable(
            "no active browser approval credential",
        ));
    }
    let nats_url = super::transports_from(directory)?
        .nats_url
        .context("browser approval requires NATS")?;
    let raw = request.raw_json()?;
    let payload = serde_json::to_vec(&super::seal_request(request, &raw, &browsers)?)?;
    let deadline = Instant::now() + approval_remaining(request);
    let decisions = super::nats_fallback(
        directory,
        request,
        payload,
        deadline,
        &nats_url,
        super::NatsFallbackOptions {
            announce_url: false,
            has_browser_recipient: true,
        },
        Arc::new(|_| {}),
    )
    .await?;
    super::first_valid_decision(decisions, deadline, |decision| {
        super::apply_decision(
            decision,
            super::DecisionLane::Nats,
            request,
            &raw,
            &browsers,
            snapshot.revocation_epoch,
            directory,
        )
    })
    .await
}

fn approval_remaining(request: &RequestV1) -> Duration {
    Duration::from_secs(u64::try_from(request.expires_at.saturating_sub(super::now())).unwrap_or(0))
        .min(super::APPROVAL_TIMEOUT)
}

async fn wait_for_approval(
    reader: &mut OwnedReadHalf,
    request: &RequestV1,
    decision: impl Future<Output = Result<()>>,
) -> Option<Disposition> {
    let deadline = Instant::now() + approval_remaining(request);
    tokio::select! {
        biased;
        () = client_lost(reader) => Some(Disposition::Cancelled),
        result = timeout_at(deadline, decision) => match result {
            Ok(Ok(())) if client_connected(reader) => None,
            Ok(Ok(())) => Some(Disposition::Cancelled),
            Ok(Err(error)) => {
                if super::now() >= request.expires_at
                    || matches!(error.downcast_ref::<super::HookTransportFailure>(),
                        Some(super::HookTransportFailure::Expired(_)))
                {
                    Some(Disposition::Expired)
                } else if error.is::<super::CommandDenied>() {
                    Some(Disposition::Denied)
                } else {
                    Some(Disposition::Unavailable)
                }
            }
            Err(_) => Some(Disposition::Expired),
        }
    }
}

fn finished(disposition: Disposition) -> Output {
    Output::Finished {
        disposition,
        code: disposition.code(),
    }
}

async fn client_lost(reader: &mut OwnedReadHalf) {
    // EOF, an I/O error, or any unexpected additional client bytes all stop
    // the one request on this connection.
    let _ = reader.read(&mut [0; 1]).await;
}

fn client_connected(reader: &OwnedReadHalf) -> bool {
    // Check the kernel directly before accepting an approval or spawning: a
    // Tokio read can report Pending until the reactor has delivered an EOF
    // that the peer has already sent.
    recv(
        reader.as_ref().as_raw_fd(),
        &mut [0; 1],
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK,
    ) == Err(Errno::EAGAIN)
}

async fn run_prepared(
    reader: &mut OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
    record: &mut ResultRecord,
    prepared: &Prepared,
    target: &User,
) {
    if !client_connected(reader) {
        record.disposition = Disposition::Cancelled;
        record.exit_code = Disposition::Cancelled.code();
        return;
    }
    let Ok(mut launch) = Launch::start(prepared, target, &record.request.argv) else {
        return;
    };
    record.started_at = Some(super::now());
    let disposition = monitor_child(
        reader,
        writer,
        &mut launch.child,
        &mut record.stdout,
        &mut record.stderr,
    )
    .await;
    if disposition == Disposition::Exited {
        if let Ok(code) = launch.exit_code() {
            record.disposition = Disposition::Exited;
            record.exit_code = code;
        }
    } else {
        record.disposition = disposition;
        record.exit_code = disposition.code();
    }
}

async fn monitor_child(
    reader: &mut OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
    child: &mut tokio::process::Child,
    saved_stdout: &mut Capture,
    saved_stderr: &mut Capture,
) -> Disposition {
    let liveness = child.stdin.take();
    let mut stdout = child.stdout.take().expect("created stdout pipe");
    let mut stderr = child.stderr.take().expect("created stderr pipe");
    let deadline = Instant::now() + RUN_TIMEOUT;
    let result = tokio::select! {
        biased;
        () = client_lost(reader) => Disposition::Cancelled,
        result = timeout_at(deadline, async {
            stream_pipes(writer, &mut stdout, &mut stderr, saved_stdout, saved_stderr).await?;
            Ok::<_, anyhow::Error>(child.wait().await?)
        }) => {
            match result {
                Ok(Ok(_)) => Disposition::Exited,
                Ok(Err(_)) => Disposition::Cancelled,
                Err(_) => Disposition::TimedOut,
            }
        }
    };
    if result != Disposition::Exited {
        // Close the supervisor's liveness pipe and wait for unshare to reap
        // PID 1. If the launcher is stuck, --kill-child also covers SIGKILL.
        drop(liveness);
        if !matches!(timeout(SOCKET_TIMEOUT, child.wait()).await, Ok(Ok(_))) {
            let _ = child.kill().await;
        }
        // The dropped client can still fetch bytes that reached the pipes
        // before teardown, including bytes we never got to stream.
        tokio::join!(
            drain_capture(&mut stdout, saved_stdout),
            drain_capture(&mut stderr, saved_stderr),
        );
    }
    result
}

async fn drain_capture(reader: &mut (impl AsyncRead + Unpin), capture: &mut Capture) {
    let drain = async {
        let mut bytes = [0; 4096];
        loop {
            let size = reader.read(&mut bytes).await?;
            if size == 0 {
                return Ok::<_, std::io::Error>(());
            }
            capture.record(&bytes[..size]);
        }
    };
    if !matches!(timeout(SOCKET_TIMEOUT, drain).await, Ok(Ok(()))) {
        capture.truncated = true;
    }
}

async fn stream_pipes(
    writer: &mut OwnedWriteHalf,
    mut stdout: impl AsyncRead + Unpin,
    mut stderr: impl AsyncRead + Unpin,
    saved_stdout: &mut Capture,
    saved_stderr: &mut Capture,
) -> Result<()> {
    let mut output = vec![0; 8192];
    let mut errors = vec![0; 8192];
    let mut stdout_open = true;
    let mut stderr_open = true;
    while stdout_open || stderr_open {
        let (stderr, size) = tokio::select! {
            size = stdout.read(&mut output), if stdout_open => (false, size?),
            size = stderr.read(&mut errors), if stderr_open => (true, size?),
        };
        match (stderr, size) {
            (false, 0) => stdout_open = false,
            (true, 0) => stderr_open = false,
            (false, size) => send_chunk(writer, saved_stdout, false, &output[..size]).await?,
            (true, size) => send_chunk(writer, saved_stderr, true, &errors[..size]).await?,
        }
    }
    Ok(())
}

async fn send_chunk(
    writer: &mut OwnedWriteHalf,
    saved: &mut Capture,
    stderr: bool,
    bytes: &[u8],
) -> Result<()> {
    saved.record(bytes);
    send(
        writer,
        Output::Chunk {
            stderr,
            base64: STANDARD.encode(bytes),
        },
    )
    .await
}
