//! The `LocalSystem` half: identify the caller, get approval, run the command.

#[cfg(not(windows))]
fn main() {
    eprintln!("the Oshioki elevation service only runs on Windows");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("service") => service::dispatch(),
        Some("check") => service::check(),
        _ => anyhow::bail!("usage: oshioki-elevation-service service|check"),
    }
}

#[cfg(windows)]
mod service {
    use std::{
        ffi::OsString,
        io::Write as _,
        path::{Path, PathBuf},
        process::Stdio,
        sync::Arc,
        time::Duration,
    };

    use anyhow::{Context as _, Result, bail};
    use oshioki_transport::NatsTransport;
    use oshioki_windows::{
        approval::{self, Registry},
        command::{is_local_absolute, protected_path, refuse_encoded, resolve_program},
        frame::{CHUNK_BYTES, ElevationRequest, Frame, read_frame, write_frame},
        win,
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
        net::windows::named_pipe::NamedPipeServer,
        sync::{Semaphore, mpsc, oneshot},
    };
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    const SERVICE_NAME: &str = "OshiokiElevation";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const RECONNECT_WINDOW: Duration = Duration::from_secs(15);
    const RECONNECT_PAUSE: Duration = Duration::from_secs(2);
    /// Once the command has exited, how long its output may stay silent before
    /// a background process holding the handle is no longer waited for.
    const DRAIN_IDLE: Duration = Duration::from_secs(1);
    const MAX_CLIENTS: usize = 16;

    define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("start as a service")
    }

    fn directory() -> Result<PathBuf> {
        Ok(
            PathBuf::from(std::env::var_os("ProgramData").context("ProgramData is unset")?)
                .join("Oshioki"),
        )
    }

    fn log(line: &str) {
        let Ok(path) = directory().map(|directory| directory.join("service.log")) else {
            return;
        };
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let line: String = line.chars().filter(|c| !c.is_control()).collect();
            let _ = writeln!(file, "{} {line}", approval::now());
        }
    }

    /// SIDs of the accounts that may ask, from `config.env`.
    fn allowed_accounts(directory: &Path) -> Result<Vec<String>> {
        let text =
            std::fs::read_to_string(directory.join("config.env")).context("read config.env")?;
        let accounts: Vec<String> = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix("OSHIOKI_ALLOWED_SIDS="))
            .flat_map(|value| value.split(','))
            .map(|sid| sid.trim().to_owned())
            .filter(|sid| !sid.is_empty())
            .collect();
        if let Some(bad) = accounts.iter().find(|sid| !win::is_sid(sid)) {
            bail!("OSHIOKI_ALLOWED_SIDS contains {bad}, which is not an account SID");
        }
        Ok(accounts)
    }

    /// Validates the installed configuration and connects to the bus.
    pub fn check() -> Result<()> {
        let directory = directory()?;
        println!("callers: {}", allowed_accounts(&directory)?.join(", "));
        let approvers = Registry::load(&directory)?.approvers();
        if approvers.is_empty() {
            bail!("no active Touch ID device is pinned");
        }
        for device in approvers {
            println!("approver: {} {}", device.fingerprint, device.label);
        }
        tokio::runtime::Runtime::new()?.block_on(async {
            tokio::time::timeout(CONNECT_TIMEOUT, NatsTransport::from_config_dir(&directory))
                .await
                .context("the approval bus did not answer")?
        })?;
        println!("approval bus: connected");
        Ok(())
    }

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(error) = run_service() {
            log(&format!("service failed: {error:#}"));
        }
    }

    fn run_service() -> Result<()> {
        let (stop, stopped) = oneshot::channel();
        let stop = std::sync::Mutex::new(Some(stop));
        let handle =
            service_control_handler::register(SERVICE_NAME, move |control| match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    if let Some(stop) = stop.lock().ok().and_then(|mut stop| stop.take()) {
                        let _ = stop.send(());
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            })?;
        let status = |state, accepted, code| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        };
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
        ))?;
        log("service started");
        let result = tokio::runtime::Runtime::new()?.block_on(async {
            tokio::select! {
                result = serve() => result,
                _ = stopped => Ok(()),
            }
        });
        log("service stopping");
        // A nonzero code lets the service manager's restart policy act.
        handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            u32::from(result.is_err()),
        ))?;
        result
    }

    async fn serve() -> Result<()> {
        let directory = directory()?;
        let accounts = allowed_accounts(&directory)?;
        // One question on the Mac at a time, and a bounded number of callers.
        let asking = Arc::new(Semaphore::new(1));
        let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
        let mut pipe = win::create_pipe(&accounts, true)?;
        loop {
            let slot = Arc::clone(&clients).acquire_owned().await?;
            pipe.connect().await.context("accept a caller")?;
            let connected = std::mem::replace(&mut pipe, win::create_pipe(&accounts, false)?);
            let directory = directory.clone();
            let asking = Arc::clone(&asking);
            tokio::spawn(async move {
                let _slot = slot;
                if let Err(error) = handle(connected, &directory, &asking).await {
                    log(&format!("caller failed: {error:#}"));
                }
            });
        }
    }

    struct Prepared {
        request: oshioki_protocol::RequestV1,
        env: Vec<(String, String)>,
    }

    fn prepare(bytes: &[u8], caller: &approval::Caller) -> Result<Prepared> {
        let asked: ElevationRequest = serde_json::from_slice(bytes).context("malformed request")?;
        let mut argv = asked.argv;
        refuse_encoded(&argv)?;
        // The service's own environment, never the caller's.
        let roots: Vec<String> = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .collect();
        let search = protected_path(&std::env::var("PATH").unwrap_or_default(), &roots);
        let env: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .map(|(name, value)| {
                if name.eq_ignore_ascii_case("PATH") {
                    (name, search.clone())
                } else {
                    (name, value)
                }
            })
            .collect();
        let program = resolve_program(argv.first().map_or("", String::as_str), &search, |path| {
            Path::new(path).is_file()
        })?;
        argv[0] = program;
        if !is_local_absolute(&asked.cwd) || !Path::new(&asked.cwd).is_dir() {
            bail!("the current directory must be on a local drive");
        }
        let host: String = std::env::var("COMPUTERNAME")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let request = approval::build_request(
            &host,
            caller,
            argv,
            asked.cwd,
            asked.session,
            &env,
            approval::now(),
        )?;
        Ok(Prepared { request, env })
    }

    /// One failed name lookup must not cost the caller its only way to elevate.
    async fn connect(
        directory: &Path,
        status: &mpsc::UnboundedSender<String>,
    ) -> Result<NatsTransport> {
        let deadline = tokio::time::Instant::now() + RECONNECT_WINDOW;
        loop {
            let attempt = NatsTransport::from_config_dir(directory);
            let error = match tokio::time::timeout_at(deadline, attempt).await {
                Ok(Ok(transport)) => return Ok(transport),
                Ok(Err(error)) => error,
                Err(_) => bail!("the approval bus did not answer"),
            };
            log(&format!("approval bus: {error:#}"));
            if tokio::time::Instant::now() + RECONNECT_PAUSE >= deadline {
                return Err(error);
            }
            let _ = status.send(format!("{error:#}; retrying"));
            tokio::time::sleep(RECONNECT_PAUSE).await;
        }
    }

    async fn handle(mut pipe: NamedPipeServer, directory: &Path, asking: &Semaphore) -> Result<()> {
        let first = tokio::time::timeout(REQUEST_READ_TIMEOUT, read_frame(&mut pipe))
            .await
            .context("the caller sent nothing")??;
        let Frame::Request(bytes) = first else {
            bail!("the caller did not start with a request");
        };
        let caller = win::caller(&pipe)?;
        let (mut reader, mut writer) = tokio::io::split(pipe);

        let approved = {
            let (status, mut statuses) = mpsc::unbounded_channel();
            let ask = async {
                let _turn = asking.acquire().await?;
                // Built only when it is this caller's turn, so waiting in line
                // does not use up the request's lifetime.
                let prepared = prepare(&bytes, &caller)?;
                let _ = status.send(format!("asking to run {}", prepared.request.command));
                let transport = connect(directory, &status).await?;
                // Again, so time spent reconnecting does not count against it.
                let prepared = prepare(&bytes, &caller)?;
                let report = status.clone();
                approval::obtain(
                    directory,
                    &transport,
                    &prepared.request,
                    Arc::new(move |text| {
                        let _ = report.send(text);
                    }),
                )
                .await
                .inspect_err(|error| {
                    log(&format!(
                        "refused request={} user={} program={} reason={error:#}",
                        prepared.request.request_id, caller.user, prepared.request.command
                    ));
                })?;
                Ok::<_, anyhow::Error>(prepared)
            };
            tokio::pin!(ask);
            loop {
                tokio::select! {
                    biased;
                    Some(text) = statuses.recv() => write_frame(&mut writer, Frame::Status(text)).await?,
                    result = &mut ask => break result,
                    // Nothing may arrive before `Started`: this is a caller
                    // that left or one that is not following the protocol.
                    _ = read_frame(&mut reader) => bail!("the caller left before approval"),
                }
            }
        };
        let prepared = match approved {
            Ok(prepared) => prepared,
            Err(error) => {
                return Ok(write_frame(&mut writer, Frame::Refused(format!("{error:#}"))).await?);
            }
        };
        let request = &prepared.request;
        log(&format!(
            "approved request={} user={} program={}",
            request.request_id, caller.user, request.command
        ));
        match execute(&prepared, reader, &mut writer).await {
            Ok(code) => {
                log(&format!(
                    "finished request={} exit={code}",
                    request.request_id
                ));
                Ok(write_frame(&mut writer, Frame::Exit(code)).await?)
            }
            Err(error) => {
                let _ = write_frame(&mut writer, Frame::Refused(format!("{error:#}"))).await;
                Err(error)
            }
        }
    }

    async fn pump(
        mut source: impl AsyncRead + Unpin,
        frames: mpsc::Sender<Frame>,
        wrap: fn(Vec<u8>) -> Frame,
    ) {
        let mut buffer = vec![0; CHUNK_BYTES];
        while let Ok(count) = source.read(&mut buffer).await {
            if count == 0 || frames.send(wrap(buffer[..count].to_vec())).await.is_err() {
                break;
            }
        }
    }

    async fn execute(
        prepared: &Prepared,
        mut reader: impl AsyncRead + Unpin + Send + 'static,
        writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    ) -> Result<i32> {
        let request = &prepared.request;
        let mut child = tokio::process::Command::new(&request.command)
            .args(&request.argv[1..])
            .current_dir(&request.cwd)
            .env_clear()
            .envs(prepared.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .context("start the command")?;
        // A command that already finished has nothing left to track.
        let job = win::Job::containing(&child).ok();
        let mut stdin = child.stdin.take();
        let (frames, mut output) = mpsc::channel(16);
        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(pump(stdout, frames.clone(), Frame::Stdout));
        }
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(pump(stderr, frames.clone(), Frame::Stderr));
        }
        drop(frames);
        write_frame(writer, Frame::Started).await?;

        // Separate from the output loop, so a command that is not reading its
        // input cannot stop its output from draining.
        let (gone, mut left) = oneshot::channel::<()>();
        let input = tokio::spawn(async move {
            let _gone = gone;
            loop {
                match read_frame(&mut reader).await {
                    Ok(Frame::Stdin(bytes)) => {
                        if let Some(pipe) = &mut stdin
                            && pipe.write_all(&bytes).await.is_err()
                        {
                            stdin = None;
                        }
                    }
                    Ok(Frame::StdinEnd) => stdin = None,
                    _ => return,
                }
            }
        });

        let mut exit = None;
        let mut open = true;
        let result = loop {
            if let (Some(code), false) = (exit, open) {
                break Ok(code);
            }
            tokio::select! {
                biased;
                frame = output.recv(), if open => match frame {
                    Some(frame) => {
                        if let Err(error) = write_frame(writer, frame).await {
                            break Err(anyhow::Error::new(error).context("the caller left"));
                        }
                    }
                    None => open = false,
                },
                status = child.wait(), if exit.is_none() => exit = Some(status?.code().unwrap_or(1)),
                _ = &mut left, if exit.is_none() => break Err(anyhow::anyhow!("the caller left")),
                () = tokio::time::sleep(DRAIN_IDLE), if exit.is_some() => open = false,
            }
        };
        input.abort();
        if result.is_err() {
            if let Some(job) = &job {
                job.terminate();
            }
            let _ = child.kill().await;
        }
        result
    }
}
