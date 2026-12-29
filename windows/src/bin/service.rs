//! The `LocalSystem` half of `osudo`. Never execute a command from the service
//! command line. Only the local authenticated pipe reaches the launcher.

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
        Some(
            "enroll" | "pin-record" | "revoke" | "configure" | "reconfigure" | "configure-uac",
        ) => service::manage(),
        Some("--version") => {
            println!("oshioki-elevation-service {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => anyhow::bail!(
            "usage: oshioki-elevation-service service|check|configure|configure-uac [ACCOUNT]|enroll|pin-record FILE|revoke FINGERPRINT|--version"
        ),
    }
}

#[cfg(windows)]
mod service {
    use anyhow::{Context as _, Result, bail};
    use oshioki_windows::enrollment::{self, connect};
    use oshioki_windows::{
        SERVICE_NAME,
        approval::{self, Registry},
        command::{refuse_encoded, resolve_program, system_path},
        frame::{CHUNK_BYTES, ElevationRequest, Frame, read_frame, write_frame},
        uac_admin,
        uac_etw::{UacEtwConsumer, UacEtwStore},
        uac_service, win,
    };
    use std::{
        ffi::OsString,
        io::Write as _,
        path::{Path, PathBuf},
        process::Stdio,
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt as _, AsyncWrite},
        net::windows::named_pipe::NamedPipeServer,
        sync::{Mutex, Semaphore, mpsc, oneshot},
        time::timeout,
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

    const PIPE_TIMEOUT: Duration = Duration::from_secs(10);
    const PIPE_RETRY_LIMIT: Duration = Duration::from_secs(3);
    const PIPE_RETRY_DELAY: Duration = Duration::from_millis(100);
    const MAX_CLIENTS: usize = 16;
    const MAX_QUESTIONS: usize = 4;

    define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("start as a service")
    }

    // Never log free-form errors, program names, arguments or credentials.
    fn log(directory: &Path, event: &str) {
        let path = directory.join("service.log");
        // Bound disk use even if an allowed account continually submits junk.
        if path
            .metadata()
            .is_ok_and(|metadata| metadata.len() >= 1_048_576)
        {
            let _ = std::fs::File::create(&path);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{} {event}", approval::now());
        }
    }

    fn allowed_accounts(directory: &Path) -> Result<Vec<String>> {
        let path = directory.join("config.env");
        if !path.try_exists()? {
            // A first install starts without any authorized callers.
            return Ok(Vec::new());
        }
        let text = std::fs::read_to_string(path).context("read config.env")?;
        let mut rules = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix("OSHIOKI_ALLOWED_SIDS="));
        let accounts: Vec<_> = rules
            .next()
            .context("missing OSHIOKI_ALLOWED_SIDS")?
            .split(',')
            .map(|sid| sid.trim().to_owned())
            .collect();
        if rules.next().is_some() || accounts.iter().any(|sid| !enrollment::is_account_sid(sid)) {
            bail!("expected one OSHIOKI_ALLOWED_SIDS setting containing Windows account SIDs");
        }
        Ok(accounts)
    }

    pub fn manage() -> Result<()> {
        let directory = win::state_directory()?;
        let args: Vec<_> = std::env::args().skip(1).collect();
        let runtime = tokio::runtime::Runtime::new()?;
        match args.as_slice() {
            [verb] if verb == "enroll" => runtime.block_on(enrollment::enroll(&directory)),
            [verb, file] if verb == "pin-record" => {
                enrollment::pin_record(&directory, Path::new(file))
            }
            [verb, fingerprint] if verb == "revoke" => {
                runtime.block_on(enrollment::revoke(&directory, fingerprint))
            }
            [verb] if verb == "configure" || verb == "reconfigure" => {
                let settings = serde_json::from_reader(std::io::stdin().lock())
                    .map_err(|_| anyhow::anyhow!("use setup.ps1 to configure this host"))?;
                enrollment::configure(&directory, &settings, verb == "reconfigure")
            }
            [verb] if verb == "configure-uac" => {
                let accounts = allowed_accounts(&directory)?;
                enrollment::configure_uac(
                    &directory,
                    uac_admin::DEFAULT_UAC_ADMIN_ACCOUNT,
                    &accounts,
                )?;
                println!(
                    "Configured Windows UAC admin account '{}'",
                    uac_admin::DEFAULT_UAC_ADMIN_ACCOUNT
                );
                Ok(())
            }
            [verb, account] if verb == "configure-uac" => {
                let accounts = allowed_accounts(&directory)?;
                enrollment::configure_uac(&directory, account, &accounts)?;
                println!("Configured Windows UAC admin account '{account}'");
                Ok(())
            }
            _ => bail!(
                "expected enroll, pin-record FILE, revoke FINGERPRINT, or configure-uac [ACCOUNT]"
            ),
        }
    }

    pub fn check() -> Result<()> {
        let directory = win::state_directory()?;
        let accounts = allowed_accounts(&directory)?;
        let uac_admin_account = enrollment::read_uac_admin(&directory)?;
        if accounts.is_empty() && uac_admin_account.is_none() {
            bail!("configure an allowed account or Windows UAC admin first");
        }
        if !accounts.is_empty() {
            println!("callers: {}", accounts.join(", "));
        }
        if let Some(ref account) = uac_admin_account {
            println!("uac admin: {account}");
        }
        let registry = Registry::load(&directory)?;
        let osudo_approvers = registry.approvers();
        let uac_approvers = registry.uac_approvers();
        if osudo_approvers.is_empty() && uac_approvers.is_empty() {
            bail!("no active Touch ID or WebAuthn device is pinned");
        }
        if uac_admin_account.is_none() && osudo_approvers.is_empty() {
            bail!("no active Touch ID device is pinned for osudo");
        }
        for device in &osudo_approvers {
            println!(
                "approver (osudo + uac): {} {}",
                device.fingerprint,
                oshioki_protocol::escape_for_terminal(&device.label)
            );
        }
        for device in &uac_approvers {
            if !osudo_approvers.contains(device) {
                println!(
                    "approver (uac): {} {}",
                    device.fingerprint,
                    oshioki_protocol::escape_for_terminal(&device.label)
                );
            }
        }
        tokio::runtime::Runtime::new()?.block_on(connect(&directory))?;
        println!("approval bus: connected");
        Ok(())
    }

    fn service_main(_arguments: Vec<OsString>) {
        let _ = run_service();
    }

    fn init_uac_health(directory: &Path) -> Arc<AtomicBool> {
        let healthy = match enrollment::read_uac_admin(directory) {
            Ok(Some(uac_account)) => {
                if uac_admin::scramble_and_disable(&uac_account).is_ok() {
                    true
                } else {
                    log(
                        directory,
                        "startup scramble/disable of UAC admin account failed; UAC lane disabled",
                    );
                    false
                }
            }
            Ok(None) => true,
            Err(_) => {
                log(
                    directory,
                    "failed to read UAC admin config on startup; UAC lane disabled",
                );
                false
            }
        };
        Arc::new(AtomicBool::new(healthy))
    }

    fn run_service() -> Result<()> {
        let (stop, stopped) = oneshot::channel();
        let stop = std::sync::Mutex::new(Some(stop));
        let handle =
            service_control_handler::register(SERVICE_NAME, move |control| match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    if let Ok(mut stop) = stop.lock()
                        && let Some(stop) = stop.take()
                    {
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
        // MSI must see startup failures before committing the upgrade. A
        // disconnected Mac is not a startup failure. Each request reconnects.
        let result = tokio::runtime::Runtime::new()?.block_on(async {
            let directory = win::state_directory()?;
            let accounts = allowed_accounts(&directory)?;
            if directory.join("devices.json").try_exists()? {
                Registry::load(&directory)?;
            }
            let uac_enabled_healthy = init_uac_health(&directory);
            let etw_store = Arc::new(UacEtwStore::new());
            let etw_consumer = if let Ok(consumer) = UacEtwConsumer::start(Arc::clone(&etw_store)) {
                Some(Arc::new(consumer))
            } else {
                log(&directory, "uac ETW consumer failed to start");
                None
            };
            let pipe = create_initial_pipe(|| win::create_pipe(&accounts, true)).await?;
            let uac_pipe = create_initial_pipe(|| win::create_uac_pipe(true)).await?;
            let uac_admin_lock = Arc::new(Mutex::new(()));
            handle.set_service_status(status(
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                0,
            ))?;
            if win::configure_service_recovery(SERVICE_NAME).is_err() {
                log(&directory, "warning: could not configure service recovery");
            }
            log(&directory, "service started");
            let serve_result = tokio::select! {
                result = serve(pipe, directory.clone(), accounts.clone()) => result,
                result = uac_service::serve_uac(
                    uac_pipe,
                    directory.clone(),
                    accounts,
                    etw_store,
                    etw_consumer.clone(),
                    uac_admin_lock,
                    uac_enabled_healthy,
                ) => result,
                _ = stopped => Ok(()),
            };
            if let Ok(Some(uac_account)) = enrollment::read_uac_admin(&directory)
                && uac_admin::scramble_and_disable(&uac_account).is_err()
            {
                log(
                    &directory,
                    "shutdown scramble/disable of UAC admin account failed",
                );
            }
            serve_result
        });
        handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            u32::from(result.is_err()),
        ))?;
        result
    }

    async fn create_initial_pipe(
        mut create: impl FnMut() -> Result<NamedPipeServer>,
    ) -> Result<NamedPipeServer> {
        let deadline = tokio::time::Instant::now() + PIPE_RETRY_LIMIT;
        loop {
            match create() {
                Ok(pipe) => return Ok(pipe),
                Err(error)
                    if win::is_transient_pipe_error(&error)
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(PIPE_RETRY_DELAY).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn serve(
        mut pipe: NamedPipeServer,
        directory: PathBuf,
        accounts: Vec<String>,
    ) -> Result<()> {
        let questions = Arc::new(Semaphore::new(MAX_QUESTIONS));
        let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
        loop {
            let slot = Arc::clone(&clients).acquire_owned().await?;
            pipe.connect().await.context("accept a caller")?;
            let connected = std::mem::replace(&mut pipe, win::create_pipe(&accounts, false)?);
            let directory = directory.clone();
            let accounts = accounts.clone();
            let questions = Arc::clone(&questions);
            tokio::spawn(async move {
                let _slot = slot;
                if handle(connected, &directory, &accounts, &questions)
                    .await
                    .is_err()
                {
                    log(&directory, "caller disconnected or invalid request");
                }
            });
        }
    }

    fn prepare(bytes: &[u8], caller: &approval::Caller) -> Result<oshioki_protocol::RequestV1> {
        let mut argv = serde_json::from_slice::<ElevationRequest>(bytes)
            .context("malformed request")?
            .argv;
        if argv.iter().any(|arg| arg.contains('\0')) {
            bail!("invalid command argument");
        }
        refuse_encoded(&argv)?;
        let root = std::env::var("SystemRoot")?;
        let search = system_path(&root, &std::env::var("ProgramFiles")?);
        let cwd = format!(r"{root}\System32");
        let program =
            resolve_program(argv.first().context("no program given")?, &search, |path| {
                std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
            })?;
        argv[0] = program;
        // Do not seal every machine secret into the request. Only pass the
        // variables shown on the Mac, with a fixed search path and working folder.
        let mut env: Vec<_> = [
            "SystemRoot",
            "SystemDrive",
            "WINDIR",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "COMPUTERNAME",
            "OS",
            "PROCESSOR_ARCHITECTURE",
        ]
        .into_iter()
        .filter_map(|name| Some((name.to_owned(), std::env::var(name).ok()?)))
        .collect();
        env.push(("PATH".into(), search));
        env.push(("ComSpec".into(), format!(r"{cwd}\cmd.exe")));
        let host = std::env::var("COMPUTERNAME")?.to_ascii_lowercase();
        if !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            bail!("computer name cannot be used as an approval subject");
        }
        approval::build_request(
            &host,
            caller,
            argv,
            cwd,
            Some("Windows SYSTEM".into()),
            &env,
            approval::now(),
        )
    }

    async fn send(writer: &mut (impl AsyncWrite + Unpin), frame: Frame) -> Result<()> {
        timeout(PIPE_TIMEOUT, write_frame(writer, frame))
            .await
            .context("the caller stopped reading")??;
        Ok(())
    }

    async fn handle(
        mut pipe: NamedPipeServer,
        directory: &Path,
        accounts: &[String],
        questions: &Semaphore,
    ) -> Result<()> {
        let first = timeout(PIPE_TIMEOUT, read_frame(&mut pipe))
            .await
            .context("the caller sent nothing")??;
        let Frame::Request(bytes) = first else {
            bail!("expected a request");
        };
        let Ok(caller) = win::caller(&pipe, accounts) else {
            return send(
                &mut pipe,
                Frame::Refused("account not authorized; check Windows setup".into()),
            )
            .await;
        };
        let (mut reader, mut writer) = tokio::io::split(pipe);
        // osudo sends exactly one frame. Any more data or EOF cancels the
        // whole operation, even during approval, output or a blocked write.
        tokio::select! {
            biased;
            _ = reader.read_u8() => bail!("the caller left"),
            result = answer(&mut writer, directory, &bytes, &caller, questions) => result,
        }
    }

    async fn answer(
        writer: &mut (impl AsyncWrite + Unpin),
        directory: &Path,
        bytes: &[u8],
        caller: &approval::Caller,
        questions: &Semaphore,
    ) -> Result<()> {
        let approved = {
            let (status, mut statuses) = mpsc::unbounded_channel();
            let ask = async {
                // A dismissed Mac sheet sends no signature. Never put unrelated
                // callers behind that request for its entire lifetime.
                let _slot = questions
                    .try_acquire()
                    .context("too many pending approvals; retry shortly")?;
                let mut request = prepare(bytes, caller)?;
                let transport = connect(directory).await?;
                // Do not spend the approval window on connecting to the broker.
                let issued = approval::now();
                request.expires_at = issued.saturating_add(request.expires_at - request.issued_at);
                request.issued_at = issued;
                let report = status.clone();
                let approval = approval::obtain(
                    directory,
                    &transport,
                    &request,
                    Arc::new(move |text| {
                        let _ = report.send(text);
                    }),
                )
                .await?;
                Ok::<_, anyhow::Error>((request, approval))
            };
            tokio::pin!(ask);
            loop {
                tokio::select! {
                    biased;
                    Some(text) = statuses.recv() => send(writer, Frame::Status(text)).await?,
                    result = &mut ask => {
                        // A terminal error can queue its last diagnostic in
                        // this very poll (for example, no Mac receipt).
                        while let Ok(text) = statuses.try_recv() {
                            send(writer, Frame::Status(text)).await?;
                        }
                        break result;
                    },
                }
            }
        };
        let (request, approval) = match approved {
            Ok(value) => value,
            Err(error) => {
                log(directory, "request refused");
                return send(writer, Frame::Refused(error.to_string())).await;
            }
        };
        send(writer, Frame::Started).await?;
        let guard = match approval.recheck(directory) {
            Ok(guard) => guard,
            Err(error) => return send(writer, Frame::Refused(error.to_string())).await,
        };
        let result = execute(&request, writer, guard).await;
        match result {
            Ok(code) => {
                log(
                    directory,
                    &format!("finished request={} exit={code}", request.request_id),
                );
                send(writer, Frame::Exit(code)).await
            }
            Err(_) => {
                send(
                    writer,
                    Frame::Refused("command could not run to completion".into()),
                )
                .await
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
        request: &oshioki_protocol::RequestV1,
        writer: &mut (impl AsyncWrite + Unpin),
        guard: std::fs::File,
    ) -> Result<i32> {
        let (mut child, job) = win::start_in_job(
            tokio::process::Command::new(&request.command)
                .args(&request.argv[1..])
                .current_dir(&request.cwd)
                .env_clear()
                .envs(request.env.iter().map(|entry| (&entry.name, &entry.value)))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )?;
        drop(guard);
        let (frames, mut output) = mpsc::channel(16);
        let stdout = child.stdout.take().context("missing stdout")?;
        let stderr = child.stderr.take().context("missing stderr")?;
        tokio::spawn(pump(stdout, frames.clone(), Frame::Stdout));
        tokio::spawn(pump(stderr, frames, Frame::Stderr));
        let drain = async {
            while let Some(frame) = output.recv().await {
                send(writer, frame).await?;
            }
            Ok::<(), anyhow::Error>(())
        };
        let wait = async {
            let status = child.wait().await?;
            drop(job);
            Ok::<_, anyhow::Error>(status.code().unwrap_or(1))
        };
        let (code, ()) = tokio::try_join!(wait, drain)?;
        Ok(code)
    }
}
