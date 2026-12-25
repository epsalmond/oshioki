use super::*;
use nix::unistd::{Uid, getuid};
use std::{os::unix::fs::symlink, process::Stdio};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("oshioki-run-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn principal() -> Principal {
    Principal {
        sandbox: "test-sandbox".into(),
        uid: 1001,
        gid: 1001,
    }
}

pub(crate) fn fixture_request() -> RequestV1 {
    let target = User::from_uid(getuid()).unwrap().unwrap();
    let prepared = Prepared::open("/", "/usr/bin/true").unwrap();
    request_for(
        &principal(),
        &target,
        42,
        "/",
        vec!["/usr/bin/true".into(), String::new(), "two words".into()],
        &prepared,
    )
    .unwrap()
}

#[test]
fn a_swapped_script_runs_the_snapshotted_bytes() {
    let directory = TestDirectory::new();
    let script = directory.0.join("run-me");
    fs::write(&script, "#!/bin/sh\nprintf 'approved'\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let prepared = Prepared::open(directory.0.to_str().unwrap(), "./run-me").unwrap();
    assert_eq!(prepared.snapshot.interpreter.as_deref(), Some("/bin/sh"));

    fs::rename(&script, directory.0.join("moved")).unwrap();
    fs::write(
        directory.0.join("moved"),
        "#!/bin/sh\nprintf 'overwritten'\n",
    )
    .unwrap();
    fs::write(&script, "#!/bin/sh\nprintf 'replacement'\n").unwrap();
    let output = std::process::Command::new("/usr/bin/dash")
        .arg(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            prepared.program.as_raw_fd()
        ))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"approved");
}

#[test]
fn a_swapped_directory_no_longer_matches_the_approved_descriptor() {
    let directory = TestDirectory::new();
    let path = directory.0.join("cwd");
    fs::create_dir(&path).unwrap();
    let initial = Prepared::open(path.to_str().unwrap(), "/usr/bin/true").unwrap();
    let moved = directory.0.join("moved");
    fs::rename(&path, &moved).unwrap();
    fs::create_dir(&path).unwrap();
    let swapped = Prepared::open(path.to_str().unwrap(), "/usr/bin/true").unwrap();
    assert!(!same_file(&initial.directory, &swapped.directory).unwrap());
    assert!(same_file(&initial.directory, &File::open(&moved).unwrap()).unwrap());

    fs::remove_dir(&path).unwrap();
    symlink(&moved, &path).unwrap();
    assert!(Prepared::open(path.to_str().unwrap(), "/usr/bin/true").is_err());
}

#[test]
fn a_second_caller_cannot_read_a_known_result_id() {
    let directory = TestDirectory::new();
    let store = Store::lock(directory.0.clone()).unwrap();
    let request = fixture_request();
    let id = Uuid::parse_str(&request.request_id).unwrap();
    let owner = principal();
    let mut stdout = Capture::default();
    stdout.record(&vec![b'x'; store::RETAINED_BYTES + 1]);
    store
        .put(&ResultRecord {
            owner: owner.clone(),
            request,
            approved: true,
            started_at: Some(super::super::now()),
            finished_at: super::super::now(),
            disposition: Disposition::Exited,
            exit_code: 19,
            stdout,
            stderr: Capture::default(),
        })
        .unwrap();
    let recovered = store.get(id, &owner).unwrap();
    assert_eq!(recovered.exit_code, 19);
    assert_eq!(recovered.stdout.bytes.len(), store::RETAINED_BYTES);
    assert!(recovered.stdout.truncated);
    let other = Principal { uid: 1002, ..owner };
    assert!(store.get(id, &other).is_err());
}

#[tokio::test]
async fn denial_and_expiry_have_distinct_outcomes() {
    let (_client, stream) = UnixStream::pair().unwrap();
    let (mut reader, _writer) = stream.into_split();
    let mut request = fixture_request();
    assert_eq!(
        wait_for_approval(
            &mut reader,
            &request,
            std::future::ready(Err(super::super::CommandDenied.into()))
        )
        .await,
        Some(Disposition::Denied)
    );
    assert_eq!(
        wait_for_approval(
            &mut reader,
            &request,
            std::future::ready(Err(super::super::approval_unavailable("test transport")))
        )
        .await,
        Some(Disposition::Unavailable)
    );
    request.expires_at = super::super::now() - 1;
    assert_eq!(
        wait_for_approval(&mut reader, &request, std::future::pending()).await,
        Some(Disposition::Expired)
    );
}

#[tokio::test]
async fn losing_the_client_abandons_even_a_ready_approval() {
    let (client, stream) = UnixStream::pair().unwrap();
    let (mut reader, _writer) = stream.into_split();
    drop(client);
    assert_eq!(
        wait_for_approval(&mut reader, &fixture_request(), std::future::ready(Ok(()))).await,
        Some(Disposition::Cancelled)
    );
}

#[tokio::test]
async fn losing_the_client_stops_and_reaps_the_running_job() {
    let (mut client, stream) = UnixStream::pair().unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let mut child = tokio::process::Command::new("/usr/bin/dash")
        .args(["-c", "printf started; read -r unused; exit 0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut saved_stdout = Capture::default();
    let mut saved_stderr = Capture::default();
    let disconnect = async {
        let response: Output = read_frame(&mut client, RESPONSE_BYTES).await.unwrap();
        assert!(matches!(response, Output::Chunk { stderr: false, .. }));
        drop(client);
    };
    let (status, ()) = tokio::join!(
        monitor_child(
            &mut reader,
            &mut writer,
            &mut child,
            &mut saved_stdout,
            &mut saved_stderr
        ),
        disconnect,
    );
    assert_eq!(status, Disposition::Cancelled);
    assert_eq!(saved_stdout.bytes, b"started");
    assert!(child.try_wait().unwrap().is_some());
}

#[tokio::test]
async fn a_disconnected_client_can_recover_output_queued_before_teardown() {
    let (client, stream) = UnixStream::pair().unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let mut child = tokio::process::Command::new("/usr/bin/dash")
        .args(["-c", "printf queued; printf ready >&2; read -r unused"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut checkpoint = [0; 5];
    child
        .stderr
        .as_mut()
        .unwrap()
        .read_exact(&mut checkpoint)
        .await
        .unwrap();
    assert_eq!(&checkpoint, b"ready");
    drop(client);
    reader.readable().await.unwrap();

    let mut out = Capture::default();
    let mut err = Capture::default();
    let result = monitor_child(&mut reader, &mut writer, &mut child, &mut out, &mut err).await;
    assert_eq!(result, Disposition::Cancelled);
    assert_eq!(out.bytes, b"queued");
    assert!(!out.truncated);
}

#[test]
fn argv_control_bytes_and_non_executable_files_fail_closed() {
    assert!(checked_text("line\nbreak").is_err());
    assert!(checked_text("\x1b[0m").is_err());
    assert!(Prepared::open("/", "/dev/null").is_err());
    assert!(Prepared::open("/", "/etc/passwd").is_err());
    let target = User::from_uid(Uid::current()).unwrap().unwrap();
    assert_eq!(fixture_request().runas_uid, target.uid.as_raw());
}

#[tokio::test]
async fn peer_authentication_rejects_mismatched_credentials_and_namespaces() {
    let (_peer, stream) = UnixStream::pair().unwrap();
    let credentials = stream.peer_cred().unwrap();
    let mut sandbox = Sandbox {
        principal: Principal {
            sandbox: "test-sandbox".into(),
            uid: credentials.uid(),
            gid: credentials.gid(),
        },
        mount: File::open("/proc/self/ns/mnt").unwrap(),
        pid: File::open("/proc/self/ns/pid").unwrap(),
    };
    assert_eq!(
        sandbox.authenticate(&stream).unwrap(),
        credentials.pid().unwrap()
    );
    sandbox.principal.uid ^= 1;
    assert!(sandbox.authenticate(&stream).is_err());
    sandbox.principal.uid ^= 1;
    sandbox.principal.gid ^= 1;
    assert!(sandbox.authenticate(&stream).is_err());
    sandbox.principal.gid ^= 1;
    sandbox.mount = File::open("/proc/self/ns/pid").unwrap();
    assert!(sandbox.authenticate(&stream).is_err());
    sandbox.mount = File::open("/proc/self/ns/mnt").unwrap();
    sandbox.pid = File::open("/proc/self/ns/mnt").unwrap();
    assert!(sandbox.authenticate(&stream).is_err());
}

#[tokio::test]
#[ignore = "requires root and a dedicated Linux CI runner with PID namespaces"]
async fn real_worker_pins_script_and_reaps_the_pid_namespace() {
    let helper = PathBuf::from(std::env::var_os("OSHIOKI_TEST_BINARY").unwrap());
    assert!(geteuid().is_root());
    let target = User::from_name("nobody").unwrap().unwrap();
    let directory = TestDirectory::new();
    fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert_target_cannot_snapshot_private_files(&helper, &target, &directory.0).await;
    let cwd = directory.0.join("cwd");
    fs::create_dir(&cwd).unwrap();
    let script = cwd.join("run-me");
    let argv = vec!["./run-me".into(), "exact argument".into()];
    fs::write(&script, "#!/bin/sh\nprintf '%s' \"$1\"; exit 19\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let prepared = worker::snapshot_as(&helper, &target, cwd.to_str().unwrap(), "./run-me")
        .await
        .unwrap();
    fs::write(&script, "#!/bin/sh\nprintf replacement\n").unwrap();

    let mut launch = Launch::start_with(&helper, &prepared, &target, &argv).unwrap();
    let (stdout, stderr) = worker_output(&mut launch).await;
    assert_eq!(
        stdout,
        b"exact argument",
        "{}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(launch.exit_code().unwrap(), 19);

    fs::rename(&cwd, directory.0.join("old")).unwrap();
    fs::create_dir(&cwd).unwrap();
    let mut launch = Launch::start_with(&helper, &prepared, &target, &argv).unwrap();
    let (stdout, stderr) = worker_output(&mut launch).await;
    assert!(stdout.is_empty());
    assert!(String::from_utf8_lossy(&stderr).contains("working directory changed"));
    assert!(launch.exit_code().is_err());

    fs::write(
        &script,
        r#"#!/bin/sh
/usr/bin/setsid /bin/sh -c '
    while IFS= read -r line; do
        case "$line" in
            NSpid:*) set -- $line; printf "detached %s\n" "$2"; break;;
        esac
    done < /proc/self/status
    exec /usr/bin/sleep 60
' & wait
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let prepared = worker::snapshot_as(&helper, &target, cwd.to_str().unwrap(), "./run-me")
        .await
        .unwrap();
    let mut launch = Launch::start_with(&helper, &prepared, &target, &argv).unwrap();
    let (mut client, stream) = UnixStream::pair().unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let mut output = Capture::default();
    let mut errors = Capture::default();
    let (disposition, detached) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            monitor_child(
                &mut reader,
                &mut writer,
                &mut launch.child,
                &mut output,
                &mut errors
            ),
            async {
                let mut line = Vec::new();
                while !line.ends_with(b"\n") {
                    let chunk: Output = read_frame(&mut client, RESPONSE_BYTES).await.unwrap();
                    let Output::Chunk {
                        stderr: false,
                        base64,
                    } = chunk
                    else {
                        panic!("expected detached process PID on stdout");
                    };
                    line.extend(STANDARD.decode(base64).unwrap());
                }
                let pid = std::str::from_utf8(&line)
                    .unwrap()
                    .strip_prefix("detached ")
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap();
                let detached = PathBuf::from(format!("/proc/{pid}"));
                assert!(detached.exists());
                drop(client);
                detached
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(disposition, Disposition::Cancelled);
    assert!(output.bytes.starts_with(b"detached "));
    assert!(
        !detached.exists(),
        "detached process outlived its PID namespace"
    );
    assert!(launch.child.try_wait().unwrap().is_some());
}

async fn assert_target_cannot_snapshot_private_files(helper: &Path, target: &User, root: &Path) {
    let private = root.join("private");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let inaccessible = private.join("program");
    fs::copy("/usr/bin/true", &inaccessible).unwrap();
    assert!(
        worker::snapshot_as(helper, target, "/", inaccessible.to_str().unwrap())
            .await
            .is_err()
    );
    assert!(
        worker::snapshot_as(helper, target, private.to_str().unwrap(), "/usr/bin/true")
            .await
            .is_err()
    );
}

async fn worker_output(launch: &mut Launch) -> (Vec<u8>, Vec<u8>) {
    let _liveness = launch.child.stdin.take();
    let mut stdout = launch.child.stdout.take().unwrap();
    let mut stderr = launch.child.stderr.take().unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err),
            launch.child.wait(),
        )
    })
    .await
    .unwrap()
    .unwrap();
    (out, err)
}
