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
    assert_eq!(prepared.interpreter.as_deref(), Some("/bin/sh"));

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
#[ignore = "requires root and a dedicated Linux CI runner with PID namespaces"]
async fn real_worker_pins_script_and_reaps_the_pid_namespace() {
    let helper = PathBuf::from(std::env::var_os("OSHIOKI_TEST_BINARY").unwrap());
    assert!(geteuid().is_root());
    let target = User::from_name("nobody").unwrap().unwrap();
    let directory = TestDirectory::new();
    let cwd = directory.0.join("cwd");
    fs::create_dir(&cwd).unwrap();
    let script = cwd.join("run-me");
    let argv = vec!["./run-me".into(), "exact argument".into()];
    fs::write(&script, "#!/bin/sh\nprintf '%s' \"$1\"; exit 19\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let prepared = Prepared::open(cwd.to_str().unwrap(), "./run-me").unwrap();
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
        "#!/bin/sh\n/usr/bin/setsid /bin/sh -c 'printf detached; exec /usr/bin/sleep 60' & wait\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let prepared = Prepared::open(cwd.to_str().unwrap(), "./run-me").unwrap();
    let mut launch = Launch::start_with(&helper, &prepared, &target, &argv).unwrap();
    let (mut client, stream) = UnixStream::pair().unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let mut output = Capture::default();
    let mut errors = Capture::default();
    let (disposition, ()) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            monitor_child(
                &mut reader,
                &mut writer,
                &mut launch.child,
                &mut output,
                &mut errors
            ),
            async {
                let chunk: Output = read_frame(&mut client, RESPONSE_BYTES).await.unwrap();
                assert!(matches!(chunk, Output::Chunk { stderr: false, .. }));
                drop(client);
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(disposition, Disposition::Cancelled);
    assert_eq!(output.bytes, b"detached");
    assert!(launch.child.try_wait().unwrap().is_some());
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
