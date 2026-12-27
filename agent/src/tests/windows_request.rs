//! The installed requester and the native agent can be on different releases.
//! The helper uses its own release's request builder, sealing code and judge.
use super::*;
use std::{
    io::{BufRead as _, BufReader},
    process::{Command, Stdio},
};

#[test]
fn prototype_request_still_opens_and_approves() {
    let identity = enclave_labelled_identity();
    let device = identity.device_record("mac");
    let raw = include_bytes!("../../../tests/compat/goldens/windows-request-v1.json");
    let envelope = RequestEnvelopeV1 {
        version: VERSION_V1,
        request_id: "req-1".into(),
        host: "windows-host".into(),
        user: r"WIN11\agent".into(),
        issued_at: 1_000,
        expires_at: 1_090,
        sealed: vec![seal_v1(raw, &device).unwrap()],
    };
    let opened = identity.open_request_at(&envelope, 1_001).unwrap().unwrap();
    assert_eq!(opened.request.execution, None);
    assert_eq!(opened.request.command, r"C:\Windows\System32\whoami.exe");
    assert_eq!(opened.request.runas_uid, 0);
    let DecisionV1::ApproveNative(approval) = identity.approve(&opened, "whoami").unwrap() else {
        panic!("expected a native approval");
    };
    verify_native_approval_v1(&approval, raw, &device).unwrap();
}

#[test]
#[ignore = "scripts/test-compat-upgrade supplies the previous release's requester"]
fn previous_windows_accepts_current_agent() -> Result<()> {
    let identity = enclave_labelled_identity();
    let mut peer = Command::new(std::env::var_os("OSHIOKI_COMPAT_WINDOWS").unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = peer.stdin.take().unwrap();
    writeln!(
        input,
        "{}",
        serde_json::to_string(&identity.device_record("mac"))?
    )?;
    let mut line = String::new();
    BufReader::new(peer.stdout.take().unwrap()).read_line(&mut line)?;
    let envelope: RequestEnvelopeV1 = serde_json::from_str(&line)?;
    let opened = identity.open_request_at(&envelope, 1_001)?.unwrap();
    assert_eq!(
        opened.request.argv,
        [r"C:\Windows\System32\whoami.exe", "/user"]
    );
    assert_eq!(opened.request.user, r"WIN11\agent");
    assert_eq!(opened.request.runas_uid, 0);
    let decision = identity.approve(&opened, "whoami")?;
    writeln!(input, "{}", serde_json::to_string(&decision)?)?;
    drop(input);
    assert!(peer.wait()?.success());
    Ok(())
}
