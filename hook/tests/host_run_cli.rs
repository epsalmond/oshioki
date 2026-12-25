#![cfg(target_os = "linux")]

#[test]
fn unavailable_broker_has_a_distinct_exit_code() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_oshioki"))
        .args(["run", "--", "/usr/bin/true"])
        .env("OSHIOKI_RUN_SOCKET", "/dev/null/unavailable.sock")
        .output()
        .expect("start the client");
    assert_eq!(output.status.code(), Some(122));
}
