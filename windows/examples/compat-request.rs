//! The Windows half of scripts/test-compat-upgrade. Exchange a public record,
//! a sealed request and a verdict over stdio. Never connect or run a command.
use anyhow::{Result, ensure};
use oshioki_protocol::{DecisionV1, DevicePublicRecordV1, RequestEnvelopeV1, VERSION_V1, seal_v1};
use oshioki_windows::approval::{Caller, Verdict, build_request, judge};
use std::io::{self, Write as _};

fn main() -> Result<()> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let record: DevicePublicRecordV1 = serde_json::from_str(&line)?;
    record.validate()?;
    let request = build_request(
        "windows-host",
        &Caller {
            user: r"WIN11\agent".into(),
            rid: 1001,
        },
        vec![r"C:\Windows\System32\whoami.exe".into(), "/user".into()],
        r"C:\Windows\System32".into(),
        Some("Windows SYSTEM".into()),
        &[("PATH".into(), r"C:\Windows\System32".into())],
        1_000,
    )?;
    let raw = request.raw_json()?;
    let envelope = RequestEnvelopeV1 {
        version: VERSION_V1,
        request_id: request.request_id.clone(),
        host: request.host.clone(),
        user: request.user.clone(),
        issued_at: request.issued_at,
        expires_at: request.expires_at,
        sealed: vec![seal_v1(&raw, &record)?],
    };
    println!("{}", serde_json::to_string(&envelope)?);
    io::stdout().flush()?;
    line.clear();
    io::stdin().read_line(&mut line)?;
    let decision: DecisionV1 = serde_json::from_str(&line)?;
    ensure!(
        judge(&decision, &request, &raw, std::slice::from_ref(&record))
            == Verdict::Approved(record)
    );
    Ok(())
}
