//! Small read-only HTTPS requests. Keep response status for device lookups.
use anyhow::{Context as _, Result, ensure};
use oshioki_protocol::DevicePublicRecordV1;
use std::{path::PathBuf, process::Stdio};
use tokio::io::AsyncReadExt as _;

const MAX_BODY: u64 = 1_048_576;

async fn response(url: &str) -> Result<Vec<u8>> {
    #[cfg(windows)]
    let curl = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot is unset")?)
        .join(r"System32\curl.exe");
    #[cfg(not(windows))]
    let curl = PathBuf::from("/usr/bin/curl");
    let mut child = tokio::process::Command::new(curl)
        .args([
            "-q",
            "--proto",
            "=https",
            "--globoff",
            "--silent",
            "--max-time",
            "10",
            "--max-filesize",
            &MAX_BODY.to_string(),
            "--write-out",
            "\n%{http_code}",
            "--url",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("could not start system curl")?;
    // Bound chunked responses too, even on curl versions which only check
    // Content-Length. The footer consists of a newline and three digits.
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .context("missing HTTPS response")?
        .take(MAX_BODY + 5)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(
        bytes.len() as u64 <= MAX_BODY + 4,
        "HTTPS response too large"
    );
    ensure!(child.wait().await?.success(), "HTTPS request failed");
    Ok(bytes)
}

/// Read one 200 response without following redirects or processing curlrc.
pub async fn get(url: &str) -> Result<Vec<u8>> {
    let mut bytes = response(url).await?;
    ensure!(bytes.ends_with(b"\n200"), "expected an HTTP 200 response");
    bytes.truncate(bytes.len() - 4);
    Ok(bytes)
}

pub async fn device_active(url: &str, fingerprint: &str) -> Option<bool> {
    device_lookup_status(&response(url).await.ok()?, fingerprint)
}

/// A proxy error page cannot stand in for the server's own negative reply.
/// Accept only the configured server's explicit response for this device.
pub fn device_lookup_status(output: &[u8], fingerprint: &str) -> Option<bool> {
    let mut parts = output.rsplitn(2, |byte| *byte == b'\n');
    let status = parts.next()?;
    let body = parts.next()?;
    match status {
        b"200" => {
            let device: DevicePublicRecordV1 = serde_json::from_slice(body).ok()?;
            device.validate().ok()?;
            (device.active && device.fingerprint == fingerprint).then_some(true)
        }
        b"404" => {
            let error: serde_json::Value = serde_json::from_slice(body).ok()?;
            (error == serde_json::json!({"error": "request rejected"})).then_some(false)
        }
        _ => None,
    }
}
