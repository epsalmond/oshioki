//! Run one noninteractive command as SYSTEM after Touch ID.

#[cfg(not(windows))]
fn main() {
    eprintln!("osudo only runs on Windows");
    std::process::exit(1);
}

#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let code = match run().await {
        Ok(code) => code,
        Err(error) => {
            eprintln!(
                "osudo: {}",
                oshioki_protocol::escape_for_terminal(&format!("{error:#}"))
            );
            1
        }
    };
    std::process::exit(code);
}

#[cfg(windows)]
async fn run() -> anyhow::Result<i32> {
    use anyhow::{Context as _, Result, bail};
    use oshioki_protocol::escape_for_terminal;
    use oshioki_windows::{
        frame::{ElevationRequest, Frame, read_frame, write_frame},
        win,
    };
    use std::io::Write as _;

    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| anyhow::anyhow!("arguments must be valid Unicode"))
        })
        .collect::<Result<_>>()?;
    match argv.first().map(String::as_str) {
        None | Some("-h" | "--help") => {
            println!(
                "Usage: osudo <command> [arguments...] | --version | --check-update\nRuns as SYSTEM in System32 without stdin. Review the command on the Mac. Ctrl+C cancels."
            );
            return Ok(i32::from(argv.is_empty()));
        }
        Some("--check-update") if argv.len() == 1 => {
            oshioki_transport::releases::check().await?;
            return Ok(0);
        }
        Some("--version" | "-V") => {
            println!("osudo {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        _ => {}
    }
    let mut pipe = win::connect().context("cannot reach the Oshioki elevation service")?;
    let bytes = serde_json::to_vec(&ElevationRequest { argv })?;
    write_frame(&mut pipe, Frame::Request(bytes)).await?;
    let mut started = false;
    loop {
        match read_frame(&mut pipe)
            .await
            .context("the service disconnected")?
        {
            Frame::Status(text) if !started => eprintln!("osudo: {}", escape_for_terminal(&text)),
            Frame::Started if !started => started = true,
            Frame::Stdout(bytes) if started => {
                let mut out = std::io::stdout().lock();
                out.write_all(&bytes)?;
                out.flush()?;
            }
            Frame::Stderr(bytes) if started => std::io::stderr().lock().write_all(&bytes)?,
            Frame::Exit(code) if started => return Ok(code),
            Frame::Refused(reason) => bail!("{reason}"),
            _ => bail!("unexpected message from the service"),
        }
    }
}
