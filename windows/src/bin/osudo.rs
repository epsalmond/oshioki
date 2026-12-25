//! `osudo <command> [args...]`: run one command as SYSTEM after Touch ID.

#[cfg(not(windows))]
fn main() {
    eprintln!("osudo only runs on Windows");
    std::process::exit(1);
}

#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let code = match client::run().await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("osudo: {error:#}");
            1
        }
    };
    // Not a normal return: a thread may still be blocked reading stdin.
    std::process::exit(code);
}

#[cfg(windows)]
mod client {
    use std::io::Write as _;

    use anyhow::{Context as _, Result, bail};
    use oshioki_windows::{
        frame::{CHUNK_BYTES, ElevationRequest, Frame, read_frame, write_frame},
        win,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWrite};

    async fn pump_stdin(mut pipe: impl AsyncWrite + Unpin) {
        let mut stdin = tokio::io::stdin();
        let mut buffer = vec![0; CHUNK_BYTES];
        loop {
            match stdin.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let chunk = Frame::Stdin(buffer[..count].to_vec());
                    if write_frame(&mut pipe, chunk).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = write_frame(&mut pipe, Frame::StdinEnd).await;
        // Keep the write half open: dropping it does not close the pipe, but
        // the task's end must not look like a disconnect either.
        std::future::pending::<()>().await;
    }

    pub async fn run() -> Result<i32> {
        let argv: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|argument| {
                argument
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("arguments must be valid Unicode"))
            })
            .collect::<Result<_>>()?;
        if argv.is_empty() || matches!(argv[0].as_str(), "-h" | "--help") {
            bail!("usage: osudo <command> [args...]");
        }
        let request = ElevationRequest {
            argv,
            cwd: std::env::current_dir()?
                .into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("the current directory is not valid Unicode"))?,
            session: std::env::var("OSHIOKI_SESSION").ok(),
        };
        let pipe = win::connect().context("cannot reach the Oshioki elevation service")?;
        let (mut reader, mut writer) = tokio::io::split(pipe);
        write_frame(&mut writer, Frame::Request(serde_json::to_vec(&request)?)).await?;
        let mut writer = Some(writer);
        loop {
            match read_frame(&mut reader)
                .await
                .context("the service disconnected")?
            {
                Frame::Status(text) => eprintln!("osudo: {text}"),
                Frame::Started => {
                    if let Some(writer) = writer.take() {
                        tokio::spawn(pump_stdin(writer));
                    }
                }
                Frame::Stdout(bytes) => {
                    let mut stdout = std::io::stdout().lock();
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                }
                Frame::Stderr(bytes) => std::io::stderr().lock().write_all(&bytes)?,
                Frame::Exit(code) => return Ok(code),
                Frame::Refused(reason) => bail!("{reason}"),
                Frame::Request(_) | Frame::Stdin(_) | Frame::StdinEnd => {
                    bail!("unexpected message from the service")
                }
            }
        }
    }
}
