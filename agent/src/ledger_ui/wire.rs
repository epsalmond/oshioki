//! The local, versioned Ledger protocol. Reads and writes have separate bounds
//! for commands and views. Decode errors deliberately omit the frame.
use std::{
    io::{self, Write},
    time::Duration,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zeroize::Zeroizing;

use crate::{ledger_terminal::Request, ledger_view::Refusal};

use super::snapshot::Snapshot;

pub const COMMAND_LIMIT: usize = 512;
pub const VIEW_LIMIT: usize = 8 * 1024 * 1024;
pub const VERSION: u8 = 1;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum Command {
    FocusReporting(u8),
    Active,
    Request(Request),
}

#[derive(Serialize, Deserialize)]
pub enum Screen {
    Locked,
    Unlocking(u64),
    Waiting,
    Handoff,
    Refused(Refusal, Option<u64>),
    Unreadable(Option<u64>),
    Unlocked(u64, Box<Snapshot>),
}

struct Frame {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl Write for Frame {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.limit - self.bytes.len() {
            return Err(invalid());
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Ledger message")
}

pub fn encode(value: &impl Serialize, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut frame = Frame {
        bytes: Zeroizing::new(vec![0; 4]),
        limit: limit + 4,
    };
    serde_json::to_writer(&mut frame, value).map_err(|_| invalid())?;
    let length = u32::try_from(frame.bytes.len() - 4).map_err(|_| invalid())?;
    frame.bytes[..4].copy_from_slice(&length.to_be_bytes());
    Ok(frame.bytes)
}

fn buffer(length: u32, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let length = length as usize;
    if length == 0 || length > limit {
        return Err(invalid());
    }
    Ok(Zeroizing::new(vec![0; length]))
}

pub fn receive(stream: &mut impl io::Read, limit: usize) -> io::Result<Screen> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let mut body = buffer(u32::from_be_bytes(header), limit)?;
    stream.read_exact(&mut body)?;
    decode(&body)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

pub async fn read_command(reader: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Command> {
    let first = reader.read_u8().await?;
    tokio::time::timeout(Duration::from_secs(1), async {
        let mut header = [first, 0, 0, 0];
        reader.read_exact(&mut header[1..]).await?;
        let mut body = buffer(u32::from_be_bytes(header), COMMAND_LIMIT)?;
        reader.read_exact(&mut body).await?;
        decode(&body)
    })
    .await?
}

pub async fn write_screen(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    screen: &Screen,
) -> io::Result<()> {
    writer.write_all(&encode(screen, VIEW_LIMIT)?).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_lengths_are_rejected_before_the_body_is_read() {
        for size in [0, u32::MAX] {
            let error = receive(&mut size.to_be_bytes().as_slice(), VIEW_LIMIT)
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn commands_are_independently_bounded() {
        let size = u32::try_from(COMMAND_LIMIT + 1).unwrap().to_be_bytes();
        let error = read_command(&mut size.as_slice()).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_viewer_that_stops_reading_cannot_hold_an_approval() {
        use crate::ledger_gate::{ApprovalReady, Gate};
        use std::{sync::Arc, time::Duration};
        let (mut writer, _unread) = tokio::io::duplex(1);
        let gate = Arc::new(Gate::default());
        let _viewer = gate.connect().unwrap();
        let write = tokio::spawn(async move { write_screen(&mut writer, &Screen::Locked).await });
        tokio::task::yield_now().await;
        assert!(!write.is_finished(), "the viewer is not reading its frame");
        let approval = gate.register();
        let expiry = time::OffsetDateTime::now_utc().unix_timestamp() + 30;
        let ready = tokio::time::timeout(Duration::from_millis(100), approval.ready(expiry)).await;
        assert_eq!(ready.unwrap(), ApprovalReady::Prompt);
        assert!(!write.is_finished());
        write.abort();
    }

    #[test]
    fn serialization_cannot_exceed_the_frame_limit() {
        assert!(encode(&Screen::Locked, 3).is_err());
        assert!(encode(&Command::FocusReporting(VERSION), COMMAND_LIMIT).is_ok());
    }
}
