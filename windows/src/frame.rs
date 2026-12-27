//! Length-prefixed frames between `osudo` and the service.

use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Largest frame either side accepts. The caller is untrusted, so the length
/// is checked before anything is allocated.
pub const MAX_FRAME_BYTES: usize = 128 * 1024;
/// Largest chunk of command input or output carried in one frame.
pub const CHUNK_BYTES: usize = 32 * 1024;

/// What the caller wants run. Its identity is deliberately absent: the
/// service reads that from the pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationRequest {
    pub argv: Vec<String>,
    pub cwd: String,
    /// Display label only (`OSHIOKI_SESSION`).
    #[serde(default)]
    pub session: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Request(Vec<u8>),
    Stdin(Vec<u8>),
    StdinEnd,
    Status(String),
    Started,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
    Refused(String),
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Frame {
    fn into_parts(self) -> (u8, Vec<u8>) {
        match self {
            Self::Request(bytes) => (1, bytes),
            Self::Stdin(bytes) => (2, bytes),
            Self::StdinEnd => (3, Vec::new()),
            Self::Status(text) => (16, text.into_bytes()),
            Self::Started => (17, Vec::new()),
            Self::Stdout(bytes) => (18, bytes),
            Self::Stderr(bytes) => (19, bytes),
            Self::Exit(code) => (20, code.to_be_bytes().to_vec()),
            Self::Refused(text) => (21, text.into_bytes()),
        }
    }

    fn from_parts(kind: u8, bytes: Vec<u8>) -> io::Result<Self> {
        let text = |bytes| String::from_utf8(bytes).map_err(|_| invalid("frame text is not UTF-8"));
        Ok(match kind {
            1 => Self::Request(bytes),
            2 => Self::Stdin(bytes),
            3 => Self::StdinEnd,
            16 => Self::Status(text(bytes)?),
            17 => Self::Started,
            18 => Self::Stdout(bytes),
            19 => Self::Stderr(bytes),
            20 => Self::Exit(i32::from_be_bytes(
                bytes
                    .try_into()
                    .map_err(|_| invalid("exit frame is not four bytes"))?,
            )),
            21 => Self::Refused(text(bytes)?),
            _ => return Err(invalid("unknown frame kind")),
        })
    }
}

pub async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), frame: Frame) -> io::Result<()> {
    let (kind, bytes) = frame.into_parts();
    let length = u32::try_from(bytes.len())
        .ok()
        .filter(|_| bytes.len() <= MAX_FRAME_BYTES)
        .ok_or_else(|| invalid("frame is too large"))?;
    writer.write_u8(kind).await?;
    writer.write_u32(length).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

/// Reads one frame. A peer that closed the pipe is `UnexpectedEof`.
pub async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Frame> {
    let kind = reader.read_u8().await?;
    let length = reader.read_u32().await? as usize;
    if length > MAX_FRAME_BYTES {
        return Err(invalid("frame is too large"));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Frame::from_parts(kind, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_round_trip_in_order() {
        let frames = [
            Frame::Request(b"{}".to_vec()),
            Frame::Stdin(vec![0, 255]),
            Frame::StdinEnd,
            Frame::Status("waiting".into()),
            Frame::Started,
            Frame::Stdout(vec![1; CHUNK_BYTES]),
            Frame::Stderr(Vec::new()),
            Frame::Exit(-1_073_741_510),
            Frame::Refused("no".into()),
        ];
        let mut wire = Vec::new();
        for frame in frames.clone() {
            write_frame(&mut wire, frame).await.unwrap();
        }
        let mut reader = wire.as_slice();
        for frame in frames {
            assert_eq!(read_frame(&mut reader).await.unwrap(), frame);
        }
        let end = read_frame(&mut reader).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn hostile_lengths_and_kinds_are_refused() {
        let mut huge: &[u8] = &[2, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            read_frame(&mut huge).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut unknown: &[u8] = &[99, 0, 0, 0, 0];
        assert!(read_frame(&mut unknown).await.is_err());
        let mut short_exit: &[u8] = &[20, 0, 0, 0, 1, 7];
        assert!(read_frame(&mut short_exit).await.is_err());
    }
}
