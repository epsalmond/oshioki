//! The direct connection between a sudo host and a paired native agent.
//!
//! Both ends know each other before the first byte. The host has the agent's
//! X25519 key in its pinned device record. The agent has a list of requester
//! keys an operator allowed. A Noise `IK` handshake proves both, so a program
//! that takes the agent's port learns nothing and a stranger on the tailnet
//! gets no answer.
//!
//! The channel decides who may talk. It never authorizes anything: the hook
//! still verifies a signature over the exact request, whatever carried it.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs as _},
    str::FromStr,
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use futures::{StreamExt as _, stream::FuturesUnordered};
use oshioki_protocol::v1::MAX_ENVELOPE_BYTES;
use snow::{Builder, HandshakeState, TransportState};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::TcpStream,
    sync::oneshot,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// The agent's default port.
pub const DEFAULT_PORT: u16 = 18445;
/// Name lookup, connection and handshake together. A Mac that is off costs a
/// request this much and no more.
pub const CONNECT_BUDGET: Duration = Duration::from_secs(2);
/// Decisions, acknowledgements and control messages are all small.
pub const MAX_REPLY_BYTES: usize = 64 * 1024;

const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"oshioki/direct/v1\0";
/// First byte on the wire, so a later version can be told apart.
const WIRE_VERSION: u8 = 1;
const KEY: usize = 32;
const TAG: usize = 16;
/// `e`, the encrypted `s`, and an empty payload.
const FIRST_MESSAGE: usize = KEY + KEY + TAG + TAG;
/// `e` and an empty payload.
const SECOND_MESSAGE: usize = KEY + TAG;
/// Noise's own limit for one message.
const MAX_RECORD: usize = 65_535;
/// Each record starts with one byte: whether the message continues.
const MAX_CHUNK: usize = MAX_RECORD - TAG - 1;
const LAST: u8 = 0;
const MORE: u8 = 1;
const MAX_ADDRESSES: usize = 4;

/// An X25519 secret and nothing else. `Debug` never prints it.
pub struct Secret(Zeroizing<[u8; KEY]>);

impl Secret {
    pub fn generate() -> Self {
        Self(Zeroizing::new(rand::random()))
    }

    pub fn from_bytes(bytes: [u8; KEY]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY] {
        &self.0
    }

    pub fn public_key(&self) -> [u8; KEY] {
        PublicKey::from(&StaticSecret::from(*self.0)).to_bytes()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(..)")
    }
}

/// Whether Tailscale hands out this address. Both ends use it, so a request
/// never leaves the tailnet and a listener never leaves its interface.
pub fn is_tailnet(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 100 && (64..128).contains(&b)
        }
        IpAddr::V6(v6) => is_tailscale_v6(v6),
    }
}

/// Tailscale's own IPv6 range. Unlike `100.64.0.0/10`, nobody else uses it.
pub fn is_tailscale_v6(address: Ipv6Addr) -> bool {
    address.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0]
}

/// Where a host reaches its Mac: an IP address or a name, and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    host: String,
    port: u16,
}

impl FromStr for Address {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        if let Ok(ip) = value.parse::<IpAddr>() {
            return Ok(Self {
                host: ip.to_string(),
                port: DEFAULT_PORT,
            });
        }
        if let Ok(address) = value.parse::<SocketAddr>() {
            ensure!(address.port() != 0, "the port must not be 0");
            return Ok(Self {
                host: address.ip().to_string(),
                port: address.port(),
            });
        }
        let (host, port) = match value.split_once(':') {
            Some((host, port)) => (host, port.parse().context("invalid port")?),
            None => (value, DEFAULT_PORT),
        };
        ensure!(port != 0, "the port must not be 0");
        let host = host.strip_suffix('.').unwrap_or(host);
        let label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        ensure!(
            host.len() <= 253
                && host.split('.').all(label)
                // An address that did not parse is a typo, not a name.
                && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            "use an IP address or a name, with an optional port"
        );
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

impl fmt::Display for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(formatter, "[{}]:{}", self.host, self.port)
        } else {
            write!(formatter, "{}:{}", self.host, self.port)
        }
    }
}

impl Address {
    /// Connects to the first of this name's addresses that answers. Only
    /// addresses `permitted` accepts are tried. The caller bounds the wait.
    pub async fn dial(&self, permitted: fn(IpAddr) -> bool) -> Result<TcpStream> {
        let addresses: Vec<_> = self
            .resolve()
            .await?
            .into_iter()
            .filter(|address| permitted(address.ip()))
            .take(MAX_ADDRESSES)
            .collect();
        ensure!(
            !addresses.is_empty(),
            "{} is not a Tailscale address",
            self.host
        );
        // All at once, so an address that never answers cannot use up the
        // time of one that would.
        let mut attempts: FuturesUnordered<_> =
            addresses.into_iter().map(TcpStream::connect).collect();
        let mut last = None;
        while let Some(attempt) = attempts.next().await {
            match attempt {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(error) => last = Some(error),
            }
        }
        match last {
            Some(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                bail!("connection refused: the agent is not listening there")
            }
            Some(error) => bail!("could not connect: {error}"),
            None => bail!("could not connect"),
        }
    }

    async fn resolve(&self) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        // Not `spawn_blocking`: a runtime waits for its blocking tasks on
        // shutdown, so a DNS server that is down would hold sudo back after
        // another route already answered.
        let (sender, receiver) = oneshot::channel();
        let query = (self.host.clone(), self.port);
        std::thread::Builder::new()
            .name("direct-dns".into())
            .spawn(move || {
                let _ = sender.send(query.to_socket_addrs().map(Iterator::collect::<Vec<_>>));
            })
            .context("start the name lookup")?;
        receiver
            .await
            .context("the name lookup stopped")?
            .with_context(|| format!("could not look up {}", self.host))
    }
}

/// An authenticated, encrypted message stream. Messages arrive whole, in
/// order and unaltered, or the channel fails.
pub struct Channel<S> {
    stream: S,
    state: TransportState,
}

impl<S> fmt::Debug for Channel<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Channel(..)")
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    pub async fn send(&mut self, message: &[u8]) -> Result<()> {
        ensure!(message.len() <= MAX_ENVELOPE_BYTES, "message too large");
        let mut plain = Vec::with_capacity(message.len().min(MAX_CHUNK) + 1);
        let mut sealed = vec![0; message.len().min(MAX_CHUNK) + 1 + TAG];
        let mut rest = message;
        loop {
            let (chunk, tail) = rest.split_at(rest.len().min(MAX_CHUNK));
            plain.clear();
            plain.push(if tail.is_empty() { LAST } else { MORE });
            plain.extend_from_slice(chunk);
            let length = self.state.write_message(&plain, &mut sealed)?;
            write_record(&mut self.stream, &sealed[..length]).await?;
            if tail.is_empty() {
                break;
            }
            rest = tail;
        }
        self.stream.flush().await.context("send")
    }

    /// The next message, or `None` when the peer closed between messages.
    /// Not cancel-safe: a caller that stops waiting must drop the channel.
    pub async fn receive(&mut self, limit: usize) -> Result<Option<Vec<u8>>> {
        let mut message = Vec::new();
        let mut plain = Vec::new();
        let mut first = true;
        loop {
            let Some(length) = read_length(&mut self.stream).await? else {
                ensure!(first, "the connection closed inside a message");
                return Ok(None);
            };
            ensure!(length > TAG, "malformed record");
            let mut sealed = vec![0; length];
            self.stream
                .read_exact(&mut sealed)
                .await
                .context("the connection closed inside a message")?;
            plain.resize(length, 0);
            let length = self
                .state
                .read_message(&sealed, &mut plain)
                .context("a message was altered")?;
            let [more, chunk @ ..] = &plain[..length] else {
                bail!("malformed record");
            };
            ensure!(chunk.len() <= limit - message.len(), "message too large");
            message.extend_from_slice(chunk);
            match *more {
                LAST => return Ok(Some(message)),
                // A peer cannot keep a reader busy with empty records.
                MORE if chunk.len() == MAX_CHUNK => {}
                _ => bail!("malformed record"),
            }
            first = false;
        }
    }
}

/// The host's half of the handshake. It completes only against the holder of
/// `agent_key`.
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    secret: &Secret,
    agent_key: &[u8; KEY],
) -> Result<Channel<S>> {
    let mut state = Builder::new(PATTERN.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(secret.as_bytes())?
        .remote_public_key(agent_key)?
        .build_initiator()?;
    let mut first = [0; FIRST_MESSAGE + 1];
    first[0] = WIRE_VERSION;
    let length = state.write_message(&[], &mut first[1..])?;
    let mut second = [0; SECOND_MESSAGE];
    let replied = async {
        write_record(&mut stream, &first[..=length]).await?;
        stream.flush().await?;
        match read_length(&mut stream).await? {
            Some(SECOND_MESSAGE) => {
                stream.read_exact(&mut second).await?;
                Ok(true)
            }
            Some(_) => Ok(false),
            None => bail!("closed"),
        }
    };
    let Ok(replied) = replied.await else {
        bail!(
            "the Mac closed the connection: it does not allow this host's key, \
             or another program has the port"
        );
    };
    ensure!(replied, "another program answers on this port");
    state
        .read_message(&second, &mut [])
        .ok()
        .context("another program answers on this port")?;
    Ok(Channel {
        stream,
        state: state.into_transport_mode()?,
    })
}

/// A connection that opened with a handshake made by the holder of
/// [`Self::requester`]. It can be a replayed copy: only the first message on
/// the admitted [`Channel`] proves the holder is there now. Nothing was sent
/// back yet, so a caller can drop a stranger without a trace.
pub struct Offer<S> {
    stream: S,
    state: HandshakeState,
    requester: [u8; KEY],
}

/// The agent's half, up to knowing who is asking.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    secret: &Secret,
) -> Result<Offer<S>> {
    let length = read_length(&mut stream).await?.context("no handshake")?;
    ensure!(length == FIRST_MESSAGE + 1, "not an Oshioki handshake");
    let mut first = [0; FIRST_MESSAGE + 1];
    stream.read_exact(&mut first).await?;
    ensure!(first[0] == WIRE_VERSION, "unsupported handshake version");
    let mut state = Builder::new(PATTERN.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(secret.as_bytes())?
        .build_responder()?;
    state
        .read_message(&first[1..], &mut [])
        .context("the handshake is for another device")?;
    let requester = state
        .get_remote_static()
        .and_then(|key| key.try_into().ok())
        .context("the handshake names no requester")?;
    Ok(Offer {
        stream,
        state,
        requester,
    })
}

impl<S: AsyncRead + AsyncWrite + Unpin> Offer<S> {
    pub fn requester(&self) -> &[u8; KEY] {
        &self.requester
    }

    pub async fn admit(mut self) -> Result<Channel<S>> {
        let mut second = [0; SECOND_MESSAGE];
        let length = self.state.write_message(&[], &mut second)?;
        write_record(&mut self.stream, &second[..length]).await?;
        self.stream.flush().await?;
        Ok(Channel {
            stream: self.stream,
            state: self.state.into_transport_mode()?,
        })
    }
}

async fn write_record(stream: &mut (impl AsyncWrite + Unpin), record: &[u8]) -> Result<()> {
    let length = u16::try_from(record.len()).context("record too large")?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(record).await?;
    Ok(())
}

/// `None` is a close before any byte of a record.
async fn read_length(stream: &mut (impl AsyncRead + Unpin)) -> Result<Option<usize>> {
    let mut prefix = [0; 2];
    if stream.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut prefix[1..]).await?;
    Ok(Some(usize::from(u16::from_be_bytes(prefix))))
}

#[cfg(test)]
mod tests;
