//! The direct listener: paired hosts reach this Mac over Tailscale with no
//! broker in between. `docs/direct-mac.md` is the operator guide.
//!
//! It is off by default and only ever listens on the Tailscale interface. A
//! host has to hold a key the operator allowed before this agent sends it a
//! single byte, and that key only lets it ask in its own name.

use std::{
    fs,
    io::{self, Read as _},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail, ensure};
use clap::Subcommand;
use nix::net::if_::InterfaceFlags;
use oshioki_agent::{
    Identity,
    ledger::{ClaimedRequest, Transport},
    write_private_settings_file,
};
use oshioki_protocol::{
    AUTH_ENVELOPE_TYPE, AliveV1, AuthEnvelopeV1, DirectControlV1, RequestEnvelopeV1,
    RequesterRecordV1, VERSION_V1,
    direct_v1::{
        REFUSED_BUSY, REFUSED_DUPLICATE, REFUSED_HOST, REFUSED_REQUEST, REFUSED_UNSUPPORTED,
    },
    encode_base64url, escape_for_terminal,
    v1::MAX_ENVELOPE_BYTES,
};
use oshioki_transport::direct::{
    Channel, DEFAULT_PORT, MAX_REPLY_BYTES, Offer, Secret, accept, is_tailnet, is_tailscale_v6,
};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Socket, Type};
use tokio::{
    net::{TcpListener, TcpStream},
    task::AbortHandle,
    time::timeout,
};
use tracing::{info, warn};

use crate::{
    Claim, Decider, EnvelopeTypeV1, NetworkSlot, RequestAdmission, RequestPermit, auth_dedupe_key,
    identity_may_authenticate, payload_hash, resolve_authentication_claim_with_state,
    resolve_command_claim,
};

const FILE: &str = "direct.json";
const MAX_SETTINGS_BYTES: u64 = 256 * 1024;
const MAX_RECORD_BYTES: u64 = 4096;
const MAX_HOSTS: usize = 256;
/// How often the listener looks at its settings and its interface. Sleep, a
/// network change and a Tailscale restart all end here.
const REVIEW_INTERVAL: Duration = Duration::from_secs(2);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a host may take to confirm an acknowledgement. Nobody is asked
/// before it does.
const COMMIT_TIMEOUT: Duration = Duration::from_secs(3);
/// Connections that have not proven a key yet.
const MAX_STRANGERS: usize = 32;
const MAX_STRANGERS_PER_ADDRESS: usize = 8;
/// Connections one allowed host may have open, prompts included.
const MAX_PER_ALLOWED_HOST: usize = 8;
/// A burst waits this long for a free slot, inside the host's own wait for an
/// acknowledgement.
const BUSY_RETRIES: u32 = 8;
const BUSY_RETRY_DELAY: Duration = Duration::from_millis(250);
const STRANGER_LOG_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Subcommand)]
pub(crate) enum DirectCommand {
    /// Listen on this Mac's Tailscale addresses. A running agent follows
    /// within a few seconds.
    On {
        /// TCP port, 18445 unless changed before.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
        port: Option<u16>,
        /// Listen on this one Tailscale address instead of finding them.
        #[arg(long)]
        address: Option<IpAddr>,
    },
    /// Stop listening. Allowed hosts stay on the list.
    Off,
    /// Allow the host whose record `oshioki direct setup` printed.
    Allow {
        /// A file with the record, or - for stdin.
        #[arg(value_name = "FILE")]
        record: String,
    },
    /// Stop allowing a host.
    Remove {
        #[arg(value_name = "HOST")]
        host: String,
    },
    /// Print the listener's settings, addresses and allowed hosts.
    Status,
}

/// `direct.json` in the state directory. It holds no secret, but whoever can
/// write it can let a host ask, so only its owner may.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Settings {
    version: u8,
    enabled: bool,
    port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<IpAddr>,
    #[serde(default)]
    hosts: Vec<RequesterRecordV1>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            version: VERSION_V1,
            enabled: false,
            port: DEFAULT_PORT,
            address: None,
            hosts: Vec::new(),
        }
    }
}

impl Settings {
    fn load(directory: &Path) -> Result<Self> {
        let path = directory.join(FILE);
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error).with_context(|| format!("open {}", path.display())),
        };
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == nix::unistd::geteuid().as_raw()
                && metadata.mode() & 0o022 == 0,
            "{} must be a file only you can write",
            path.display()
        );
        let mut bytes = Vec::new();
        file.take(MAX_SETTINGS_BYTES).read_to_end(&mut bytes)?;
        let settings: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        ensure!(
            settings.version == VERSION_V1,
            "unsupported version in {}",
            path.display()
        );
        for host in &settings.hosts {
            host.validate()?;
        }
        Ok(settings)
    }

    fn save(&self, directory: &Path) -> Result<()> {
        write_private_settings_file(directory, FILE, &serde_json::to_vec_pretty(self)?)
    }

    /// The host this key speaks for.
    fn host_for(&self, key: &[u8; 32]) -> Option<&str> {
        self.hosts
            .iter()
            .find(|record| record.key().is_ok_and(|allowed| &allowed == key))
            .map(|record| record.host.as_str())
    }

    /// One key per host and one host per key. Returns the replaced entries.
    fn allow(&mut self, record: RequesterRecordV1) -> Result<Vec<RequesterRecordV1>> {
        record.validate()?;
        let replaced = self
            .hosts
            .extract_if(.., |host| {
                host.host == record.host || host.requester_key == record.requester_key
            })
            .collect();
        ensure!(self.hosts.len() < MAX_HOSTS, "too many allowed hosts");
        self.hosts.push(record);
        Ok(replaced)
    }
}

pub(crate) fn run(directory: &Path, command: DirectCommand) -> Result<()> {
    let mut settings = Settings::load(directory)?;
    match command {
        DirectCommand::On { port, address } => {
            if let Some(address) = address {
                ensure!(is_tailnet(address), "{address} is not a Tailscale address");
            }
            settings.enabled = true;
            settings.port = port.unwrap_or(settings.port);
            settings.address = address;
            settings.save(directory)?;
            println!("Direct connections are on.");
            print_addresses(&settings);
            if cfg!(target_os = "macos") {
                println!(
                    "If macOS asks whether Oshioki may accept incoming connections, choose Allow."
                );
            }
            Ok(())
        }
        DirectCommand::Off => {
            settings.enabled = false;
            settings.save(directory)?;
            println!("Direct connections are off. Allowed hosts stay on the list.");
            Ok(())
        }
        DirectCommand::Allow { record } => {
            let record = read_record(&record)?;
            let (host, key) = (record.host.clone(), record.requester_key.clone());
            let replaced = settings.allow(record)?;
            settings.save(directory)?;
            for old in replaced.iter().filter(|old| old.requester_key != key) {
                println!("Replaced the earlier key {}", old.requester_key);
            }
            println!("Allowed {} with key {key}", escape_for_terminal(&host));
            if !settings.enabled {
                println!("Direct connections are off. Run `oshioki-agent direct on`.");
            }
            Ok(())
        }
        DirectCommand::Remove { host } => {
            let before = settings.hosts.len();
            settings.hosts.retain(|record| record.host != host);
            ensure!(
                settings.hosts.len() < before,
                "no allowed host is named {}",
                escape_for_terminal(&host)
            );
            settings.save(directory)?;
            println!("Removed {}", escape_for_terminal(&host));
            Ok(())
        }
        DirectCommand::Status => {
            println!(
                "Direct connections: {}",
                if settings.enabled { "on" } else { "off" }
            );
            if settings.enabled {
                print_addresses(&settings);
            }
            println!("Allowed hosts:");
            if settings.hosts.is_empty() {
                println!("  none");
            }
            for record in &settings.hosts {
                println!(
                    "  {}  key {}",
                    escape_for_terminal(&record.host),
                    record.requester_key
                );
            }
            Ok(())
        }
    }
}

fn read_record(source: &str) -> Result<RequesterRecordV1> {
    let mut text = String::new();
    if source == "-" {
        io::stdin().take(MAX_RECORD_BYTES).read_to_string(&mut text)
    } else {
        fs::File::open(source)
            .with_context(|| format!("open {source}"))?
            .take(MAX_RECORD_BYTES)
            .read_to_string(&mut text)
    }
    .context("read the record")?;
    let record: RequesterRecordV1 = serde_json::from_str(text.trim())
        .context("expected the one line `oshioki direct setup` printed")?;
    record.validate()?;
    Ok(record)
}

fn print_addresses(settings: &Settings) {
    match interfaces().and_then(|all| choose(&all, settings)) {
        Ok(places) => {
            for place in places {
                // Binding is the test: only a taken port refuses it. This never
                // listens, so the firewall has nothing to ask about.
                let state = match place.socket() {
                    Ok(_) => "not listening. Is the agent running?".to_owned(),
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                        "listening".to_owned()
                    }
                    Err(error) => format!("cannot listen: {error}"),
                };
                println!("  {} on {}: {state}", place.address, place.interface);
            }
        }
        Err(error) => println!("  waiting: {error:#}"),
    }
}

/// One address on one network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InterfaceAddress {
    interface: String,
    index: NonZeroU32,
    ip: IpAddr,
}

/// Where to listen. The index is part of it: Tailscale comes back from a
/// restart with the same address on a new interface, and a socket pinned to
/// the old one hears nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    interface: String,
    index: NonZeroU32,
    address: SocketAddr,
}

fn interfaces() -> Result<Vec<InterfaceAddress>> {
    let mut found = Vec::new();
    for entry in nix::ifaddrs::getifaddrs().context("list network interfaces")? {
        if !entry.flags.contains(InterfaceFlags::IFF_UP)
            || entry.flags.contains(InterfaceFlags::IFF_LOOPBACK)
        {
            continue;
        }
        let Some(address) = entry.address else {
            continue;
        };
        let ip = if let Some(v4) = address.as_sockaddr_in() {
            IpAddr::V4(v4.ip())
        } else if let Some(v6) = address.as_sockaddr_in6() {
            IpAddr::V6(v6.ip())
        } else {
            continue;
        };
        if !is_tailnet(ip) {
            continue;
        }
        let Some(index) = nix::net::if_::if_nametoindex(entry.interface_name.as_str())
            .ok()
            .and_then(NonZeroU32::new)
        else {
            continue;
        };
        found.push(InterfaceAddress {
            interface: entry.interface_name,
            index,
            ip,
        });
    }
    Ok(found)
}

/// The Tailscale interface is the one that holds an address from Tailscale's
/// own IPv6 range. `100.64.0.0/10` alone does not prove it: providers use the
/// same range for customers, and that network is not a tailnet.
fn choose(all: &[InterfaceAddress], settings: &Settings) -> Result<Vec<Place>> {
    let place = |found: &InterfaceAddress| Place {
        interface: found.interface.clone(),
        index: found.index,
        address: SocketAddr::new(found.ip, settings.port),
    };
    if let Some(wanted) = settings.address {
        let mut holders = all.iter().filter(|found| found.ip == wanted);
        return match (holders.next(), holders.next()) {
            (Some(found), None) => Ok(vec![place(found)]),
            (None, _) => bail!("no interface has {wanted}"),
            (Some(_), Some(_)) => bail!("more than one interface has {wanted}"),
        };
    }
    let mut indexes: Vec<_> = all
        .iter()
        .filter(|found| matches!(found.ip, IpAddr::V6(v6) if is_tailscale_v6(v6)))
        .map(|found| found.index)
        .collect();
    indexes.dedup();
    match indexes[..] {
        [index] => Ok(all
            .iter()
            .filter(|found| found.index == index)
            .map(place)
            .collect()),
        [] => bail!("Tailscale is not up. Use --address if its IPv6 addresses are switched off"),
        _ => bail!("more than one interface looks like Tailscale. Choose with --address"),
    }
}

impl Place {
    fn bind(&self) -> io::Result<TcpListener> {
        let socket = self.socket()?;
        socket.listen(64)?;
        TcpListener::from_std(socket.into())
    }

    fn socket(&self) -> io::Result<Socket> {
        let v4 = self.address.is_ipv4();
        let domain = if v4 { Domain::IPV4 } else { Domain::IPV6 };
        let socket = Socket::new(domain, Type::STREAM, None)?;
        #[cfg(target_os = "macos")]
        if v4 {
            socket.bind_device_by_index_v4(Some(self.index))?;
        } else {
            socket.bind_device_by_index_v6(Some(self.index))?;
        }
        #[cfg(not(target_os = "macos"))]
        socket.bind_device(Some(self.interface.as_bytes()))?;
        if !v4 {
            socket.set_only_v6(true)?;
        }
        // Connections that outlive a rebind keep the port otherwise.
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&self.address.into())?;
        Ok(socket)
    }
}

pub(crate) struct Service {
    directory: PathBuf,
    secret: Secret,
    identity: Arc<Identity>,
    decider: Arc<Decider>,
    admission: Arc<RequestAdmission>,
    strangers: StdMutex<Vec<(IpAddr, AbortHandle)>>,
    connected: Arc<StdMutex<Vec<String>>>,
    stranger_logged: StdMutex<Option<Instant>>,
}

/// Keeps the listener where the settings and the network say it should be,
/// for as long as the agent runs.
pub(crate) async fn supervise(service: Arc<Service>) {
    let mut listening = Listening::default();
    loop {
        listening.review(&service, service.wanted());
        tokio::time::sleep(REVIEW_INTERVAL).await;
    }
}

#[derive(Default)]
struct Listening {
    places: Vec<(Place, AbortHandle)>,
    /// The last problem reported, so each is said once and not every review.
    said: Option<String>,
}

impl Listening {
    /// Closes what should no longer listen and opens what should.
    /// Connections already accepted carry on either way.
    fn review(&mut self, service: &Arc<Service>, wanted: Result<Vec<Place>>) {
        let mut problem = None;
        let wanted = wanted.unwrap_or_else(|error| {
            problem = Some(format!("{error:#}"));
            Vec::new()
        });
        self.places.retain(|(place, task)| {
            // A task only ends by itself when its socket is broken.
            let keep = wanted.contains(place) && !task.is_finished();
            if !keep {
                info!(address = %place.address, "direct listener closed");
                task.abort();
            }
            keep
        });
        for place in wanted {
            if self.places.iter().any(|(open, _)| *open == place) {
                continue;
            }
            match place.bind() {
                Ok(listener) => {
                    info!(address = %place.address, interface = %place.interface, "direct listener ready");
                    let task = tokio::spawn(serve(listener, Arc::clone(service), is_tailnet));
                    self.places.push((place, task.abort_handle()));
                }
                Err(error) => {
                    problem = Some(format!("cannot listen on {}: {error}", place.address));
                }
            }
        }
        if let Some(problem) = &problem
            && self.said.as_ref() != Some(problem)
        {
            warn!(
                "direct listener is waiting: {}",
                escape_for_terminal(problem)
            );
        }
        self.said = problem;
    }
}

/// Accepts until the socket fails for good.
pub(crate) async fn serve(
    listener: TcpListener,
    service: Arc<Service>,
    permitted: fn(IpAddr) -> bool,
) {
    let mut failures = 0;
    while failures < 10 {
        match listener.accept().await {
            Ok((stream, peer)) => {
                failures = 0;
                if permitted(peer.ip()) {
                    service.meet(stream, peer.ip().to_canonical());
                }
            }
            Err(error) => {
                failures += 1;
                warn!(%error, "direct listener could not accept a connection");
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
}

/// One opened request, whichever kind it is.
enum Opened {
    Command(Box<oshioki_agent::OpenedRequest>),
    Authentication(Box<oshioki_protocol::OpenedAuthRequestV1>),
}

impl Service {
    pub(crate) fn new(
        directory: &Path,
        identity: Arc<Identity>,
        decider: Arc<Decider>,
        admission: Arc<RequestAdmission>,
    ) -> Arc<Self> {
        Arc::new(Self {
            directory: directory.to_owned(),
            secret: identity.direct_secret(),
            identity,
            decider,
            admission,
            strangers: StdMutex::default(),
            connected: Arc::default(),
            stranger_logged: StdMutex::default(),
        })
    }

    fn wanted(&self) -> Result<Vec<Place>> {
        let settings = Settings::load(&self.directory)?;
        if !settings.enabled {
            return Ok(Vec::new());
        }
        choose(&interfaces()?, &settings)
    }

    /// Starts the handshake with a peer nobody knows yet. Strangers hold few
    /// slots, for a short time, and a newcomer pushes out the oldest, so
    /// holding connections open does not keep an allowed host away.
    fn meet(self: &Arc<Self>, stream: TcpStream, address: IpAddr) {
        let Ok(mut strangers) = self.strangers.lock() else {
            return;
        };
        strangers.retain(|(_, task)| !task.is_finished());
        let same = strangers.iter().filter(|(ip, _)| *ip == address).count();
        let oldest = if same >= MAX_STRANGERS_PER_ADDRESS {
            strangers.iter().position(|(ip, _)| *ip == address)
        } else if strangers.len() >= MAX_STRANGERS {
            Some(0)
        } else {
            None
        };
        if let Some(oldest) = oldest {
            strangers.remove(oldest).1.abort();
        }
        let service = Arc::clone(self);
        let task = tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let greeting = timeout(HANDSHAKE_TIMEOUT, service.greet(stream, address));
            if let Ok(Ok(Some((channel, slot)))) = greeting.await {
                tokio::spawn(service.converse(channel, slot));
            }
        });
        strangers.push((address, task.abort_handle()));
    }

    /// Finishes the handshake with an allowed host. Anyone else sees the
    /// connection close and nothing more.
    async fn greet(
        &self,
        stream: TcpStream,
        address: IpAddr,
    ) -> Result<Option<(Channel<TcpStream>, NetworkSlot)>> {
        let offer: Offer<TcpStream> = accept(stream, &self.secret).await?;
        let settings = Settings::load(&self.directory)?;
        let Some(host) = settings
            .enabled
            .then(|| settings.host_for(offer.requester()))
            .flatten()
        else {
            self.log_stranger(address, offer.requester());
            return Ok(None);
        };
        let slot = self.connection_slot(host);
        let mut channel = offer.admit().await?;
        let Some(slot) = slot else {
            refuse(&mut channel, REFUSED_BUSY).await?;
            return Ok(None);
        };
        Ok(Some((channel, slot)))
    }

    fn log_stranger(&self, address: IpAddr, key: &[u8; 32]) {
        if let Ok(mut logged) = self.stranger_logged.lock()
            && logged.is_none_or(|at| at.elapsed() >= STRANGER_LOG_INTERVAL)
        {
            *logged = Some(Instant::now());
            warn!(
                %address,
                key = %encode_base64url(key),
                "closed a direct connection from a host that is not allowed"
            );
        }
    }

    fn connection_slot(&self, host: &str) -> Option<NetworkSlot> {
        let mut hosts = self.connected.lock().ok()?;
        if hosts.iter().filter(|name| *name == host).count() >= MAX_PER_ALLOWED_HOST {
            return None;
        }
        hosts.push(host.to_owned());
        Some(NetworkSlot {
            hosts: Arc::clone(&self.connected),
            host: host.to_owned(),
        })
    }

    async fn converse(self: Arc<Self>, mut channel: Channel<TcpStream>, slot: NetworkSlot) {
        if let Err(error) = self.answer(&mut channel, &slot.host).await {
            warn!(
                host = %escape_for_terminal(&slot.host),
                error = %escape_for_terminal(&format!("{error:#}")),
                "direct request failed"
            );
        }
    }

    async fn answer(&self, channel: &mut Channel<TcpStream>, host: &str) -> Result<()> {
        let Some(bytes) = timeout(REQUEST_TIMEOUT, channel.receive(MAX_ENVELOPE_BYTES))
            .await
            .context("no request arrived")??
        else {
            return Ok(());
        };
        if let Some(DirectControlV1::Check { .. }) = DirectControlV1::parse(&bytes) {
            return send(channel, &DirectControlV1::ready(host)).await;
        }
        let Some((permit, _slot)) = self.admit(host).await else {
            return refuse(channel, REFUSED_BUSY).await;
        };
        match self.open(&bytes, host) {
            Ok(opened) => self.decide(channel, permit, opened).await,
            Err(reason) => refuse(channel, reason).await,
        }
    }

    async fn admit(&self, host: &str) -> Option<(RequestPermit, NetworkSlot)> {
        for _ in 0..BUSY_RETRIES {
            if let Some(admitted) = self.admission.reserve_network(host) {
                return Some(admitted);
            }
            tokio::time::sleep(BUSY_RETRY_DELAY).await;
        }
        None
    }

    /// Opens one envelope, or says why this agent will not take it. The host
    /// in the envelope is part of what gets signed, so the key's own name is
    /// what a person sees on the prompt.
    fn open(&self, bytes: &[u8], host: &str) -> std::result::Result<Opened, &'static str> {
        let kind = serde_json::from_slice::<EnvelopeTypeV1>(bytes)
            .map_err(|_| REFUSED_REQUEST)?
            .message_type;
        let (named, opened) = match kind.as_deref() {
            None => {
                let envelope: RequestEnvelopeV1 =
                    serde_json::from_slice(bytes).map_err(|_| REFUSED_REQUEST)?;
                let opened = self.identity.open_request(&envelope);
                (
                    envelope.host,
                    opened.map(|opened| opened.map(|opened| Opened::Command(Box::new(opened)))),
                )
            }
            Some(AUTH_ENVELOPE_TYPE) => {
                let envelope: AuthEnvelopeV1 =
                    serde_json::from_slice(bytes).map_err(|_| REFUSED_REQUEST)?;
                if !identity_may_authenticate(&self.identity, &envelope.request_id) {
                    return Err(REFUSED_UNSUPPORTED);
                }
                let opened = self.identity.open_auth_request(&envelope);
                (
                    envelope.host,
                    opened.map(|opened| {
                        opened.map(|opened| Opened::Authentication(Box::new(opened)))
                    }),
                )
            }
            Some(_) => return Err(REFUSED_UNSUPPORTED),
        };
        if named != host {
            warn!(
                allowed = %escape_for_terminal(host),
                named = %escape_for_terminal(&named),
                "refusing a direct request in another host's name"
            );
            return Err(REFUSED_HOST);
        }
        match opened {
            Ok(Some(opened)) => Ok(opened),
            Ok(None) => Err(REFUSED_REQUEST),
            Err(error) => {
                warn!(
                    host = %escape_for_terminal(host),
                    error = %escape_for_terminal(&format!("{error:#}")),
                    "refusing a direct request"
                );
                Err(REFUSED_REQUEST)
            }
        }
    }

    async fn decide(
        &self,
        channel: &mut Channel<TcpStream>,
        permit: RequestPermit,
        opened: Opened,
    ) -> Result<()> {
        let (raw, request_id) = match &opened {
            Opened::Command(opened) => (&opened.raw, &opened.request.request_id),
            Opened::Authentication(opened) => (&opened.raw, &opened.request.request_id),
        };
        let hash = payload_hash(raw);
        let claim = match &opened {
            Opened::Command(_) => permit.claim(request_id, hash),
            Opened::Authentication(_) => permit.claim(&auth_dedupe_key(request_id), hash),
        };
        if matches!(claim, Claim::Duplicate) {
            return refuse(channel, REFUSED_DUPLICATE).await;
        }
        send(channel, &AliveV1::for_request(request_id)).await?;
        // Without this step an acknowledgement that arrives too late would
        // leave a prompt here while the host asks over its next route.
        // Dropping the claim lets that route have the request.
        let confirmation = timeout(COMMIT_TIMEOUT, channel.receive(MAX_REPLY_BYTES))
            .await
            .context("the host did not confirm the request")??
            .context("the host left before confirming the request")?;
        ensure!(
            DirectControlV1::parse(&confirmation) == Some(DirectControlV1::commit(request_id)),
            "expected a confirmation of the request"
        );
        let subject = match &opened {
            Opened::Command(opened) => ClaimedRequest::Command(opened),
            Opened::Authentication(opened) => ClaimedRequest::Authentication(opened),
        };
        let mut receipt = self.admission.recorder.follow(
            subject,
            hash,
            Transport::Direct,
            matches!(claim, Claim::Owner(_)),
        );
        let state = self.admission.state_dir.as_deref();
        let generation = &self.admission.settings_generation;
        let decision = match &opened {
            Opened::Command(opened) => resolve_command_claim(
                claim,
                &self.identity,
                &self.decider,
                opened,
                hash,
                state,
                generation,
                false,
                &mut receipt,
            )
            .await?
            .map(|decision| serde_json::to_vec(&decision)),
            Opened::Authentication(opened) => resolve_authentication_claim_with_state(
                claim,
                &self.identity,
                &self.decider,
                opened,
                hash,
                state,
                generation,
                false,
                &mut receipt,
            )
            .await?
            .map(|decision| serde_json::to_vec(&decision)),
        };
        let Some(decision) = decision.transpose()? else {
            return Ok(());
        };
        let sent = channel.send(&decision).await;
        receipt.delivered(sent.is_ok());
        sent.context("send the decision")?;
        info!(request_id = %escape_for_terminal(request_id), "direct decision answered");
        Ok(())
    }
}

async fn send(channel: &mut Channel<TcpStream>, message: &impl Serialize) -> Result<()> {
    channel.send(&serde_json::to_vec(message)?).await
}

async fn refuse(channel: &mut Channel<TcpStream>, reason: &str) -> Result<()> {
    info!(reason, "direct request refused");
    send(channel, &DirectControlV1::refused(reason)).await
}

#[cfg(test)]
mod tests;
