//! The direct Mac route: one paired native agent, reached over Tailscale
//! without a broker. `docs/direct-mac.md` is the operator guide.
//!
//! The settings live in their own file. An older hook ignores it, an
//! installer rewriting `config.env` keeps it, and a damaged one switches off
//! this route alone.

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use clap::Subcommand;
use oshioki_protocol::{
    ControlMessageOutcome, ControlMessageV1, DeviceKindV1, DevicePublicRecordV1, DirectControlV1,
    RequesterRecordV1, VERSION_V1, decode_base64url, decode_control_message,
    direct_v1::{
        REFUSED_BUSY, REFUSED_DUPLICATE, REFUSED_HOST, REFUSED_REQUEST, REFUSED_UNSUPPORTED,
    },
    encode_base64url, escape_for_terminal,
};
use oshioki_transport::{
    HookProgress,
    direct::{Address, CONNECT_BUDGET, Channel, MAX_REPLY_BYTES, Secret, connect},
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use super::{
    DAEMON_ACK_TIMEOUT, atomic_write_json, hostname, load_registry_from, read_env_file, registry,
    sanitize_terminal_text, selected_transport,
};

const FILE: &str = "direct.json";

#[derive(Subcommand)]
pub(super) enum DirectCommand {
    /// Point this host at a paired Mac and print the record that allows it.
    Setup {
        /// The Mac's Tailscale IP address or name, with an optional port.
        #[arg(value_name = "ADDRESS[:PORT]")]
        address: Address,
        /// Fingerprint of the Mac, when more than one native device is enrolled.
        #[arg(long, value_name = "FINGERPRINT", allow_hyphen_values = true)]
        device: Option<String>,
    },
    /// Connect to the Mac and check that it allows this host. Asks nobody.
    Check,
    /// Stop using the direct route and delete this host's key.
    Remove,
}

#[derive(Serialize, Deserialize)]
struct SettingsV1 {
    version: u8,
    address: String,
    device_fingerprint: String,
    requester_secret: String,
}

struct Settings {
    address: Address,
    device_fingerprint: String,
    secret: Secret,
}

/// Whether this host has the route at all, working or not.
pub(super) fn configured(directory: &Path) -> bool {
    directory.join(FILE).symlink_metadata().is_ok()
}

fn load(directory: &Path) -> Result<Option<Settings>> {
    let Some(file) = registry::private_json::<SettingsV1>(directory, FILE)? else {
        return Ok(None);
    };
    ensure!(
        file.version == VERSION_V1,
        "unsupported {FILE} version {}",
        file.version
    );
    let secret = Zeroizing::new(decode_base64url(&file.requester_secret)?);
    let secret: &[u8; 32] = secret
        .as_slice()
        .try_into()
        .with_context(|| format!("invalid key in {FILE}"))?;
    Ok(Some(Settings {
        address: file.address.parse()?,
        device_fingerprint: file.device_fingerprint,
        secret: Secret::from_bytes(*secret),
    }))
}

/// What asking the direct Mac concluded.
#[derive(Debug)]
pub(super) enum Outcome {
    Unconfigured,
    /// The Mac never took the request, so another route may.
    Skipped {
        to: String,
        reason: String,
    },
    /// The Mac's decision, not yet decoded or verified.
    Verdict {
        to: String,
        bytes: Vec<u8>,
    },
    /// The Mac took the request and then no decision came. Somebody may have
    /// seen a prompt, so no other route may ask again.
    Dropped {
        to: String,
        error: String,
    },
}

/// Sends one sealed request to the Mac and waits for its decision.
///
/// The Mac acknowledges, this host confirms, and only then does the Mac ask.
/// Everything before the confirmation is [`Outcome::Skipped`] and nothing
/// after it is.
pub(super) async fn ask(
    directory: &Path,
    request_id: &str,
    payload: &[u8],
    deadline: Instant,
    recipients: &[DevicePublicRecordV1],
    progress: &Arc<dyn Fn(HookProgress) + Send + Sync>,
) -> Outcome {
    let settings = match load(directory) {
        Ok(Some(settings)) => settings,
        Ok(None) => return Outcome::Unconfigured,
        Err(error) => {
            return Outcome::Skipped {
                to: "(no address)".into(),
                reason: format!("{error:#}"),
            };
        }
    };
    let to = settings.address.to_string();
    let accepted = async {
        // The pinned record is the only source of the Mac's key, so a
        // revoked device loses this route at the same moment.
        let device = recipients
            .iter()
            .find(|device| device.fingerprint == settings.device_fingerprint)
            .context("its device is not an active approver for this request")?;
        let mut channel = open(&settings, device, deadline).await?;
        let ack = deadline.min(Instant::now() + DAEMON_ACK_TIMEOUT);
        timeout_at(ack, acknowledged(&mut channel, request_id, payload))
            .await
            .map_err(|_| {
                anyhow!(
                    "no acknowledgement within {}s",
                    DAEMON_ACK_TIMEOUT.as_secs()
                )
            })??;
        anyhow::Ok(channel)
    };
    let mut channel = match accepted.await {
        Ok(channel) => channel,
        Err(error) => {
            return Outcome::Skipped {
                to,
                reason: format!("{error:#}"),
            };
        }
    };
    let decision = timeout_at(deadline, async {
        send(&mut channel, &DirectControlV1::commit(request_id)).await?;
        progress(HookProgress::WaitingForApproval);
        decision(&mut channel).await
    });
    match decision.await {
        Ok(Ok(bytes)) => Outcome::Verdict { to, bytes },
        Ok(Err(error)) => Outcome::Dropped {
            to,
            error: format!("{error:#}"),
        },
        Err(_) => Outcome::Dropped {
            to,
            error: "no decision before the deadline".into(),
        },
    }
}

/// Name lookup, connection and handshake, inside [`CONNECT_BUDGET`].
async fn open(
    settings: &Settings,
    device: &DevicePublicRecordV1,
    deadline: Instant,
) -> Result<Channel<TcpStream>> {
    let agent_key: [u8; 32] = decode_base64url(&device.box_public_key)?
        .try_into()
        .ok()
        .context("the device record has no usable key")?;
    timeout_at(deadline.min(Instant::now() + CONNECT_BUDGET), async {
        let stream = settings.address.dial(permitted).await?;
        connect(stream, &settings.secret, &agent_key).await
    })
    .await
    .map_err(|_| {
        anyhow!(
            "no answer within {}s: the Mac is off or asleep, or its firewall or the tailnet \
             policy blocks this port",
            CONNECT_BUDGET.as_secs()
        )
    })?
}

#[cfg(not(test))]
use oshioki_transport::direct::is_tailnet as permitted;
#[cfg(test)]
fn permitted(address: std::net::IpAddr) -> bool {
    address.is_loopback()
}

async fn send(channel: &mut Channel<TcpStream>, message: &DirectControlV1) -> Result<()> {
    channel.send(&serde_json::to_vec(message)?).await
}

async fn acknowledged(
    channel: &mut Channel<TcpStream>,
    request_id: &str,
    payload: &[u8],
) -> Result<()> {
    channel.send(payload).await?;
    loop {
        let message = channel
            .receive(MAX_REPLY_BYTES)
            .await?
            .context("closed without an acknowledgement")?;
        if let Some(DirectControlV1::Refused { reason, .. }) = DirectControlV1::parse(&message) {
            bail!("{}", refusal(&reason));
        }
        match decode_control_message(&message)? {
            ControlMessageOutcome::Message(ControlMessageV1::Alive(alive)) => {
                return Ok(alive.validate(request_id)?);
            }
            ControlMessageOutcome::Message(_) => bail!("a reply before the acknowledgement"),
            // A kind a newer agent added. It says nothing about the request.
            ControlMessageOutcome::UnknownKind(_) => {}
        }
    }
}

fn refusal(reason: &str) -> String {
    match reason {
        REFUSED_BUSY => "too many requests are waiting on the Mac".into(),
        REFUSED_HOST => format!(
            "the Mac allows this host's key under another name than {}. Run the setup again",
            hostname()
        ),
        REFUSED_REQUEST => {
            "the Mac could not open the request. Check the clocks and the enrolled device".into()
        }
        REFUSED_DUPLICATE => "the Mac already has this request".into(),
        REFUSED_UNSUPPORTED => "the Mac does not answer this kind of request".into(),
        other => format!("the Mac refused the request ({other})"),
    }
}

async fn decision(channel: &mut Channel<TcpStream>) -> Result<Vec<u8>> {
    loop {
        let message = channel
            .receive(MAX_REPLY_BYTES)
            .await?
            .context("the Mac ended the request without a decision")?;
        match decode_control_message(&message)? {
            ControlMessageOutcome::Message(
                ControlMessageV1::Decision(_)
                | ControlMessageV1::AuthDecision(_)
                | ControlMessageV1::UacDecision(_),
            ) => return Ok(message),
            ControlMessageOutcome::Message(
                ControlMessageV1::Alive(_) | ControlMessageV1::Delivery(_),
            )
            | ControlMessageOutcome::UnknownKind(_) => {}
        }
    }
}

pub(super) async fn run(directory: &Path, command: DirectCommand) -> Result<()> {
    if super::enroll_needs_root(directory, nix::unistd::geteuid().as_raw()) {
        bail!("this needs the system configuration; run it with sudo");
    }
    match command {
        DirectCommand::Setup { address, device } => {
            let record = setup(directory, &address, device.as_deref())?;
            // Only the record goes to stdout, so it can be piped to the Mac.
            println!("{}", serde_json::to_string(&record)?);
            Ok(())
        }
        DirectCommand::Check => {
            let (to, label) = probe(directory).await?;
            println!("The direct route to {to} works ({label}).");
            Ok(())
        }
        DirectCommand::Remove => remove(directory),
    }
}

fn setup(directory: &Path, address: &Address, device: Option<&str>) -> Result<RequesterRecordV1> {
    let _guard = registry::LifecycleGuard::acquire(directory)?;
    if selected_transport(&read_env_file(&directory.join("config.env"))?)? == "tailscale" {
        bail!(
            "this host uses browser approvals over Tailscale. A host cannot use those and a \
             direct Mac together yet"
        );
    }
    let registry = load_registry_from(directory)?;
    let mac = choose_device(&registry.devices, device)?;
    // Keep the key when only the address changes, so the Mac's list of
    // allowed hosts stays right.
    let secret = match load(directory) {
        Ok(Some(current)) => current.secret,
        Ok(None) => Secret::generate(),
        Err(error) => {
            eprintln!(
                "Replacing the key: {}",
                sanitize_terminal_text(&format!("{error:#}"))
            );
            Secret::generate()
        }
    };
    let record = RequesterRecordV1 {
        version: VERSION_V1,
        host: hostname(),
        requester_key: encode_base64url(&secret.public_key()),
    };
    record.validate()?;
    atomic_write_json(
        &directory.join(FILE),
        &SettingsV1 {
            version: VERSION_V1,
            address: address.to_string(),
            device_fingerprint: mac.fingerprint.clone(),
            requester_secret: encode_base64url(secret.as_bytes()),
        },
        0o600,
    )?;
    eprintln!(
        "Requests now go to {} at {address} first.\n\
         On that Mac, run `oshioki-agent direct on` once, then give this record to \
         `oshioki-agent direct allow -`.\n\
         Then run `sudo oshioki direct check` here.",
        escape_for_terminal(&mac.label)
    );
    if registry
        .devices
        .iter()
        .any(|other| other.active && other.fingerprint != mac.fingerprint)
    {
        eprintln!(
            "This host has other approvers. They are asked only when this Mac does not take a \
             request."
        );
    }
    Ok(record)
}

fn choose_device<'a>(
    devices: &'a [DevicePublicRecordV1],
    wanted: Option<&str>,
) -> Result<&'a DevicePublicRecordV1> {
    let mut native = devices
        .iter()
        .filter(|device| device.active && device.kind != DeviceKindV1::Webauthn);
    if let Some(wanted) = wanted {
        return native
            .find(|device| device.fingerprint == wanted)
            .context("no active native device has that fingerprint. See `sudo oshioki status`");
    }
    match (native.next(), native.next()) {
        (Some(device), None) => Ok(device),
        (None, _) => bail!("no native device is enrolled. Pair the Mac first"),
        (Some(_), Some(_)) => {
            bail!("more than one native device is enrolled. Choose one with --device")
        }
    }
}

fn remove(directory: &Path) -> Result<()> {
    let _guard = registry::LifecycleGuard::acquire(directory)?;
    match std::fs::remove_file(directory.join(FILE)) {
        Ok(()) => println!(
            "Removed the direct route. On the Mac, run `oshioki-agent direct remove {}`.",
            escape_for_terminal(&hostname())
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("This host has no direct route.");
        }
        Err(error) => return Err(error).with_context(|| format!("remove {FILE}")),
    }
    Ok(())
}

/// Connects and asks the Mac which host it takes this one for.
async fn probe(directory: &Path) -> Result<(String, String)> {
    let settings =
        load(directory)?.context("no direct route is set up. Run `sudo oshioki direct setup`")?;
    let to = settings.address.to_string();
    let registry = load_registry_from(directory)?;
    let device = registry
        .devices
        .iter()
        .find(|device| device.active && device.fingerprint == settings.device_fingerprint)
        .context("its device is no longer enrolled. Run `sudo oshioki direct setup` again")?;
    let deadline = Instant::now() + CONNECT_BUDGET + Duration::from_secs(1);
    let mut channel = open(&settings, device, deadline)
        .await
        .with_context(|| to.clone())?;
    let reply = timeout_at(deadline, async {
        send(&mut channel, &DirectControlV1::check()).await?;
        channel
            .receive(MAX_REPLY_BYTES)
            .await?
            .context("closed without an answer")
    })
    .await
    .context("no answer to the check")??;
    match DirectControlV1::parse(&reply) {
        Some(DirectControlV1::Ready { host, .. }) if host == hostname() => {
            Ok((to, escape_for_terminal(&device.label)))
        }
        Some(DirectControlV1::Ready { .. }) => bail!("{to}: {}", refusal(REFUSED_HOST)),
        Some(DirectControlV1::Refused { reason, .. }) => bail!("{to}: {}", refusal(&reason)),
        _ => bail!("{to}: unexpected answer to the check"),
    }
}

/// One line for `oshioki status`.
pub(super) async fn describe(directory: &Path) -> String {
    match probe(directory).await {
        Ok((to, label)) => format!("direct Mac {to} ({label}): ready"),
        Err(error) => format!("direct Mac, skipped: {error:#}"),
    }
}

#[cfg(test)]
mod tests;
