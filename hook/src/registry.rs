//! Hook-local registry transactions. Wire records and signed bytes are unchanged.
use anyhow::{Context as _, Result, bail};
use nix::fcntl::{Flock, FlockArg};
use oshioki_protocol::{DevicePublicRecordV1, DeviceRegistryV1, VERSION_V1};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::Path,
    time::Duration,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct LocalRegistry {
    #[serde(flatten)]
    pub registry: DeviceRegistryV1,
    // Local only: any revoke invalidates every outstanding recipient snapshot.
    // Retained after cleanup to fence identical-key remove/re-enroll (ABA).
    #[serde(default)]
    pub revocation_epoch: u64,
}

#[derive(Debug)]
pub(super) struct Busy(pub &'static str);
impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is busy; retry the operation", self.0)
    }
}
impl std::error::Error for Busy {}

fn protected(metadata: &fs::Metadata, directory: bool) -> Result<()> {
    if metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        bail!("registry path must be owner-controlled with no group/other permissions");
    }
    Ok(())
}

// Separate stable files: devices.json is atomically renamed, these never are.
// Lock order is lifecycle -> registry. Decisions acquire registry only.
fn lock(directory: &Path, name: &'static str) -> Result<Flock<fs::File>> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    let parent = options.open(directory).context("open registry directory")?;
    protected(&parent.metadata()?, true)?;
    let path_metadata = fs::symlink_metadata(directory)?;
    protected(&path_metadata, true)?;
    let opened = parent.metadata()?;
    if (opened.dev(), opened.ino()) != (path_metadata.dev(), path_metadata.ino()) {
        bail!("registry directory changed while opening");
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join(name))
        .context("open registry lock")?;
    let metadata = file.metadata()?;
    protected(&metadata, false)?;
    // Hardlinks could join an unrelated lock domain and are never needed.
    if metadata.nlink() != 1 {
        bail!("registry lock must have one link");
    }
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| {
        if error == nix::errno::Errno::EWOULDBLOCK {
            anyhow::Error::new(Busy(name))
        } else {
            anyhow::Error::new(error).context("lock registry state")
        }
    })
}

pub(super) struct LifecycleGuard {
    _lock: Flock<fs::File>,
}
impl LifecycleGuard {
    pub fn acquire(directory: &Path) -> Result<Self> {
        Ok(Self {
            _lock: lock(directory, ".devices-lifecycle.lock")?,
        })
    }
}

// Read only under the lifecycle lock. A missing key must never delay local revoke.
pub(super) fn owner_secret(directory: &Path) -> Result<Option<oshioki_protocol::OwnerSecret>> {
    private_json(directory, "owner.json")
}

/// Reads a file that holds a secret. Refuses one that anybody else could have
/// written or read, and never repeats its contents in an error.
pub(super) fn private_json<T: serde::de::DeserializeOwned>(
    directory: &Path,
    name: &str,
) -> Result<Option<T>> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join(name))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("open {name}")),
    };
    let metadata = file.metadata()?;
    protected(&metadata, false)?;
    if metadata.nlink() != 1 || metadata.mode() & 0o777 != 0o600 {
        bail!("{name} must be a private 0600 file with one link");
    }
    serde_json::from_reader(file)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("invalid {name}"))
}

pub(super) fn enrollment_owner(directory: &Path) -> Result<oshioki_protocol::OwnerSecret> {
    let _guard = LifecycleGuard::acquire(directory)?;
    if let Some(secret) = owner_secret(directory)? {
        return Ok(secret);
    }
    let secret = oshioki_protocol::OwnerSecret(rand::random());
    super::atomic_write_json(&directory.join("owner.json"), &secret, 0o600)?;
    Ok(secret)
}

pub(super) struct Transaction<'a> {
    directory: &'a Path,
    _lock: Flock<fs::File>,
}
/// How long a sudo decision waits for another process's registry
/// transaction before calling the registry unavailable. Writers hold the lock
/// only for a load and an atomic rename, never across network I/O, so this
/// is contention between concurrent sudo invocations, not a stuck writer.
pub(super) const DECISION_LOCK_BUDGET: Duration = Duration::from_secs(2);
const DECISION_LOCK_RETRY: Duration = Duration::from_millis(25);

impl<'a> Transaction<'a> {
    pub fn acquire(directory: &'a Path) -> Result<Self> {
        Ok(Self {
            directory,
            _lock: lock(directory, ".devices.lock")?,
        })
    }
    /// [`Self::acquire`] for the sudo decision paths, retrying only [`Busy`]
    /// until [`DECISION_LOCK_BUDGET`] runs out, so two concurrent invocations
    /// do not turn lock contention into a failure. The wait is an async sleep:
    /// the PAM liveness watch and the decision deadline keep running while it
    /// waits. Every other error returns at once, and the caller still loads
    /// and checks the state it finds under the lock, so waiting never skips a
    /// revocation that committed first.
    pub async fn acquire_for_decision(directory: &'a Path) -> Result<Self> {
        let give_up = tokio::time::Instant::now() + DECISION_LOCK_BUDGET;
        loop {
            match Self::acquire(directory) {
                Err(error)
                    if error.downcast_ref::<Busy>().is_some()
                        && tokio::time::Instant::now() < give_up =>
                {
                    tokio::time::sleep(DECISION_LOCK_RETRY).await;
                }
                result => return result,
            }
        }
    }
    pub fn load(&self) -> Result<LocalRegistry> {
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join("devices.json"))
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(LocalRegistry {
                    registry: DeviceRegistryV1 {
                        version: VERSION_V1,
                        devices: Vec::new(),
                    },
                    revocation_epoch: 0,
                });
            }
            Err(error) => return Err(error).context("read device registry"),
        };
        protected(&file.metadata()?, false)?;
        let state: LocalRegistry =
            serde_json::from_reader(file).context("parse device registry")?;
        state.registry.validate()?;
        Ok(state)
    }
    pub fn write(&self, state: &LocalRegistry) -> Result<()> {
        state.registry.validate()?;
        super::atomic_write_json(&self.directory.join("devices.json"), state, 0o600)
    }
}

// Free-function adapter keeps all transaction lifetimes late-bound for the
// injected writer seam; an inherent method item binds its self lifetime early.
pub(super) fn persist(transaction: &Transaction<'_>, state: &LocalRegistry) -> Result<()> {
    transaction.write(state)
}

pub(super) fn snapshot(directory: &Path) -> Result<LocalRegistry> {
    Transaction::acquire(directory)?.load()
}

/// The recipient snapshot a sudo decision starts from, waiting briefly for a
/// concurrent registry transaction instead of failing on it.
pub(super) async fn decision_snapshot(directory: &Path) -> Result<LocalRegistry> {
    Transaction::acquire_for_decision(directory).await?.load()
}

fn same_credential(a: &DevicePublicRecordV1, b: &DevicePublicRecordV1) -> bool {
    a.version == b.version
        && a.kind == b.kind
        && a.fingerprint == b.fingerprint
        && a.credential_id == b.credential_id
        && a.credential_public_key == b.credential_public_key
        && a.box_public_key == b.box_public_key
}

pub(super) fn same_identity(a: &DevicePublicRecordV1, b: &DevicePublicRecordV1) -> bool {
    same_credential(a, b) && a.api_token_hash == b.api_token_hash
}

pub(super) const SOFTWARE_EXCLUDED: &str = "Software devices cannot approve commands because the managed passwordless rule at /etc/sudoers.d/oshioki exists or cannot be checked.";

/// Only a definitely absent managed grant permits a software approval.
/// Never follow an unexpected link or take a sudoers path from the caller.
pub(super) fn requires_hardware(directory: &Path) -> bool {
    #[cfg(not(test))]
    let path = {
        let _ = directory;
        Path::new("/etc/sudoers.d/oshioki")
    };
    #[cfg(test)]
    let path = directory.join("sudoers.d/oshioki");
    !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

// Validate a proposed direct enrollment without changing the live list of
// recipients. Do not hold a registry transaction across network I/O.
pub(super) fn check_pin(directory: &Path, device: &DevicePublicRecordV1) -> Result<()> {
    prepare_pin(&mut snapshot(directory)?, device)
}

// Re-read under the transaction so a concurrent approval's counter is preserved.
pub(super) fn pin(directory: &Path, device: &DevicePublicRecordV1) -> Result<()> {
    let transaction = Transaction::acquire(directory)?;
    let mut state = transaction.load()?;
    prepare_pin(&mut state, device)?;
    transaction.write(&state)
}

fn prepare_pin(state: &mut LocalRegistry, device: &DevicePublicRecordV1) -> Result<()> {
    device.validate()?;
    if !device.active {
        bail!("cannot pin an inactive device");
    }
    if state.registry.devices.iter().any(|stored| {
        stored.credential_id == device.credential_id && stored.fingerprint != device.fingerprint
    }) {
        bail!("credential id is already enrolled under another record");
    }
    let mut device = device.clone();
    if let Some(stored) = state
        .registry
        .devices
        .iter()
        .find(|stored| stored.fingerprint == device.fingerprint)
    {
        if !stored.active {
            bail!("device revocation is pending; retry revoke before enrolling or pinning");
        }
        if same_credential(stored, &device) {
            device.sign_count = device.sign_count.max(stored.sign_count);
        }
    }
    state
        .registry
        .devices
        .retain(|stored| stored.fingerprint != device.fingerprint);
    state.registry.devices.push(device);
    Ok(())
}

#[derive(Debug)]
pub(super) enum GateError {
    Host(anyhow::Error),
    Denied(&'static str),
}

pub(super) async fn authorize(
    directory: &Path,
    device: &DevicePublicRecordV1,
    epoch: u64,
    expires_at: i64,
    observed: Option<u32>,
    warning_only: bool,
) -> std::result::Result<(), GateError> {
    let transaction = Transaction::acquire_for_decision(directory)
        .await
        .map_err(GateError::Host)?;
    authorize_in(
        &transaction,
        device,
        epoch,
        expires_at,
        observed,
        warning_only,
        super::now,
        persist,
    )
}

/// The gate with an injected clock and writer, acquiring without waiting.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn authorize_with(
    directory: &Path,
    device: &DevicePublicRecordV1,
    epoch: u64,
    expires_at: i64,
    observed: Option<u32>,
    warning_only: bool,
    clock: impl FnOnce() -> i64,
    write: impl FnOnce(&Transaction<'_>, &LocalRegistry) -> Result<()>,
) -> std::result::Result<(), GateError> {
    let transaction = Transaction::acquire(directory).map_err(GateError::Host)?;
    authorize_in(
        &transaction,
        device,
        epoch,
        expires_at,
        observed,
        warning_only,
        clock,
        write,
    )
}

/// The final-authorization checks, under a registry lock the caller holds.
#[allow(clippy::too_many_arguments)]
fn authorize_in(
    transaction: &Transaction<'_>,
    device: &DevicePublicRecordV1,
    epoch: u64,
    expires_at: i64,
    observed: Option<u32>,
    warning_only: bool,
    clock: impl FnOnce() -> i64,
    write: impl FnOnce(&Transaction<'_>, &LocalRegistry) -> Result<()>,
) -> std::result::Result<(), GateError> {
    let mut state = transaction.load().map_err(GateError::Host)?;
    if epoch != state.revocation_epoch {
        return Err(GateError::Denied(
            "request predates local device revocation",
        ));
    }
    let stored = state
        .registry
        .devices
        .iter_mut()
        .find(|stored| stored.active && same_identity(stored, device))
        .ok_or(GateError::Denied(
            "request credential is revoked, missing, or replaced",
        ))?;
    // The installer may have enabled passwordless sudo while the user answered.
    if !oshioki_protocol::auth_v1::is_hardware_auth_device(stored)
        && requires_hardware(transaction.directory)
    {
        return Err(GateError::Host(anyhow::anyhow!(SOFTWARE_EXCLUDED)));
    }
    if expires_at <= clock() {
        return Err(GateError::Denied("request expired at final authorization"));
    }
    // This locked gate orders authorization against durable inactive commits;
    // it cannot cancel an execution authorized before a later revoke.
    if let Some(observed) = observed {
        if observed != 0 && observed <= stored.sign_count && stored.sign_count != 0 {
            tracing::warn!(fingerprint=%stored.fingerprint, stored=stored.sign_count, observed, "authenticator signature counter regressed");
        }
        if observed > stored.sign_count {
            stored.sign_count = observed;
            if let Err(error) = write(transaction, &state) {
                if !warning_only {
                    return Err(GateError::Host(error));
                }
                tracing::warn!(fingerprint=%device.fingerprint, error=%format!("{error:#}"), "sign count was not persisted");
            }
        }
    }
    Ok(())
}
