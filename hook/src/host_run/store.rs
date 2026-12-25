use super::{Disposition, Principal};
use anyhow::{Context as _, Result, ensure};
use base64::engine::general_purpose::STANDARD;
use nix::fcntl::{Flock, FlockArg};
use oshioki_protocol::RequestV1;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use uuid::Uuid;

pub(super) const RETAINED_BYTES: usize = 256 * 1024;
const RETAINED_RESULTS: usize = 64;
const RESULT_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_RESULT_BYTES: u64 = 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Capture {
    #[serde(with = "base64_bytes")]
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
}

impl Capture {
    pub(super) fn record(&mut self, chunk: &[u8]) {
        let length = chunk.len().min(RETAINED_BYTES - self.bytes.len());
        self.bytes.extend_from_slice(&chunk[..length]);
        self.truncated |= length != chunk.len();
    }
}

mod base64_bytes {
    use super::{Deserialize, STANDARD};
    use base64::Engine as _;
    use serde::{Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(deserializer)?)
            .map_err(D::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct ResultRecord {
    pub(super) owner: Principal,
    pub(super) request: RequestV1,
    pub(super) approved: bool,
    pub(super) started_at: Option<i64>,
    pub(super) finished_at: i64,
    pub(super) disposition: Disposition,
    pub(super) exit_code: i32,
    pub(super) stdout: Capture,
    pub(super) stderr: Capture,
}

pub(super) struct Store {
    directory: PathBuf,
    _lock: Flock<File>,
    pub(super) changed: tokio::sync::Notify,
}

pub(super) fn check_host_directory(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "expected an absolute host directory");
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)?;
        ensure!(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "the directory and its ancestors must be root-owned and protected from writes"
        );
    }
    Ok(())
}

impl Store {
    pub(super) fn open(directory: PathBuf) -> Result<Self> {
        check_host_directory(&directory)?;
        ensure!(
            fs::metadata(&directory)?.mode() & 0o777 == 0o700,
            "the result directory must be mode 0700"
        );
        Self::lock(directory)
    }

    pub(super) fn lock(directory: PathBuf) -> Result<Self> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .truncate(false)
            .open(directory.join(".lock"))?;
        let lock = Flock::lock(lock, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| error)
            .context("lock the dedicated host-run result store")?;
        // Only this process can now have an active write. Remove temporary
        // files left by service loss before they count against retention.
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(id) = name.strip_suffix(".new")
                && Uuid::parse_str(id).is_ok()
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Self {
            directory,
            _lock: lock,
            changed: tokio::sync::Notify::new(),
        })
    }

    pub(super) fn put(&self, result: &ResultRecord) -> Result<()> {
        let id = Uuid::parse_str(&result.request.request_id)?;
        let temporary = self.directory.join(format!("{id}.new"));
        let final_path = self.result_path(id);
        let bytes = serde_json::to_vec(result)?;
        ensure!(
            bytes.len() as u64 <= MAX_RESULT_BYTES,
            "result exceeds storage limit"
        );
        let outcome: Result<()> = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, final_path)?;
            File::open(&self.directory)?.sync_all()?;
            Ok(())
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(temporary);
        }
        outcome
    }

    pub(super) fn get(&self, id: Uuid, owner: &Principal) -> Result<ResultRecord> {
        let file = File::open(self.result_path(id)).context("result unavailable")?;
        let modified = file.metadata()?.modified()?;
        ensure!(expires(modified)? > SystemTime::now(), "result unavailable");
        let record: ResultRecord = serde_json::from_reader(file.take(MAX_RESULT_BYTES))?;
        ensure!(&record.owner == owner, "result unavailable");
        Ok(record)
    }

    pub(super) fn prune(&self) -> Result<Option<Duration>> {
        let now = SystemTime::now();
        let mut retained = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "json")
                || path
                    .file_stem()
                    .and_then(|id| Uuid::parse_str(id.to_str()?).ok())
                    .is_none()
            {
                continue;
            }
            let expiry = expires(entry.metadata()?.modified()?)?;
            if expiry <= now {
                fs::remove_file(path)?;
            } else {
                retained.push((expiry, path));
            }
        }
        retained.sort_unstable();
        let remove = retained.len().saturating_sub(RETAINED_RESULTS);
        for (_, path) in &retained[..remove] {
            fs::remove_file(path)?;
        }
        Ok(retained
            .get(remove)
            .map(|(expiry, _)| expiry.duration_since(now).unwrap_or_default()))
    }

    fn result_path(&self, id: Uuid) -> PathBuf {
        self.directory.join(format!("{id}.json"))
    }
}

fn expires(modified: SystemTime) -> Result<SystemTime> {
    modified
        .checked_add(RESULT_LIFETIME)
        .context("invalid result time")
}
