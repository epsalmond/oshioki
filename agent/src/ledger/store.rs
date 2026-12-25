//! The Ledger directory: private files, and one append-only file per UTC day.
//!
//! A day file is a run of frames, each a big-endian length and that many
//! sealed bytes. A crash can tear the last frame. Readers stop there, and the
//! next append cuts the torn end off first so later frames stay readable.
//!
//! Every name in the directory is fixed or a date, and only those names are
//! ever deleted.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use super::{crypto::SEAL_OVERHEAD, fault::Fault};

pub(super) const SECONDS_PER_DAY: i64 = 86_400;
const DAY_SUFFIX: &str = ".receipts";
const STAGING_SUFFIX: &str = ".tmp";
pub(super) const SETTINGS_FILE: &str = "settings.json";
pub(super) const KEY_FILE: &str = "history-key.json";

const PREFIX_BYTES: usize = 4;
/// A request is at most 256 KiB of JSON, so a receipt always fits.
pub(super) const MAX_SEALED_BYTES: usize = 1024 * 1024;
/// Bounds the disk a flood can use and the memory a read can take.
const MAX_DAY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PRIVATE_FILE_BYTES: u64 = 64 * 1024;

/// A UTC day, counted from the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Day(i64);

impl Day {
    pub(super) fn of(at: i64) -> Self {
        Self(at.div_euclid(SECONDS_PER_DAY))
    }

    /// Whether no moment of this day is in `window`.
    fn is_outside(self, window: Window) -> bool {
        let first = self.0.saturating_mul(SECONDS_PER_DAY);
        first.saturating_add(SECONDS_PER_DAY - 1) <= window.after || first > window.until
    }

    fn file_name(self) -> Option<String> {
        let date = time::OffsetDateTime::from_unix_timestamp(self.0.checked_mul(SECONDS_PER_DAY)?)
            .ok()?
            .date();
        Some(format!(
            "{:04}-{:02}-{:02}{DAY_SUFFIX}",
            date.year(),
            u8::from(date.month()),
            date.day()
        ))
    }

    /// Reads a name back, accepting exactly what [`Self::file_name`] writes.
    fn from_file_name(name: &str) -> Option<Self> {
        let mut parts = name.strip_suffix(DAY_SUFFIX)?.split('-');
        let year = parts.next()?.parse().ok()?;
        let month: u8 = parts.next()?.parse().ok()?;
        let day = parts.next()?.parse().ok()?;
        let date =
            time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
        let day = Self::of(date.midnight().assume_utc().unix_timestamp());
        (day.file_name()? == name).then_some(day)
    }
}

/// The moments whose receipts have not expired.
#[derive(Debug, Clone, Copy)]
pub(super) struct Window {
    /// Receipts at or before this are too old.
    pub(super) after: i64,
    /// Receipts later than this carry a date that cannot be right.
    pub(super) until: i64,
}

impl Window {
    pub(super) fn contains(self, at: i64) -> bool {
        at > self.after && at <= self.until
    }
}

#[derive(Clone)]
pub(super) struct Store {
    dir: PathBuf,
}

impl Store {
    pub(super) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Whether the directory exists. Anything else at its path is a fault, a
    /// link included: following one could write or delete somewhere else.
    pub(super) fn exists(&self) -> Result<bool, Fault> {
        let directory = |error: io::Error| Fault::Directory(error.kind());
        let metadata = match fs::symlink_metadata(&self.dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(directory(error)),
        };
        if !metadata.is_dir() {
            return Err(Fault::Directory(io::ErrorKind::NotADirectory));
        }
        if metadata.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700)).map_err(directory)?;
        }
        Ok(true)
    }

    fn create(&self) -> Result<(), Fault> {
        if !self.exists()? {
            DirBuilder::new()
                .mode(0o700)
                .create(&self.dir)
                .map_err(|error| Fault::Directory(error.kind()))?;
        }
        Ok(())
    }

    /// Appends one sealed record to its day, creating what is missing.
    pub(super) fn append(&self, day: Day, sealed: &[u8]) -> Result<(), Fault> {
        if sealed.len() > MAX_SEALED_BYTES {
            return Err(Fault::TooLarge);
        }
        let length = u32::try_from(sealed.len()).map_err(|_| Fault::TooLarge)?;
        self.create()?;
        let path = self.dir.join(day.file_name().ok_or(Fault::TooLarge)?);
        // The file is opened for every record. Receipts are rare, and a file
        // removed behind the agent's back must not swallow later ones.
        let mut file = open_private(&path)?;
        let end = valid_length(&mut file)?;
        let frame = [length.to_be_bytes().as_slice(), sealed].concat();
        if end.saturating_add(frame.len() as u64) > MAX_DAY_BYTES {
            return Err(Fault::TooLarge);
        }
        file.set_len(end)?;
        file.seek(SeekFrom::Start(end))?;
        file.write_all(&frame)?;
        Ok(())
    }

    /// Every day file present, oldest first.
    pub(super) fn days(&self) -> Result<Vec<Day>, Fault> {
        let mut days = Vec::new();
        if !self.exists()? {
            return Ok(days);
        }
        for entry in fs::read_dir(&self.dir)? {
            if let Some(day) = entry?.file_name().to_str().and_then(Day::from_file_name) {
                days.push(day);
            }
        }
        days.sort_unstable();
        Ok(days)
    }

    /// The sealed records of one day, up to the first incomplete frame.
    pub(super) fn read_day(&self, day: Day) -> Result<Vec<Vec<u8>>, Fault> {
        let name = day.file_name().ok_or(Fault::TooLarge)?;
        let Some(bytes) = read_regular(&self.dir.join(name), MAX_DAY_BYTES)? else {
            return Ok(Vec::new());
        };
        let mut frames = Vec::new();
        let mut rest = bytes.as_slice();
        while let Some((prefix, tail)) = rest.split_first_chunk::<PREFIX_BYTES>() {
            let Some((frame, tail)) =
                frame_length(*prefix).and_then(|length| tail.split_at_checked(length))
            else {
                break;
            };
            frames.push(frame.to_vec());
            rest = tail;
        }
        Ok(frames)
    }

    /// Deletes every day that is wholly outside `window`.
    pub(super) fn prune(&self, window: Window) -> Result<(), Fault> {
        self.delete_days(|day| day.is_outside(window))
    }

    pub(super) fn delete_all_days(&self) -> Result<(), Fault> {
        self.delete_days(|_| true)
    }

    /// Goes on past a file that will not delete, then reports the failure.
    fn delete_days(&self, matching: impl Fn(Day) -> bool) -> Result<(), Fault> {
        let mut result = Ok(());
        for day in self.days()?.into_iter().filter(|day| matching(*day)) {
            if let Some(name) = day.file_name()
                && let Err(fault) = self.delete(&name)
            {
                result = Err(fault);
            }
        }
        result
    }

    /// Reads a private file. `None` means it does not exist.
    pub(super) fn read_private(&self, name: &str) -> Result<Option<Vec<u8>>, Fault> {
        if !self.exists()? {
            return Ok(None);
        }
        read_regular(&self.dir.join(name), MAX_PRIVATE_FILE_BYTES)
    }

    /// Replaces a private file in one step, so a crash leaves the old one.
    pub(super) fn write_private(&self, name: &str, contents: &[u8]) -> Result<(), Fault> {
        self.create()?;
        let staging_name = format!("{name}{STAGING_SUFFIX}");
        self.delete(&staging_name)?;
        let staging = self.dir.join(staging_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&staging, self.dir.join(name))?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Deletes a private file and any half-written replacement.
    pub(super) fn delete_private(&self, name: &str) -> Result<(), Fault> {
        if !self.exists()? {
            return Ok(());
        }
        self.delete(name)?;
        self.delete(&format!("{name}{STAGING_SUFFIX}"))
    }

    fn delete(&self, name: &str) -> Result<(), Fault> {
        match fs::remove_file(self.dir.join(name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }
}

/// Opens a day file for appending. A path that is not a plain file is refused
/// before it is opened: opening a pipe would block the writer for good.
fn open_private(path: &Path) -> Result<File, Fault> {
    check_regular(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn read_regular(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, Fault> {
    if !check_regular(path)? {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    match File::open(path) {
        Ok(file) => file.take(limit).read_to_end(&mut bytes)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(Some(bytes))
}

/// Whether a plain file is at `path`. Anything else there is a fault.
fn check_regular(path: &Path) -> Result<bool, Fault> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(Fault::Disk(io::ErrorKind::InvalidInput)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// The length of the complete frames at the start of a day file.
fn valid_length(file: &mut File) -> Result<u64, Fault> {
    let length = file.metadata()?.len();
    let mut reader = io::BufReader::new(file);
    let mut end = 0_u64;
    let mut prefix = [0_u8; PREFIX_BYTES];
    loop {
        match reader.read_exact(&mut prefix) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(end),
            Err(error) => return Err(error.into()),
        }
        let Some(frame) = frame_length(prefix) else {
            return Ok(end);
        };
        let next = end.saturating_add((PREFIX_BYTES + frame) as u64);
        if next > length {
            return Ok(end);
        }
        reader.seek_relative(i64::try_from(frame).map_err(|_| Fault::TooLarge)?)?;
        end = next;
    }
}

/// A frame's length, or `None` if no sealed record can have it.
fn frame_length(prefix: [u8; PREFIX_BYTES]) -> Option<usize> {
    usize::try_from(u32::from_be_bytes(prefix))
        .ok()
        .filter(|length| (SEAL_OVERHEAD..=MAX_SEALED_BYTES).contains(length))
}
