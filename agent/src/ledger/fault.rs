//! Why the Ledger could not do something, in a form that is safe to log.

use std::{fmt, io};

/// A Ledger failure. It carries no path, no request field and no error text,
/// so any of these may be logged or shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The Ledger directory is not a directory this agent can use.
    Directory(io::ErrorKind),
    /// The settings file is unreadable. Recording stays off, and
    /// [`super::Ledger::stop_recording`] replaces the file. The retention is
    /// then still to be chosen.
    Settings,
    /// Recording needs a retention, and the one the user chose was lost.
    RetentionNotSet,
    /// There is no history key, so nothing can be encrypted or stored.
    KeyMissing,
    /// The history key file or the key itself cannot be used. Only
    /// [`super::Ledger::reset`] recovers from this.
    KeyUnusable,
    /// This device has no Secure Enclave to protect a history key with.
    KeyUnsupported,
    /// Creating a history key failed.
    KeyCreate,
    /// Encrypting a record failed.
    Seal,
    /// Reading or writing a Ledger file failed.
    Disk(io::ErrorKind),
    /// A record or a day's file is over its size limit.
    TooLarge,
    /// The writer was busy, so a record was dropped rather than waited for.
    QueueFull,
}

impl Fault {
    /// A fixed name for logs.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Directory(_) => "directory",
            Self::Settings => "settings",
            Self::RetentionNotSet => "retention-not-set",
            Self::KeyMissing => "key-missing",
            Self::KeyUnusable => "key-unusable",
            Self::KeyUnsupported => "key-unsupported",
            Self::KeyCreate => "key-create",
            Self::Seal => "seal",
            Self::Disk(_) => "disk",
            Self::TooLarge => "too-large",
            Self::QueueFull => "queue-full",
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(kind) | Self::Disk(kind) => {
                write!(formatter, "{} ({kind})", self.kind())
            }
            _ => formatter.write_str(self.kind()),
        }
    }
}

impl std::error::Error for Fault {}

impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Self {
        Self::Disk(error.kind())
    }
}
