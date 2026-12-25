//! The settings file. It is plain JSON and holds nothing private.

use oshioki_protocol::{decode_base64url, encode_base64url};
use serde::{Deserialize, Serialize};

use super::{crypto::HistorySecret, fault::Fault};

const SETTINGS_VERSION: u8 = 1;
pub(super) const DEFAULT_RETENTION_DAYS: u16 = 7;
/// The longest retention a user can choose.
pub const MAX_RETENTION_DAYS: u16 = 365;

/// The settings an unlocked Ledger shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub recording: bool,
    pub retention_days: u16,
    /// Whether receipts keep arguments and the working directory.
    pub capture_commands: bool,
    /// Whether the user allowed the Ledger inside tmux. True only when the tag
    /// beside the setting was made with this history key.
    pub allow_tmux: bool,
}

/// The settings as stored. Every field but the version has a default, and the
/// defaults record nothing.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SettingsFile {
    version: u8,
    #[serde(default)]
    pub(super) recording: bool,
    #[serde(default = "default_retention_days")]
    retention_days: u16,
    #[serde(default)]
    pub(super) capture_commands: bool,
    /// Not to be believed on its own: anyone who can edit the file can set it.
    #[serde(default)]
    pub(super) allow_tmux: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow_tmux_tag: Option<String>,
}

fn default_retention_days() -> u16 {
    DEFAULT_RETENTION_DAYS
}

impl Default for SettingsFile {
    fn default() -> Self {
        Self {
            version: SETTINGS_VERSION,
            recording: false,
            retention_days: DEFAULT_RETENTION_DAYS,
            capture_commands: false,
            allow_tmux: false,
            allow_tmux_tag: None,
        }
    }
}

impl SettingsFile {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Fault> {
        serde_json::from_slice(bytes)
            .ok()
            .filter(|settings: &Self| settings.version == SETTINGS_VERSION)
            .ok_or(Fault::Settings)
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, Fault> {
        serde_json::to_vec_pretty(self).map_err(|_| Fault::Settings)
    }

    /// The retention in force. A hand-edited value is held to the range.
    pub(super) fn retention_days(&self) -> u16 {
        self.retention_days.clamp(1, MAX_RETENTION_DAYS)
    }

    pub(super) fn set_retention_days(&mut self, days: u16) {
        self.retention_days = days.clamp(1, MAX_RETENTION_DAYS);
    }

    pub(super) fn allow_tmux(&mut self, secret: &HistorySecret) -> Result<(), Fault> {
        self.allow_tmux_tag = Some(encode_base64url(&secret.tag_allow_tmux()?));
        self.allow_tmux = true;
        Ok(())
    }

    pub(super) fn refuse_tmux(&mut self) {
        self.allow_tmux = false;
        self.allow_tmux_tag = None;
    }

    /// The settings with the tmux flag checked against its tag.
    pub(super) fn verified(&self, secret: &HistorySecret) -> Settings {
        let tagged = self
            .allow_tmux_tag
            .as_deref()
            .and_then(|tag| decode_base64url(tag).ok())
            .is_some_and(|tag| secret.verify_allow_tmux(&tag));
        Settings {
            recording: self.recording,
            retention_days: self.retention_days(),
            capture_commands: self.capture_commands,
            allow_tmux: self.allow_tmux && tagged,
        }
    }
}
