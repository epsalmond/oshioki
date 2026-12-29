//! The Ledger's recorder: an encrypted, private history of what this device
//! did with each request.
//!
//! Recording is off until the user turns it on, and nothing in this version
//! offers a way to. While it is off no receipt is made and nothing is written.
//!
//! Three rules shape these modules:
//!
//! * **Approvals come first.** An approval lane hands a record to a bounded
//!   queue without waiting. A slow disk, a missing key or a full queue costs a
//!   receipt, never an approval. See [`Recorder`].
//! * **Nothing is stored in the clear.** Records are sealed to a history key
//!   that has its own Secure Enclave key, separate from the one that signs
//!   approvals. Without a usable key nothing is stored at all. File names hold
//!   a date and logs hold a [`Fault`] kind.
//! * **Reading needs a touch, writing does not.** [`Ledger::unlock`] is the
//!   only way to the secret half, and it is wiped with [`UnlockedLedger`].
//!
//! The Ledger is a convenience record, not evidence. Another process running
//! as the same user can delete these files, edit the settings, or append a
//! receipt that opens, because the public half of the history key has to be
//! readable. The one setting that must not be forged, `allow tmux`, carries a
//! tag. Restoring an older tagged settings file can still undo an opt-out.
//!
//! On all current macOS builds (not only unsigned or ad-hoc signed builds),
//! Touch-ID-gated Ledger reading and "what you see is what you sign" hold
//! against remote requesters, NATS peers, the server, and other local accounts
//! — not against other processes running as the same macOS user. Same-user
//! code can read the enclave key blob in `agent.json`, swap `history-key.json`
//! and edit `settings.json` (`recording`, `capture_commands`) to read *future*
//! receipts (already-sealed receipts remain unreadable without Touch ID), or
//! replace the user-owned `LaunchAgent` or `agent.sock`; a genuine Touch ID
//! touch is still required to sign any approval. Developer ID signing with
//! hardened runtime and entitlements (`scripts/mac/bundle-agent --sign`)
//! blocks `DYLD_INSERT_LIBRARIES` library injection and restricts the Data
//! Protection box-secret item, but does not yet isolate `agent.json` or Ledger
//! `history-key.json` / `settings.json` (which would require moving those keys
//! into a keychain access group).
//!
//! Expiry goes by this device's clock, and a wrong clock can only do so much.
//! One set back deletes nothing: receipts that then lie more than a day
//! ahead are hidden, counted in [`Activity::dated_ahead`], and back when the
//! clock is right. One set forward deletes what would have expired by that
//! date anyway, and nothing newer. What remains is that such an early deletion
//! is final, and that a receipt keeps the date it was made with. One made
//! while the clock ran ahead stays hidden until that date and expires counted
//! from it, so it can be kept for longer than the retention. One made while
//! the clock ran behind can expire early.
//!
//! One agent writes to a state directory at a time, as its socket enforces.
//! Two agents given separate sockets and one directory could damage each
//! other's receipts.

mod command_word;
mod crypto;
mod fault;
mod key;
mod outcome;
mod receipt;
mod recorder;
mod settings;
mod store;
#[cfg(test)]
mod tests;

use std::{
    path::Path,
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{self, TrySendError},
    },
    time::{Duration, Instant},
};

use tracing::warn;

#[cfg(target_os = "macos")]
pub use key::EnclaveBackend;
pub use {
    fault::Fault,
    key::{HistoryKeyBackend, ProtectedSecret, UnlockCanceller, UnlockError, Unsupported},
    outcome::{Decision, LocalOutcome, ReceiptOutcome},
    receipt::{
        Account, ActivityEntry, CapturedCommand, ClaimKey, ClaimedRequest, Delivery, DeliveryEvent,
        Executable, Lane, Receipt, ReceiptEdit, ReceiptUac, Transport,
    },
    recorder::{PendingReceipt, Recorder},
    settings::{MAX_RETENTION_DAYS, Settings},
};

use crypto::HistorySecret;
use key::HistoryKeypair;
use receipt::{Record, merge};
use recorder::{
    Clock, Handle, Inner, Job, KeySlot, QUEUE_CAPACITY, State, WAKE_INTERVAL, run_writer,
};
use store::{KEY_FILE, Store};

/// The Ledger's directory inside the agent state directory.
const LEDGER_DIR: &str = "ledger";

/// What can be shown without unlocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub recording: bool,
    /// Records lost since the agent started.
    pub dropped: u64,
    /// The current problem, if there is one.
    pub fault: Option<Fault>,
    /// The retention the user chose is not known, because the settings cannot
    /// be read or were lost. Nothing is recorded, and only receipts older than
    /// [`MAX_RETENTION_DAYS`] are deleted. It ends when the settings can be
    /// read, or with [`UnlockedLedger::set_retention_days`] or
    /// [`Ledger::reset`].
    pub deletion_paused: bool,
}

/// The locked Ledger. Clones share one writer thread, which ends with the
/// last of them.
///
/// Every method here may wait for the disk, and [`Self::unlock`] waits for the
/// user, so call them off the async runtime.
#[derive(Clone)]
pub struct Ledger(Handle);

impl Ledger {
    /// Opens the Ledger under the agent state directory and starts its writer.
    ///
    /// This touches no file. The writer thread loads the settings, so a slow
    /// disk cannot hold up the agent, and a fault there leaves recording off.
    /// `None` means the thread could not start, which is logged.
    pub fn start(state_dir: &Path) -> Option<Self> {
        Self::start_with(
            state_dir,
            key::platform_backend(),
            Arc::new(|| time::OffsetDateTime::now_utc().unix_timestamp()),
        )
    }

    /// Opens the Ledger with another history key backend. For tests.
    pub fn start_with_backend(
        state_dir: &Path,
        backend: Arc<dyn HistoryKeyBackend>,
    ) -> Option<Self> {
        Self::start_with(
            state_dir,
            backend,
            Arc::new(|| time::OffsetDateTime::now_utc().unix_timestamp()),
        )
    }

    fn start_with(
        state_dir: &Path,
        backend: Arc<dyn HistoryKeyBackend>,
        clock: Clock,
    ) -> Option<Self> {
        let store = Store::new(state_dir.join(LEDGER_DIR));
        let inner = Arc::new(Inner::new(store, backend, clock));
        let (sender, jobs) = mpsc::sync_channel(QUEUE_CAPACITY);
        let writer = Arc::clone(&inner);
        let started = std::thread::Builder::new()
            .name("ledger".into())
            .spawn(move || run_writer(&writer, &jobs, WAKE_INTERVAL));
        if started.is_err() {
            warn!(kind = "thread", "history fault; approvals are not affected");
            return None;
        }
        Some(Self(Handle {
            inner,
            jobs: sender,
        }))
    }

    /// The handle approval lanes record through.
    pub fn recorder(&self) -> Recorder {
        Recorder::new(self.0.clone())
    }

    pub fn status(&self) -> Status {
        let state = self.0.inner.state();
        Status {
            recording: self.0.inner.is_recording(),
            dropped: self.0.inner.dropped(),
            fault: state.fault,
            deletion_paused: state.settings.retention_days().is_none(),
        }
    }

    /// Whether the settings file claims the Ledger may open inside tmux.
    ///
    /// Anyone who can edit the file can make this true. Use it only to refuse
    /// early. After unlocking, [`Settings::allow_tmux`] is the answer.
    pub fn claims_tmux_allowed(&self) -> bool {
        self.0.inner.state().settings.allow_tmux
    }

    /// Waits until records already queued are written or dropped, so a viewer
    /// can show the request that just ended. `false` means time ran out.
    pub fn settle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (done, settled) = mpsc::sync_channel(1);
        while let Err(error) = self.0.jobs.try_send(Job::Settle(done.clone())) {
            if matches!(error, TrySendError::Disconnected(_)) || Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        settled
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }

    /// Makes sure there is a history key, creating the first one. This needs
    /// no touch, deletes expired days and re-reads the key file.
    ///
    /// Receipts with no key to open them give [`UnlockError::Unusable`]
    /// instead of a new key, so history is never abandoned silently.
    pub fn prepare(&self) -> Result<(), UnlockError> {
        let inner = &self.0.inner;
        let mut state = inner.state();
        if let Err(fault) = inner.load(&mut state) {
            state.fault = Some(fault);
            return Err(fault.into());
        }
        match &state.key {
            KeySlot::Ready(_) => Ok(()),
            KeySlot::Corrupt => Err(UnlockError::Unusable),
            KeySlot::Absent if !state.store.days()?.is_empty() => Err(UnlockError::Unusable),
            KeySlot::Absent => Ok(self.create_key(&mut state)?),
        }
    }

    fn create_key(&self, state: &mut State) -> Result<(), Fault> {
        let key = HistoryKeypair::create(self.0.inner.backend.as_ref())?;
        state.store.write_private(KEY_FILE, &key.encode()?)?;
        state.key = KeySlot::Ready(key);
        Ok(())
    }

    /// Unlocks the history with one touch. `reason` completes "Oshioki is
    /// trying to ..." on the sheet.
    ///
    /// Blocks until the touch, a refusal or `canceller`. No lock is held
    /// meanwhile, so recording goes on.
    pub fn unlock(
        &self,
        reason: &str,
        canceller: &UnlockCanceller,
    ) -> Result<UnlockedLedger, UnlockError> {
        self.prepare_unlock()?.open(reason, canceller, |_, _| true)
    }

    /// Captures the key before reserving a biometric attempt.
    pub(crate) fn prepare_unlock(&self) -> Result<PreparedUnlock, UnlockError> {
        self.prepare()?;
        let KeySlot::Ready(key) = self.0.inner.state().key.clone() else {
            return Err(UnlockError::Unusable);
        };
        Ok(PreparedUnlock {
            ledger: self.clone(),
            key,
        })
    }

    /// Turns recording off and discards what is still queued. Once this
    /// returns, no request from before it is written. It needs no unlock,
    /// because it can only make the Ledger keep less.
    ///
    /// Recording is off for this run even when saving the setting fails.
    /// Nothing is deleted, whatever state the settings were in.
    pub fn stop_recording(&self) -> Result<(), Fault> {
        let mut state = self.0.inner.state();
        state.stopped_for_run = true;
        self.0.inner.change_settings(&mut state, |settings| {
            settings.recording = false;
            Ok(())
        })
    }

    /// Deletes all history and the history key, then makes a new key. For
    /// history that can no longer be unlocked; confirm with the user first.
    ///
    /// Recording, retention and capture stay as set, and a retention that was
    /// lost goes back to the default. Permission for tmux is withdrawn, and
    /// tags made with the old key no longer verify. The agent's identity is
    /// not touched.
    pub fn reset(&self) -> Result<(), Fault> {
        let inner = &self.0.inner;
        let mut state = inner.state();
        inner.void_queue();
        state.store.delete_all_days()?;
        state.store.delete_private(KEY_FILE)?;
        state.key = KeySlot::Absent;
        inner.change_settings(&mut state, |settings| {
            settings.refuse_tmux();
            settings.default_retention();
            Ok(())
        })?;
        self.create_key(&mut state)?;
        state.fault = None;
        Ok(())
    }
}

pub(crate) struct PreparedUnlock {
    ledger: Ledger,
    key: HistoryKeypair,
}

impl PreparedUnlock {
    pub(crate) fn open(
        self,
        reason: &str,
        canceller: &UnlockCanceller,
        ended: impl FnOnce(bool, bool) -> bool,
    ) -> Result<UnlockedLedger, UnlockError> {
        let inner = &self.ledger.0.inner;
        let (result, touched) = self.key.open(inner.backend.as_ref(), reason, canceller);
        // The context is gone. Release the prompt gate before checking the
        // key against shared recorder state, which can be stalled on disk.
        if !ended(result.is_ok(), touched) {
            return Err(UnlockError::Cancelled);
        }
        let secret = result?;
        let current = matches!(&inner.state().key, KeySlot::Ready(now) if *now == self.key);
        if !current || canceller.is_cancelled() {
            return Err(UnlockError::Cancelled);
        }
        Ok(UnlockedLedger {
            ledger: self.ledger,
            secret: Mutex::new(Some(secret)),
        })
    }
}

/// Everything an unlocked viewer lists.
#[derive(Debug)]
pub struct Activity {
    /// Newest first, one per request, without expired ones.
    pub entries: Vec<ActivityEntry>,
    /// Requests left out of `entries` because their receipt is dated more than
    /// a day ahead. They are kept, and appear once the clock reaches them.
    pub dated_ahead: usize,
    /// Stored records that did not open with this key or made no sense, and
    /// whole days that could not be read, each counted once.
    pub unreadable: usize,
    pub truncated: bool,
}

/// The unlocked Ledger. Dropping it wipes the history secret; the receipts it
/// returned are the caller's to drop.
///
/// This is proof of a past touch, not a flag, so hold it for one viewer only.
pub struct UnlockedLedger {
    ledger: Ledger,
    secret: Mutex<Option<HistorySecret>>,
}

impl UnlockedLedger {
    /// Wipes the secret even when an activity job still holds the handle.
    /// Reading the disk never holds this lock.
    pub fn revoke(&self) {
        self.secret
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    /// Reads all receipts that have not expired.
    pub fn activity(&self) -> Result<Activity, Fault> {
        self.activity_with_limit(usize::MAX)
    }

    pub(crate) fn activity_with_limit(&self, mut bytes_left: usize) -> Result<Activity, Fault> {
        let inner = &self.ledger.0.inner;
        let (store, window) = {
            let state = inner.state();
            (state.store.clone(), inner.window(&state))
        };
        // Read without the lock, so a long history does not stall the writer.
        let mut records = Vec::new();
        let mut unreadable = 0;
        let mut days = store.days()?;
        days.sort_unstable_by(|left, right| right.cmp(left));
        let mut truncated = false;
        'days: for day in days {
            let Ok(day) = store.read_day(day) else {
                unreadable += 1;
                continue;
            };
            for sealed in day.into_iter().rev() {
                let Some(left) = bytes_left.checked_sub(sealed.len()) else {
                    truncated = true;
                    break 'days;
                };
                bytes_left = left;
                if self
                    .secret
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_none()
                {
                    return Err(Fault::KeyUnusable);
                }
                match self.open(&sealed) {
                    Some(record) => records.push(record),
                    None => unreadable += 1,
                }
            }
        }
        // Merge equal-ranked replacement records in chronological append
        // order even though the viewer collected the newest frames first.
        records.reverse();
        let (entries, dated_ahead) = merge(records, window);
        Ok(Activity {
            entries,
            dated_ahead,
            unreadable,
            truncated,
        })
    }

    fn open(&self, sealed: &[u8]) -> Option<Record> {
        let plaintext = self
            .secret
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()?
            .open(sealed)?;
        serde_json::from_slice(&plaintext).ok()
    }

    /// The settings, with the tmux permission checked against its tag.
    pub fn settings(&self) -> Settings {
        let state = self.ledger.0.inner.state();
        let secret = self.secret.lock().unwrap_or_else(PoisonError::into_inner);
        secret
            .as_ref()
            .map_or_else(Settings::default, |secret| state.settings.verified(secret))
    }

    /// Turning it on gives [`Fault::RetentionNotSet`] while deletion is
    /// paused: have the user choose a retention first.
    pub fn set_recording(&self, recording: bool) -> Result<(), Fault> {
        self.change(|settings, _| {
            settings.recording = recording;
            Ok(())
        })
    }

    /// Sets how many days receipts are kept, from 1 to [`MAX_RETENTION_DAYS`].
    /// A shorter time deletes whole expired days at once.
    pub fn set_retention_days(&self, days: u16) -> Result<(), Fault> {
        self.change(|settings, _| {
            settings.set_retention_days(days);
            Ok(())
        })?;
        let inner = &self.ledger.0.inner;
        inner.prune(&mut inner.state());
        Ok(())
    }

    /// Turns storing arguments and directories on or off for new receipts.
    pub fn set_capture_commands(&self, capture: bool) -> Result<(), Fault> {
        self.change(|settings, _| {
            settings.capture_commands = capture;
            Ok(())
        })
    }

    /// Allows or refuses the Ledger inside tmux. Allowing it stores a tag that
    /// only an unlocked Ledger can make.
    pub fn set_allow_tmux(&self, allow: bool) -> Result<(), Fault> {
        self.change(|settings, secret| {
            if allow {
                settings.allow_tmux(secret)
            } else {
                settings.refuse_tmux();
                Ok(())
            }
        })
    }

    /// Deletes all receipts, and discards those still queued. The key and the
    /// settings stay. Confirm with the user first.
    pub fn delete_history(&self) -> Result<(), Fault> {
        let inner = &self.ledger.0.inner;
        let state = inner.state();
        inner.void_queue();
        state.store.delete_all_days()
    }

    fn change(
        &self,
        change: impl FnOnce(&mut settings::SettingsFile, &HistorySecret) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        let inner = &self.ledger.0.inner;
        let mut state = inner.state();
        inner.change_settings(&mut state, |settings| {
            let secret = self.secret.lock().unwrap_or_else(PoisonError::into_inner);
            change(settings, secret.as_ref().ok_or(Fault::KeyUnusable)?)
        })
    }
}
