//! The path from an approval lane to the disk.
//!
//! An approval lane only copies fields and calls `try_send`. Encryption and
//! every file operation happen on one writer thread. When that thread cannot
//! keep up or cannot write, the record is dropped and counted: no Ledger
//! problem is ever returned to, or waited for by, an approval.

use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender},
    },
    time::Duration,
};

use tracing::warn;
use zeroize::Zeroizing;

use super::{
    crypto,
    fault::Fault,
    key::{HistoryKeyBackend, HistoryKeypair},
    outcome::ReceiptOutcome,
    receipt::{ClaimedRequest, DeliveryEvent, Record, Transport, Window},
    settings::{MAX_RETENTION_DAYS, SettingsFile},
    store::{Day, KEY_FILE, SECONDS_PER_DAY, SETTINGS_FILE, Store},
};

/// Records waiting for the writer. At most eight requests are ever in flight,
/// so only a stuck disk fills this.
pub(super) const QUEUE_CAPACITY: usize = 64;
/// Seconds of wall-clock time between deletions of expired days.
const PRUNE_INTERVAL: i64 = 60 * 60;
/// How often an idle writer looks at the wall clock. This timer stands still
/// while the Mac sleeps, so it is short: it is how long an expired file can
/// stay after the Mac wakes.
pub(super) const WAKE_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// A receipt dated further ahead than this is hidden: the clock is wrong now,
/// or was wrong when the receipt was made.
const MAX_CLOCK_SKEW: i64 = SECONDS_PER_DAY;

pub(super) type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub(super) enum Job {
    Write {
        /// The generation the record was made in. Opting out or deleting
        /// starts a new one, which voids everything still queued.
        generation: u64,
        record: Record,
    },
    /// Answers once everything queued before it is done.
    Settle(SyncSender<()>),
}

/// State shared by the writer thread and the Ledger's own calls. Approval
/// lanes touch the atomics only, never the lock.
pub(super) struct Inner {
    recording: AtomicBool,
    capture_commands: AtomicBool,
    generation: AtomicU64,
    dropped: AtomicU64,
    /// Set by a lane that found the queue full, for the writer to report. The
    /// lane itself does not log.
    overflowed: AtomicBool,
    state: Mutex<State>,
    pub(super) backend: Arc<dyn HistoryKeyBackend>,
    clock: Clock,
}

/// The history key file as last read.
#[derive(Clone)]
pub(super) enum KeySlot {
    Absent,
    Ready(HistoryKeypair),
    Corrupt,
}

pub(super) struct State {
    pub(super) store: Store,
    pub(super) settings: SettingsFile,
    pub(super) key: KeySlot,
    /// The current problem, cleared by the next success.
    pub(super) fault: Option<Fault>,
    settings_loaded: bool,
    key_read_failed: bool,
    pub(super) stopped_for_run: bool,
}

impl Inner {
    pub(super) fn new(store: Store, backend: Arc<dyn HistoryKeyBackend>, clock: Clock) -> Self {
        Self {
            recording: AtomicBool::new(false),
            capture_commands: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            overflowed: AtomicBool::new(false),
            state: Mutex::new(State {
                store,
                settings: SettingsFile::default(),
                key: KeySlot::Absent,
                fault: None,
                settings_loaded: false,
                key_read_failed: false,
                stopped_for_run: false,
            }),
            backend,
            clock,
        }
    }

    pub(super) fn now(&self) -> i64 {
        (self.clock)()
    }

    pub(super) fn is_recording(&self) -> bool {
        self.recording.load(Ordering::SeqCst)
    }

    pub(super) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }

    fn count_drop(&self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }

    /// Locks the state, loading it from disk the first time. The writer thread
    /// gets here first, so starting the agent never waits for the disk.
    pub(super) fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.settings_loaded
            && state.fault.is_none()
            && let Err(fault) = self.load(&mut state)
        {
            fail(&mut state, fault);
        }
        state
    }

    /// Reads the settings, if they are not loaded yet, and the key, then
    /// deletes expired days. An error leaves recording as it was, which at
    /// start-up is off. A day that will not delete is only a fault to report,
    /// because expired receipts are never shown.
    pub(super) fn load(&self, state: &mut State) -> Result<(), Fault> {
        let read = self.read(state);
        if read.is_ok() {
            state.fault = None;
        }
        self.prune(state);
        read
    }

    fn read(&self, state: &mut State) -> Result<(), Fault> {
        if !state.settings_loaded {
            let mut settings = match state.store.read_private(SETTINGS_FILE)? {
                Some(bytes) => SettingsFile::decode(&bytes)?,
                None => SettingsFile::default(),
            };
            // Receipts are only made once settings are saved, so receipts
            // without a retention mean that the user's choice was lost.
            if state.store.days()?.is_empty() {
                settings.default_retention();
            }
            settings.recording &= !state.stopped_for_run && settings.retention_days().is_some();
            state.settings = settings;
            state.settings_loaded = true;
            self.apply(&state.settings);
        }
        let key = state.store.read_private(KEY_FILE);
        state.key_read_failed = key.is_err();
        state.key = match key? {
            None => KeySlot::Absent,
            Some(bytes) => HistoryKeypair::decode(&bytes).map_or(KeySlot::Corrupt, KeySlot::Ready),
        };
        Ok(())
    }

    fn apply(&self, settings: &SettingsFile) {
        self.capture_commands
            .store(settings.capture_commands, Ordering::SeqCst);
        self.recording.store(settings.recording, Ordering::SeqCst);
    }

    /// Saves changed settings and puts them in force.
    ///
    /// What a change turns off stops before the file is written, so a failed
    /// write cannot keep it on.
    pub(super) fn change_settings(
        &self,
        state: &mut State,
        change: impl FnOnce(&mut SettingsFile) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        let mut settings = state.settings.clone();
        change(&mut settings)?;
        if settings.recording && settings.retention_days().is_none() {
            return Err(Fault::RetentionNotSet);
        }
        if !settings.capture_commands {
            self.capture_commands.store(false, Ordering::SeqCst);
        }
        if !settings.recording {
            self.recording.store(false, Ordering::SeqCst);
            self.void_queue();
        }
        let saved = settings
            .encode()
            .and_then(|bytes| state.store.write_private(SETTINGS_FILE, &bytes));
        if let Err(fault) = saved {
            // A full disk can still delete. Without a file nothing is recorded,
            // so an opt-out survives a restart. The retention is remembered
            // for this run, and after a restart it counts as lost.
            if state.settings.recording && !settings.recording {
                state.settings = settings.stopped();
                self.apply(&state.settings);
                return state.store.delete_private(SETTINGS_FILE);
            }
            // What was turned off stays off, or the next change that does save
            // would turn it back on.
            state.settings.capture_commands &= settings.capture_commands;
            if !settings.allow_tmux {
                state.settings.refuse_tmux();
            }
            fail(state, fault);
            return Err(fault);
        }
        state.settings_loaded = true;
        state.stopped_for_run &= !settings.recording;
        if state.fault == Some(Fault::Settings) {
            state.fault = None;
        }
        state.settings = settings;
        self.apply(&state.settings);
        Ok(())
    }

    /// Discards every record queued so far. The caller holds the state lock,
    /// so no record from before this call is written after it.
    pub(super) fn void_queue(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// The moments whose receipts may be shown. Without a known retention that
    /// is everything the longest one would keep.
    pub(super) fn window(&self, state: &State) -> Window {
        let days = state
            .settings
            .retention_days()
            .unwrap_or(MAX_RETENTION_DAYS);
        let now = self.now();
        Window {
            after: now.saturating_sub(i64::from(days) * SECONDS_PER_DAY),
            until: now.saturating_add(MAX_CLOCK_SKEW),
        }
    }

    /// Deletes days that have expired in full. Without a known retention only
    /// days that no setting could keep are deleted. A date in the future is
    /// never a reason to delete, because the clock may be what is wrong.
    pub(super) fn prune(&self, state: &mut State) {
        if let Err(fault) = state.store.prune(self.window(state).after) {
            fail(state, fault);
        }
    }

    /// The writer's regular visit. Settings that could not be read are tried
    /// again, because until then deletion is paused.
    fn maintain(&self) {
        let mut state = self.state();
        if state.settings_loaded && !state.key_read_failed {
            self.prune(&mut state);
        } else if let Err(fault) = self.load(&mut state) {
            fail(&mut state, fault);
        }
    }

    fn write(&self, generation: u64, mut record: Record) {
        let mut state = self.state();
        if generation != self.generation.load(Ordering::SeqCst) {
            return;
        }
        // Capture may have been turned off since this record was made.
        if let Record::Receipt(receipt) = &mut record
            && !self.capture_commands.load(Ordering::SeqCst)
        {
            receipt.captured = None;
            receipt.agent_reason = None;
            receipt.origin = None;
            if let Some(filter) = &mut receipt.filter {
                filter.strip_captured();
            }
        }
        match seal_and_append(&state, &record) {
            Ok(()) => state.fault = None,
            Err(fault) => {
                self.count_drop();
                fail(&mut state, fault);
            }
        }
    }
}

fn seal_and_append(state: &State, record: &Record) -> Result<(), Fault> {
    let key = match &state.key {
        KeySlot::Ready(key) => key,
        KeySlot::Absent => return Err(Fault::KeyMissing),
        KeySlot::Corrupt => return Err(Fault::KeyUnusable),
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(record).map_err(|_| Fault::Seal)?);
    let sealed = crypto::seal(&key.public, &plaintext)?;
    state.store.append(Day::of(record.at()), &sealed)
}

/// Remembers a fault, and logs it when it is not the one already logged.
fn fail(state: &mut State, fault: Fault) {
    if state.fault.replace(fault) != Some(fault) {
        warn!(
            kind = fault.kind(),
            "history fault; approvals are not affected"
        );
    }
}

/// Runs until every [`Recorder`] and [`super::Ledger`] is gone. An idle writer
/// wakes every `wake`.
pub(super) fn run_writer(inner: &Inner, jobs: &Receiver<Job>, wake: Duration) {
    drop(inner.state());
    let mut pruned = inner.now();
    loop {
        match jobs.recv_timeout(wake) {
            Ok(Job::Write { generation, record }) => inner.write(generation, record),
            Ok(Job::Settle(done)) => {
                let _ = done.try_send(());
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if inner.overflowed.swap(false, Ordering::SeqCst) {
            fail(&mut inner.state(), Fault::QueueFull);
        }
        // A clock that went back is a reason to look again too.
        let now = inner.now();
        if !(pruned..pruned.saturating_add(PRUNE_INTERVAL)).contains(&now) {
            inner.maintain();
            pruned = now;
        }
    }
}

/// The approval lanes' handle on the Ledger. Cheap to clone, and nothing
/// called on it can block, fail or panic.
#[derive(Clone, Default)]
pub struct Recorder(Option<Handle>);

#[derive(Clone)]
pub(super) struct Handle {
    pub(super) inner: Arc<Inner>,
    pub(super) jobs: SyncSender<Job>,
}

impl Recorder {
    pub(super) fn new(handle: Handle) -> Self {
        Self(Some(handle))
    }

    /// A recorder that keeps nothing.
    pub fn disabled() -> Self {
        Self(None)
    }

    /// Starts following one delivery of a claimed request. `owner` says
    /// whether this delivery holds the claim. Nothing is copied yet, so this
    /// costs nothing before the request is acknowledged.
    pub fn follow<'a>(
        &self,
        request: ClaimedRequest<'a>,
        payload_hash: [u8; 32],
        transport: Transport,
        owner: bool,
    ) -> PendingReceipt<'a> {
        PendingReceipt {
            recorder: self.clone(),
            request,
            payload_hash,
            transport,
            owed: owner,
            filter: None,
        }
    }

    fn record(&self, make: impl FnOnce(i64, bool) -> Record) {
        let Some(Handle { inner, jobs }) = &self.0 else {
            return;
        };
        // The generation is read before the flag. An opt-out clears the flag
        // and then moves the generation, so whichever part of it this misses,
        // the other part stops the record.
        let generation = inner.generation.load(Ordering::SeqCst);
        if !inner.is_recording() {
            return;
        }
        let capture = inner.capture_commands.load(Ordering::SeqCst);
        let record = make(inner.now(), capture);
        if jobs.try_send(Job::Write { generation, record }).is_err() {
            inner.count_drop();
            inner.overflowed.store(true, Ordering::SeqCst);
        }
    }
}

/// One delivery of a request, from claim to answer.
///
/// The delivery that owns the claim owes exactly one receipt. If it ends any
/// other way than [`Self::ended`], dropping this records No decision.
pub struct PendingReceipt<'a> {
    recorder: Recorder,
    request: ClaimedRequest<'a>,
    payload_hash: [u8; 32],
    transport: Transport,
    owed: bool,
    filter: Option<crate::safety_filter::FilterEvaluation>,
}

impl PendingReceipt<'_> {
    /// This delivery took over a claim whose owner died.
    pub fn owns_claim(&mut self) {
        self.owed = true;
    }

    /// Attaches the safety-filter evaluation so it is recorded on the receipt.
    pub fn set_filter(&mut self, evaluation: crate::safety_filter::FilterEvaluation) {
        self.filter = Some(evaluation);
    }

    /// The view ID of this claim's receipt (for jumping directly to it from a
    /// notification).
    pub fn view_id(&self) -> u64 {
        self.request.claim_key(&self.payload_hash).view_id()
    }

    /// The owner's prompt is over and its claim is answered.
    pub fn ended(&mut self, outcome: ReceiptOutcome) {
        if !std::mem::take(&mut self.owed) {
            return;
        }
        let (request, transport) = (self.request, self.transport);
        let key = request.claim_key(&self.payload_hash);
        let filter = self.filter.as_ref();
        self.recorder.record(|at, capture| {
            Record::Receipt(Box::new(
                request.receipt(key, at, outcome, transport, capture, filter),
            ))
        });
    }

    /// An answer was handed to this delivery's transport, or could not be.
    /// Any delivery reports this, whether or not it owned the claim.
    pub fn delivered(&self, sent: bool) {
        self.recorder.record(|at, _| {
            Record::Delivery(DeliveryEvent {
                key: self.request.claim_key(&self.payload_hash),
                at,
                transport: self.transport,
                sent,
            })
        });
    }
}

impl Drop for PendingReceipt<'_> {
    fn drop(&mut self) {
        self.ended(ReceiptOutcome::NoDecision);
    }
}
