//! What the Ledger stores about a request, and how stored records combine.
//!
//! These types have no field for the environment, nonce, signature, session
//! label, process chain or terminal, so none of those can be stored. Optional
//! agent context (`agent_reason`, `origin`, and free-form safety-filter
//! `summary`/`feedback`) is stored only when `capture_commands` is enabled;
//! otherwise only the filter's name and verdict tag are kept. `Debug` prints
//! no contents, which keeps receipts out of logs and panics.

use std::{
    collections::{HashMap, HashSet},
    fmt,
};

use oshioki_protocol::{
    AuthInvocationV1, ObservedUacTargetV1, OpenedAuthRequestV1, OriginRefV1, UacRequestKindV1,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{command_word::typed_command, outcome::ReceiptOutcome};
use crate::{
    OpenedRequest, OpenedUacRequest,
    approval_view::{uac_application_label, uac_publisher_label},
    safety_filter::{FilterEvaluation, FilterSignal, FilterVerdict},
};

const CLAIM_KEY_DOMAIN: &[u8] = b"oshioki/ledger/claim-key/v1\0";

/// Which kind of request a receipt is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    /// Approval of one exact command.
    Command,
    /// A sudo login, which authorizes no particular command.
    Authentication,
    /// A Windows UAC elevation approval.
    WindowsUac,
}

/// How a request arrived, or how its answer left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Socket,
    Nats,
    /// The direct connection over Tailscale. Agents before 0.11 cannot read a
    /// receipt that says so and count it as unreadable.
    Direct,
}

/// Identifies one claimed request: its lane, its id and its exact contents.
/// The contents include the host, so two hosts never share a key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClaimKey([u8; 32]);

impl ClaimKey {
    pub fn view_id(&self) -> u64 {
        u64::from_be_bytes(self.0.first_chunk::<8>().copied().unwrap_or_default())
    }

    pub fn new(lane: Lane, request_id: &str, payload_hash: &[u8; 32]) -> Self {
        let mut hash = Sha256::new();
        hash.update(CLAIM_KEY_DOMAIN);
        hash.update([match lane {
            Lane::Command => 0_u8,
            Lane::Authentication => 1,
            Lane::WindowsUac => 2,
        }]);
        // Fixed length and first, so the id needs no length of its own.
        hash.update(payload_hash);
        hash.update(request_id.as_bytes());
        Self(hash.finalize().into())
    }
}

/// An account on the requesting host. The name is absent when the host sent
/// only a number.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub uid: u32,
}

/// What is known about the program.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Executable {
    /// The path sudo resolved.
    Resolved(String),
    /// The command word from the typed line. Sudo may have run another path.
    AsTyped(String),
    NotKnown,
}

/// The command line and directory, stored only while the user has separately
/// turned command capture on: arguments can hold secrets.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedCommand {
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// Summary of a `sudoedit` request. When command capture is off, `targets`
/// stores basenames only; when capture is on, `targets` stores full paths.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptEdit {
    pub file_count: usize,
    pub editor: String,
    pub targets: Vec<String>,
}

/// Summary fields kept on a Windows UAC receipt.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptUac {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
}

impl Drop for ReceiptUac {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.publisher.zeroize();
        self.application.zeroize();
    }
}

/// Safety-filter record kept on a receipt. Free-form `summary` and `feedback`
/// are retained only when `capture_commands` is turned on.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterReceipt {
    pub filter_name: String,
    pub verdict: FilterVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feedback: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<FilterSignal>,
    #[serde(default)]
    pub elapsed_ms: u64,
}

impl FilterReceipt {
    pub fn from_evaluation(eval: &FilterEvaluation, capture: bool) -> Self {
        Self {
            filter_name: eval.filter_name.clone(),
            verdict: eval.verdict,
            summary: capture.then(|| eval.summary.clone()),
            feedback: capture.then(|| eval.feedback.clone()).flatten(),
            signals: if capture {
                eval.signals.clone()
            } else {
                Vec::new()
            },
            elapsed_ms: eval.elapsed_ms,
        }
    }

    pub(super) fn strip_captured(&mut self) {
        use zeroize::Zeroize as _;
        self.summary.zeroize();
        self.summary = None;
        self.feedback.zeroize();
        self.feedback = None;
        for signal in &mut self.signals {
            signal.label.zeroize();
            signal.value.zeroize();
        }
        self.signals.clear();
    }
}

impl Drop for FilterReceipt {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.filter_name.zeroize();
        self.summary.zeroize();
        self.feedback.zeroize();
        for signal in &mut self.signals {
            signal.label.zeroize();
            signal.value.zeroize();
        }
    }
}

/// One request this device claimed, and how it ended here.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub key: ClaimKey,
    /// Unix seconds when the request ended here.
    pub at: i64,
    pub lane: Lane,
    /// The PAM service, for an authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub host: String,
    pub requester: Account,
    /// The account a command would run as. For an authentication, the account
    /// sudo authenticated, which is often the requester's own.
    pub target: Account,
    pub outcome: ReceiptOutcome,
    /// The transport whose delivery owned the request.
    pub transport: Transport,
    pub executable: Executable,
    /// Fingerprints of every device the host sent this request to. The list is
    /// unsigned, and an authentication leaves out software-key devices.
    pub recipients: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured: Option<CapturedCommand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit: Option<ReceiptEdit>,
    /// Summary metadata for a Windows UAC receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uac: Option<ReceiptUac>,
    /// Agent-supplied reason (`OSHIOKI_REASON`), stored only when
    /// `capture_commands` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_reason: Option<String>,
    /// Origin session locator (`REX_BLOCK`, etc.), stored only when
    /// `capture_commands` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<OriginRefV1>,
    /// Safety filter evaluation outcome, if a filter ran for this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<FilterReceipt>,
}

impl Drop for Receipt {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;

        self.service.zeroize();
        self.host.zeroize();
        self.requester.name.zeroize();
        self.target.name.zeroize();
        if let Executable::Resolved(path) | Executable::AsTyped(path) = &mut self.executable {
            path.zeroize();
        }
        if let Some(captured) = &mut self.captured {
            captured.argv.zeroize();
            captured.cwd.zeroize();
        }
        if let Some(edit) = &mut self.edit {
            edit.editor.zeroize();
            edit.targets.zeroize();
        }
        self.uac = None;
        self.agent_reason.zeroize();
        if let Some(origin) = &mut self.origin {
            origin.kind.zeroize();
            origin.target.zeroize();
        }
        self.filter = None;
        self.recipients.zeroize();
    }
}

/// One attempt to hand an answer to a transport. "Sent" means the local
/// socket or NATS server took it, not that the host acted on it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryEvent {
    pub key: ClaimKey,
    pub at: i64,
    pub transport: Transport,
    pub sent: bool,
}

/// One stored record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Record {
    Receipt(Box<Receipt>),
    Delivery(DeliveryEvent),
}

impl Record {
    pub(super) fn at(&self) -> i64 {
        match self {
            Self::Receipt(receipt) => receipt.at,
            Self::Delivery(event) => event.at,
        }
    }
}

macro_rules! redacted_debug {
    ($($name:ident),+) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}
redacted_debug!(
    ClaimKey,
    Account,
    Executable,
    CapturedCommand,
    ReceiptEdit,
    ReceiptUac,
    FilterReceipt,
    Receipt,
    DeliveryEvent,
    Record,
    ActivityEntry
);

fn path_basename(path: &str) -> String {
    path.rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(path)
        .to_owned()
}

/// The claimed request a receipt describes.
#[derive(Clone, Copy)]
pub enum ClaimedRequest<'a> {
    Command(&'a OpenedRequest),
    Authentication(&'a OpenedAuthRequestV1),
    WindowsUac(&'a OpenedUacRequest),
}

impl ClaimedRequest<'_> {
    pub(super) fn claim_key(self, payload_hash: &[u8; 32]) -> ClaimKey {
        match self {
            Self::Command(opened) => {
                ClaimKey::new(Lane::Command, &opened.request.request_id, payload_hash)
            }
            Self::Authentication(opened) => ClaimKey::new(
                Lane::Authentication,
                &opened.request.request_id,
                payload_hash,
            ),
            Self::WindowsUac(opened) => {
                ClaimKey::new(Lane::WindowsUac, &opened.request.request_id, payload_hash)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn receipt(
        self,
        key: ClaimKey,
        at: i64,
        outcome: ReceiptOutcome,
        transport: Transport,
        capture: bool,
        filter: Option<&FilterEvaluation>,
    ) -> Receipt {
        match self {
            Self::Command(opened) => {
                let request = &opened.request;
                let edit = request
                    .execution
                    .as_ref()
                    .and_then(|ctx| ctx.edit.as_ref())
                    .map(|edit| ReceiptEdit {
                        file_count: edit.files.len(),
                        editor: request.command.clone(),
                        targets: if capture {
                            edit.files.clone()
                        } else {
                            edit.files.iter().map(|path| path_basename(path)).collect()
                        },
                    });
                Receipt {
                    key,
                    at,
                    lane: Lane::Command,
                    service: None,
                    host: request.host.clone(),
                    requester: Account {
                        name: Some(request.user.clone()),
                        uid: request.uid,
                    },
                    target: Account {
                        name: None,
                        uid: request
                            .execution
                            .as_ref()
                            .and_then(|ctx| ctx.runas_euid)
                            .unwrap_or(request.runas_uid),
                    },
                    outcome,
                    transport,
                    executable: Executable::Resolved(request.command.clone()),
                    recipients: opened.recipients.clone(),
                    captured: capture.then(|| CapturedCommand {
                        argv: request.argv.clone(),
                        cwd: Some(request.cwd.clone()),
                    }),
                    edit,
                    uac: None,
                    agent_reason: capture.then(|| request.reason.clone()).flatten(),
                    origin: capture.then(|| request.origin.clone()).flatten(),
                    filter: filter.map(|eval| FilterReceipt::from_evaluation(eval, capture)),
                }
            }
            Self::Authentication(opened) => {
                let trusted = &opened.request.trusted;
                let (argv, cwd): (&[String], Option<&String>) =
                    match &opened.request.submitted.invocation {
                        AuthInvocationV1::Available { argv, cwd, .. } => (argv, Some(cwd)),
                        AuthInvocationV1::Truncated { argv, cwd, .. } => (argv, cwd.as_ref()),
                        AuthInvocationV1::Unavailable => (&[], None),
                    };
                Receipt {
                    key,
                    at,
                    lane: Lane::Authentication,
                    service: Some(trusted.service.clone()),
                    host: trusted.host.clone(),
                    requester: Account {
                        name: trusted.invoking_user.clone(),
                        uid: trusted.invoking_uid,
                    },
                    target: Account {
                        name: Some(trusted.pam_user.clone()),
                        uid: trusted.pam_uid,
                    },
                    outcome,
                    transport,
                    executable: typed_command(argv).map_or(Executable::NotKnown, |word| {
                        Executable::AsTyped(word.to_owned())
                    }),
                    recipients: opened.recipients.clone(),
                    captured: (capture && !argv.is_empty()).then(|| CapturedCommand {
                        argv: argv.to_vec(),
                        cwd: cwd.cloned(),
                    }),
                    edit: None,
                    uac: None,
                    agent_reason: capture
                        .then(|| opened.request.submitted.reason.clone())
                        .flatten(),
                    origin: capture
                        .then(|| opened.request.submitted.origin.clone())
                        .flatten(),
                    filter: None,
                }
            }
            Self::WindowsUac(opened) => {
                let request = &opened.request;
                let trusted = &request.trusted;
                let (executable, command_line) = match &request.observed {
                    ObservedUacTargetV1::Unavailable { .. } => (Executable::NotKnown, None),
                    ObservedUacTargetV1::Available(target) => match &target.request_kind {
                        UacRequestKindV1::Exe {
                            application_name,
                            command_line,
                            ..
                        } => (
                            Executable::Resolved(application_name.clone()),
                            command_line.clone(),
                        ),
                        UacRequestKindV1::Msi {
                            path, package_name, ..
                        } => (
                            path.clone()
                                .map(Executable::Resolved)
                                .or_else(|| package_name.clone().map(Executable::AsTyped))
                                .unwrap_or(Executable::NotKnown),
                            None,
                        ),
                        UacRequestKindV1::Com {
                            clsid,
                            server_binary,
                            ..
                        } => (
                            server_binary.clone().map_or_else(
                                || Executable::AsTyped(clsid.clone()),
                                Executable::Resolved,
                            ),
                            None,
                        ),
                        UacRequestKindV1::ActiveX {
                            local_install_source,
                        } => (
                            local_install_source
                                .clone()
                                .map_or(Executable::NotKnown, Executable::Resolved),
                            None,
                        ),
                        UacRequestKindV1::PackagedApp {
                            application_name,
                            command_line,
                            package_family_name,
                            ..
                        } => (
                            application_name
                                .clone()
                                .or_else(|| package_family_name.clone())
                                .map_or(Executable::NotKnown, Executable::AsTyped),
                            command_line.clone(),
                        ),
                    },
                };
                Receipt {
                    key,
                    at,
                    lane: Lane::WindowsUac,
                    service: None,
                    host: trusted.host.clone(),
                    requester: Account {
                        name: trusted.requesting_user.clone(),
                        uid: trusted.session_id,
                    },
                    target: Account {
                        name: Some(trusted.target_admin_account.clone()),
                        uid: 0,
                    },
                    outcome,
                    transport,
                    executable,
                    recipients: opened.recipients.clone(),
                    captured: (capture && command_line.is_some()).then(|| CapturedCommand {
                        argv: command_line.into_iter().collect(),
                        cwd: None,
                    }),
                    edit: None,
                    uac: Some(ReceiptUac {
                        publisher: Some(uac_publisher_label(&request.observed)),
                        application: Some(uac_application_label(&request.observed)),
                    }),
                    agent_reason: None,
                    origin: None,
                    filter: None,
                }
            }
        }
    }
}

/// Whether the answer left this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Delivery {
    /// At least one transport took it.
    Sent,
    /// Every recorded attempt failed.
    Failed,
    /// There was nothing to send, or no attempt was recorded.
    NotRecorded,
}

/// One row of Activity: a receipt with its delivery attempts folded in.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub receipt: Receipt,
    pub delivery: Delivery,
}

/// The moments whose receipts are shown.
#[derive(Debug, Clone, Copy)]
pub(super) struct Window {
    /// Receipts at or before this have expired.
    pub(super) after: i64,
    /// Receipts later than this carry a date that cannot be right now.
    pub(super) until: i64,
}

/// Combines stored records into one entry per claimed request, newest first,
/// and counts the requests left out because their receipt is dated after
/// `window`. Expired records are left out without a count.
pub(super) fn merge(records: Vec<Record>, window: Window) -> (Vec<ActivityEntry>, usize) {
    let mut receipts: HashMap<ClaimKey, Receipt> = HashMap::new();
    let mut deliveries: HashMap<ClaimKey, bool> = HashMap::new();
    let mut ahead: HashSet<ClaimKey> = HashSet::new();
    for record in records
        .into_iter()
        .filter(|record| record.at() > window.after)
    {
        if record.at() > window.until {
            if let Record::Receipt(receipt) = record {
                ahead.insert(receipt.key);
            }
            continue;
        }
        match record {
            Record::Receipt(receipt) => {
                let replaces = receipts
                    .get(&receipt.key)
                    .is_none_or(|earlier| receipt.outcome.replaces(earlier.outcome));
                if replaces {
                    receipts.insert(receipt.key, *receipt);
                }
            }
            Record::Delivery(event) => {
                *deliveries.entry(event.key).or_default() |= event.sent;
            }
        }
    }
    ahead.retain(|key| !receipts.contains_key(key));
    let mut entries: Vec<ActivityEntry> = receipts
        .into_values()
        .map(|receipt| ActivityEntry {
            delivery: match deliveries.get(&receipt.key) {
                Some(true) => Delivery::Sent,
                Some(false) => Delivery::Failed,
                None => Delivery::NotRecorded,
            },
            receipt,
        })
        .collect();
    entries.sort_by_key(|entry| std::cmp::Reverse((entry.receipt.at, entry.receipt.key.0)));
    (entries, ahead.len())
}
