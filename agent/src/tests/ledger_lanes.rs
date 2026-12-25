//! What the approval lanes tell the Ledger, driven through the real socket
//! and NATS handlers. Every test also checks that the lane answered as it
//! would with no Ledger at all.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oshioki_agent::Identity;
use oshioki_agent::ledger::{
    ActivityEntry, Decision, Delivery, Fault, HistoryKeyBackend, Ledger, ProtectedSecret,
    ReceiptOutcome, Transport, UnlockCanceller, UnlockError,
};
use oshioki_protocol::{AliveV1, DecisionV1, RequestV1, socket_v1::encode_frame};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{
    Decider, KillOnDrop, Prompter, RequestAdmission, dispatch_nats_request, now, read_socket_frame,
    request_for_log_probe, sealed_envelope_bytes, socket_test_dir, which_nats_server,
};
use crate::handle_socket;

/// Keeps the history secret as it is. These tests are about the lanes.
struct Plain;

impl HistoryKeyBackend for Plain {
    fn protect(&self, secret: &[u8; 32]) -> Result<ProtectedSecret, Fault> {
        Ok(ProtectedSecret {
            blob: vec![],
            public_key: vec![],
            wrapped: secret.to_vec(),
        })
    }

    fn open(
        &self,
        protected: &ProtectedSecret,
        _reason: &str,
        _canceller: &UnlockCanceller,
    ) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
        Ok(Zeroizing::new(protected.wrapped.clone()))
    }
}

struct Lanes {
    dir: std::path::PathBuf,
    ledger: Ledger,
    admission: Arc<RequestAdmission>,
    identity: Arc<Identity>,
    request: RequestV1,
    payload: Vec<u8>,
}

impl Lanes {
    fn new(name: &str) -> Self {
        let dir = socket_test_dir(name);
        let ledger = recording_ledger(&dir);
        let identity =
            Arc::new(Identity::from_material([0x11; 32], [0x22; 32], [0x33; 32]).unwrap());
        let mut request = request_for_log_probe();
        request.issued_at = now();
        request.expires_at = now() + 60;
        let payload = sealed_envelope_bytes(&identity, &request);
        Self {
            admission: Arc::new(RequestAdmission::with_recorder(ledger.recorder())),
            dir,
            ledger,
            identity,
            request,
            payload,
        }
    }

    fn entries(&self) -> Vec<ActivityEntry> {
        assert!(self.ledger.settle(Duration::from_secs(10)));
        let unlocked = self.ledger.unlock("test", &UnlockCanceller::default());
        unlocked.ok().unwrap().activity().unwrap().entries
    }

    /// Sends the request over a socket and returns the hook's end of it.
    async fn send(&self, decider: Decider) -> (UnixStream, Served) {
        let (mut hook, agent) = UnixStream::pair().unwrap();
        hook.write_all(&encode_frame(&self.payload).unwrap())
            .await
            .unwrap();
        let (identity, permit) = (
            Arc::clone(&self.identity),
            self.admission.reserve().unwrap(),
        );
        let served =
            tokio::spawn(async move { handle_socket(agent, &identity, &decider, permit).await });
        (hook, served)
    }
}

type Served = tokio::task::JoinHandle<anyhow::Result<()>>;

impl Drop for Lanes {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(super) fn recording_ledger(state_dir: &Path) -> Ledger {
    let ledger = Ledger::start_with_backend(state_dir, Arc::new(Plain)).unwrap();
    let unlocked = ledger.unlock("test", &UnlockCanceller::default());
    unlocked.ok().unwrap().set_recording(true).unwrap();
    ledger
}

async fn acknowledged(hook: &mut UnixStream, request: &RequestV1) {
    let alive: AliveV1 = serde_json::from_slice(&read_socket_frame(hook).await).unwrap();
    alive.validate(&request.request_id).unwrap();
}

/// A prompt that is up until the returned sender answers or is dropped.
fn prompt() -> (Decider, mpsc::Sender<String>) {
    let (answers, lines) = mpsc::channel(1);
    (Decider::Prompt(Prompter::new(lines)), answers)
}

/// The prompt discards lines typed before it appeared.
async fn answer(answers: &mpsc::Sender<String>, line: &str) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    answers.send(line.to_owned()).await.unwrap();
}

#[tokio::test]
async fn a_socket_request_retried_on_nats_is_one_receipt() {
    let lanes = Lanes::new("ledger-duplicate");
    let (decider, answers) = prompt();
    let (mut hook, served) = lanes.send(decider).await;
    acknowledged(&mut hook, &lanes.request).await;
    let unused = Arc::new(prompt().0);
    // The first retry attaches to the socket's decision. The second is a
    // duplicate.
    for _ in 0..2 {
        dispatch_nats_request(
            &lanes.payload,
            &lanes.identity,
            &unused,
            None,
            &lanes.admission,
        );
    }
    answer(&answers, "y").await;
    let decision: DecisionV1 = serde_json::from_slice(&read_socket_frame(&mut hook).await).unwrap();
    assert!(matches!(decision, DecisionV1::ApproveNative(_)));
    served.await.unwrap().unwrap();

    let entries = lanes.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].receipt.outcome,
        ReceiptOutcome::Signed(Decision::Approve)
    );
    assert_eq!(entries[0].delivery, Delivery::Sent);
    assert_eq!(
        entries[0].receipt.recipients,
        [lanes.identity.fingerprint()]
    );
}

#[tokio::test]
async fn a_signed_denial_the_host_never_got_says_so() {
    let lanes = Lanes::new("ledger-lost");
    let (decider, answers) = prompt();
    let (mut hook, served) = lanes.send(decider).await;
    acknowledged(&mut hook, &lanes.request).await;
    drop(hook);
    answer(&answers, "n").await;
    let error = served.await.unwrap().unwrap_err();
    assert_eq!(error.to_string(), "write socket verdict");

    let entries = lanes.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].receipt.outcome,
        ReceiptOutcome::Signed(Decision::Deny)
    );
    assert_eq!(entries[0].delivery, Delivery::Failed);
}

#[tokio::test]
async fn an_unacknowledged_request_is_no_decision() {
    let lanes = Lanes::new("ledger-unacknowledged");
    let (mut hook, agent) = UnixStream::pair().unwrap();
    hook.write_all(&encode_frame(&lanes.payload).unwrap())
        .await
        .unwrap();
    drop(hook);
    let permit = lanes.admission.reserve().unwrap();
    let (decider, _answers) = prompt();
    let served = handle_socket(agent, &lanes.identity, &decider, permit).await;
    assert_eq!(
        served.unwrap_err().to_string(),
        "write socket acknowledgement"
    );
    let entries = lanes.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].receipt.outcome, ReceiptOutcome::NoDecision);
}

#[tokio::test]
async fn a_failed_owner_is_no_decision_until_a_retry_decides() {
    let lanes = Lanes::new("ledger-abandoned");
    let (closed, answers) = prompt();
    drop(answers);
    let (_hook, served) = lanes.send(closed).await;
    let error = served.await.unwrap().unwrap_err();
    assert_eq!(error.to_string(), "stdin closed");
    let entries = lanes.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].receipt.outcome, ReceiptOutcome::NoDecision);

    let (decider, answers) = prompt();
    let (mut hook, served) = lanes.send(decider).await;
    acknowledged(&mut hook, &lanes.request).await;
    answer(&answers, "y").await;
    read_socket_frame(&mut hook).await;
    served.await.unwrap().unwrap();
    let entries = lanes.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].receipt.outcome,
        ReceiptOutcome::Signed(Decision::Approve)
    );
}

#[tokio::test]
async fn an_unanswered_request_expires() {
    let mut lanes = Lanes::new("ledger-expired");
    lanes.request.expires_at = now() + 1;
    lanes.payload = sealed_envelope_bytes(&lanes.identity, &lanes.request);
    let (decider, _answers) = prompt();
    let (mut hook, served) = lanes.send(decider).await;
    acknowledged(&mut hook, &lanes.request).await;
    served.await.unwrap().unwrap();
    assert_eq!(hook.read(&mut [0; 1]).await.unwrap(), 0);
    let entries = lanes.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].receipt.outcome, ReceiptOutcome::Expired);
    assert_eq!(entries[0].delivery, Delivery::NotRecorded);
}

/// Both transports for real: the socket peer is gone by the time the answer
/// exists, and NATS still carries it.
#[tokio::test]
async fn an_answer_sent_on_nats_alone_is_sent() {
    use futures::StreamExt as _;

    let Ok(bin) = which_nats_server() else {
        eprintln!("nats-server not on PATH; skipping");
        return;
    };
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let _server = KillOnDrop(
        std::process::Command::new(bin)
            .args(["-a", "127.0.0.1", "-p", &port.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let nats = async_nats::ConnectOptions::new()
        .retry_on_initial_connect()
        .connect(format!("nats://127.0.0.1:{port}"))
        .await
        .unwrap();

    let lanes = Lanes::new("ledger-nats");
    let id = &lanes.request.request_id;
    let mut alive = nats.subscribe(format!("oshioki.ack.{id}")).await.unwrap();
    let mut verdicts = nats
        .subscribe(format!("oshioki.verdict.{id}"))
        .await
        .unwrap();
    let (decider, answers) = prompt();
    let (mut hook, served) = lanes.send(decider).await;
    acknowledged(&mut hook, &lanes.request).await;
    let unused = Arc::new(prompt().0);
    dispatch_nats_request(
        &lanes.payload,
        &lanes.identity,
        &unused,
        Some(nats.clone()),
        &lanes.admission,
    );
    let wait = Duration::from_secs(30);
    tokio::time::timeout(wait, alive.next()).await.unwrap();
    drop(hook);
    answer(&answers, "y").await;
    let verdict = tokio::time::timeout(wait, verdicts.next()).await.unwrap();
    let decision: DecisionV1 = serde_json::from_slice(&verdict.unwrap().payload).unwrap();
    assert!(matches!(decision, DecisionV1::ApproveNative(_)));
    served.await.unwrap().unwrap_err();

    // The lane reports after the flush, a moment after the verdict arrives.
    let deadline = std::time::Instant::now() + wait;
    while lanes.entries()[0].delivery != Delivery::Sent {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let entries = lanes.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].receipt.transport, Transport::Socket);
}

/// The approval is signed and delivered though every receipt is lost.
#[tokio::test]
async fn a_broken_ledger_does_not_stop_an_approval() {
    let lanes = Lanes::new("ledger-broken");
    let ledger_dir = lanes.dir.join("ledger");
    std::fs::remove_dir_all(&ledger_dir).unwrap();
    std::fs::write(&ledger_dir, "in the way").unwrap();
    let (decider, answers) = prompt();
    let (mut hook, served) = lanes.send(decider).await;
    acknowledged(&mut hook, &lanes.request).await;
    answer(&answers, "y").await;
    let decision: DecisionV1 = serde_json::from_slice(&read_socket_frame(&mut hook).await).unwrap();
    assert!(matches!(decision, DecisionV1::ApproveNative(_)));
    served.await.unwrap().unwrap();
    assert!(lanes.ledger.settle(Duration::from_secs(10)));
    let status = lanes.ledger.status();
    assert_eq!(status.dropped, 2);
    assert!(matches!(status.fault, Some(Fault::Directory(_))));
    std::fs::remove_file(&ledger_dir).unwrap();
}

/// Each Mac prompt result keeps its own name on the way out of `mac`. The
/// key is a software one and the screen is simulated: no sheet can appear.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn mac_prompts_report_signed_and_expired_apart() {
    use oshioki_agent::ledger::LocalOutcome;
    use oshioki_agent::touchid::{ScreenLock, TouchIdPrompt};

    struct Screen(bool);
    impl ScreenLock for Screen {
        fn is_locked(&self) -> bool {
            self.0
        }
    }

    let lanes = Lanes::new("ledger-mac");
    let envelope = serde_json::from_slice(&lanes.payload).unwrap();
    let mut opened = lanes.identity.open_request(&envelope).unwrap().unwrap();
    for locked in [false, true] {
        opened.request.expires_at = now() + if locked { 1 } else { 60 };
        let prompt = TouchIdPrompt::new(
            Box::new(Screen(locked)),
            Arc::new(crate::mac::Canceller(Arc::clone(&lanes.identity))),
        );
        let outcome = crate::mac::decide(&prompt, &lanes.identity, &opened)
            .await
            .unwrap();
        assert_eq!(matches!(outcome, LocalOutcome::Signed(_)), !locked);
        assert_eq!(matches!(outcome, LocalOutcome::Expired), locked);
    }

    // A software key may not authenticate, which is a failure and no refusal.
    let request = super::auth_request_for_tests();
    let opened = oshioki_protocol::OpenedAuthRequestV1 {
        raw: request.raw_json().unwrap(),
        request,
        recipients: vec![],
    };
    let prompt = TouchIdPrompt::new(
        Box::new(Screen(false)),
        Arc::new(crate::mac::Canceller(Arc::clone(&lanes.identity))),
    );
    let outcome = crate::mac::authenticate(&prompt, &lanes.identity, &opened)
        .await
        .unwrap();
    assert_eq!(outcome, LocalOutcome::Failed);
}
