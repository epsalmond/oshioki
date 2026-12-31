//! The direct lane, driven through a real loopback listener and the client
//! half a host uses.

use std::{path::PathBuf, sync::Arc, time::Duration};

use oshioki_agent::{
    Identity,
    ledger::{Transport, UnlockCanceller},
};
use oshioki_protocol::{
    AUTH_ENVELOPE_TYPE, AliveV1, DecisionV1, DirectControlV1, RequestV1, direct_v1::REFUSED_HOST,
    direct_v1::REFUSED_REQUEST, direct_v1::REFUSED_UNSUPPORTED, encode_base64url,
};
use oshioki_transport::direct::{Channel, Secret, connect};
use tokio::{
    io::AsyncReadExt as _,
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

use super::{
    Decider, RequestAdmission, dispatch_nats_request, ledger_lanes::answer, ledger_lanes::prompt,
    ledger_lanes::recording_ledger, now, request_for_log_probe, sealed_envelope_bytes,
    socket_test_dir,
};
use crate::direct::{Service, serve};

const HOST_KEY: [u8; 32] = [61; 32];

struct Mac {
    directory: PathBuf,
    address: std::net::SocketAddr,
    identity: Arc<Identity>,
    admission: Arc<RequestAdmission>,
    ledger: oshioki_agent::ledger::Ledger,
    answers: mpsc::Sender<String>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Mac {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn request(id: &str) -> RequestV1 {
    let mut request = request_for_log_probe();
    request.request_id = id.into();
    (request.issued_at, request.expires_at) = (now(), now() + 60);
    request
}

impl Mac {
    async fn start(name: &str) -> Self {
        let directory = socket_test_dir(name);
        let ledger = recording_ledger(&directory);
        let identity =
            Arc::new(Identity::from_material([0x11; 32], [0x22; 32], [0x33; 32]).unwrap());
        let admission = Arc::new(RequestAdmission::with_recorder(ledger.recorder()));
        let (decider, answers) = prompt();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = Service::new(
            &directory,
            Arc::clone(&identity),
            Arc::new(decider),
            Arc::clone(&admission),
        );
        let mac = Self {
            address,
            identity,
            admission,
            ledger,
            answers,
            server: tokio::spawn(serve(listener, service, |ip| ip.is_loopback())),
            directory,
        };
        mac.allow(&[("host.example", HOST_KEY)]);
        mac
    }

    fn allow(&self, hosts: &[(&str, [u8; 32])]) {
        let hosts: Vec<_> = hosts
            .iter()
            .map(|(host, key)| {
                let key = encode_base64url(&Secret::from_bytes(*key).public_key());
                serde_json::json!({"version": 1, "host": host, "requester_key": key})
            })
            .collect();
        let settings = serde_json::json!({
            "version": 1, "enabled": true, "port": 18445, "hosts": hosts
        });
        std::fs::write(self.directory.join("direct.json"), settings.to_string()).unwrap();
    }

    async fn dial(&self, key: [u8; 32]) -> anyhow::Result<Channel<TcpStream>> {
        let stream = TcpStream::connect(self.address).await?;
        let agent_key = self.identity.box_public_key();
        connect(stream, &Secret::from_bytes(key), &agent_key).await
    }

    /// Connects as the allowed host and sends one message.
    async fn ask(&self, message: &[u8]) -> Channel<TcpStream> {
        let mut channel = self.dial(HOST_KEY).await.unwrap();
        channel.send(message).await.unwrap();
        channel
    }

    fn transports(&self) -> Vec<Transport> {
        assert!(self.ledger.settle(Duration::from_secs(10)));
        let unlocked = self.ledger.unlock("test", &UnlockCanceller::default());
        let entries = unlocked.ok().unwrap().activity().unwrap().entries;
        entries
            .iter()
            .map(|entry| entry.receipt.transport)
            .collect()
    }
}

async fn next(channel: &mut Channel<TcpStream>) -> Option<Vec<u8>> {
    timeout(Duration::from_secs(5), channel.receive(1 << 20))
        .await
        .expect("the agent did not answer")
        .unwrap()
}

async fn acknowledged(channel: &mut Channel<TcpStream>, id: &str) {
    let alive: AliveV1 = serde_json::from_slice(&next(channel).await.unwrap()).unwrap();
    alive.validate(id).unwrap();
}

async fn commit(channel: &mut Channel<TcpStream>, id: &str) {
    let message = serde_json::to_vec(&DirectControlV1::commit(id)).unwrap();
    channel.send(&message).await.unwrap();
}

#[tokio::test]
async fn an_allowed_host_gets_a_signed_decision() {
    let mac = Mac::start("direct-approve").await;
    let request = request("direct-1");
    let mut channel = mac
        .ask(&sealed_envelope_bytes(&mac.identity, &request))
        .await;
    acknowledged(&mut channel, "direct-1").await;
    commit(&mut channel, "direct-1").await;
    answer(&mac.answers, "y").await;
    let decision: DecisionV1 = serde_json::from_slice(&next(&mut channel).await.unwrap()).unwrap();
    assert!(matches!(decision, DecisionV1::ApproveNative(_)));
    assert!(next(&mut channel).await.is_none());
    assert_eq!(mac.transports(), [Transport::Direct]);

    // The same request again is not a new question.
    let mut again = mac
        .ask(&sealed_envelope_bytes(&mac.identity, &request))
        .await;
    let refused = DirectControlV1::parse(&next(&mut again).await.unwrap());
    assert_eq!(refused, Some(DirectControlV1::refused("duplicate")));
}

#[tokio::test]
async fn a_check_names_the_host_and_asks_nobody() {
    let mac = Mac::start("direct-check").await;
    let mut channel = mac
        .ask(&serde_json::to_vec(&DirectControlV1::check()).unwrap())
        .await;
    assert_eq!(
        DirectControlV1::parse(&next(&mut channel).await.unwrap()),
        Some(DirectControlV1::ready("host.example"))
    );
    assert!(mac.transports().is_empty());
}

#[tokio::test]
async fn a_host_that_is_not_allowed_or_no_longer_allowed_gets_nothing() {
    let mac = Mac::start("direct-stranger").await;
    assert!(mac.dial([62; 32]).await.is_err());
    mac.dial(HOST_KEY).await.unwrap();
    mac.allow(&[]);
    assert!(mac.dial(HOST_KEY).await.is_err());
    mac.allow(&[("host.example", HOST_KEY)]);
    mac.dial(HOST_KEY).await.unwrap();
    // Damaged settings allow nobody.
    std::fs::write(mac.directory.join("direct.json"), "{").unwrap();
    assert!(mac.dial(HOST_KEY).await.is_err());
}

#[tokio::test]
async fn a_host_can_only_ask_in_its_own_name() {
    let mac = Mac::start("direct-name").await;
    let refusal = |bytes: Vec<u8>| {
        let mac = &mac;
        async move {
            let mut channel = mac.ask(&bytes).await;
            match DirectControlV1::parse(&next(&mut channel).await.unwrap()) {
                Some(DirectControlV1::Refused { reason, .. }) => reason,
                other => panic!("{other:?}"),
            }
        }
    };
    let mut other = request("direct-2");
    other.host = "another.example".into();
    let bytes = sealed_envelope_bytes(&mac.identity, &other);
    assert_eq!(refusal(bytes.clone()).await, REFUSED_HOST);
    // The right name outside does not hide another one inside.
    let mut envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    envelope["host"] = "host.example".into();
    assert_eq!(
        refusal(envelope.to_string().into_bytes()).await,
        REFUSED_REQUEST
    );
    assert_eq!(refusal(b"{}".to_vec()).await, REFUSED_REQUEST);
    assert_eq!(refusal(b"not json".to_vec()).await, REFUSED_REQUEST);
    let newer = br#"{"type":"something_newer"}"#.to_vec();
    assert_eq!(refusal(newer).await, REFUSED_UNSUPPORTED);
    // This test identity has a software key, which never authenticates.
    let mut authentication: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    authentication["type"] = AUTH_ENVELOPE_TYPE.into();
    let reason = refusal(authentication.to_string().into_bytes()).await;
    assert!(
        [REFUSED_REQUEST, REFUSED_UNSUPPORTED].contains(&reason.as_str()),
        "{reason}"
    );
    assert!(mac.transports().is_empty());
}

/// A host that gave up on this route may already be asking over NATS. Then
/// that delivery raises the only prompt.
#[tokio::test]
async fn an_unconfirmed_request_raises_no_prompt_and_leaves_it_to_nats() {
    let mac = Mac::start("direct-unconfirmed").await;
    let request = request("direct-3");
    let payload = sealed_envelope_bytes(&mac.identity, &request);
    let mut channel = mac.ask(&payload).await;
    acknowledged(&mut channel, "direct-3").await;
    assert!(mac.transports().is_empty());

    let (decider, answers): (Decider, _) = prompt();
    dispatch_nats_request(
        "oshioki.request.direct-3",
        &payload,
        &mac.identity,
        &Arc::new(decider),
        None,
        &mac.admission,
    );
    drop(channel);
    // The first claim ends with its connection, and only then does this
    // delivery ask.
    tokio::time::sleep(Duration::from_millis(500)).await;
    answer(&answers, "y").await;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while mac.transports() != [Transport::Nats] {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_wrong_confirmation_ends_the_request() {
    let mac = Mac::start("direct-wrong-commit").await;
    let payload = sealed_envelope_bytes(&mac.identity, &request("direct-4"));
    let mut channel = mac.ask(&payload).await;
    acknowledged(&mut channel, "direct-4").await;
    commit(&mut channel, "direct-5").await;
    assert!(next(&mut channel).await.is_none());
    assert!(mac.transports().is_empty());
}

/// Idle connections are what a stranger can afford. They must not cost an
/// allowed host its route.
#[tokio::test]
async fn idle_strangers_do_not_keep_an_allowed_host_out() {
    let mac = Mac::start("direct-idle").await;
    let mut idle = Vec::new();
    for _ in 0..200 {
        idle.push(TcpStream::connect(mac.address).await.unwrap());
    }
    let started = std::time::Instant::now();
    mac.dial(HOST_KEY).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    // The oldest are already gone, without one byte of reply.
    let mut byte = [0; 1];
    let read = timeout(Duration::from_secs(1), idle[0].read(&mut byte))
        .await
        .unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[tokio::test]
async fn one_host_cannot_open_prompts_without_end() {
    let mac = Mac::start("direct-burst").await;
    let mut waiting = Vec::new();
    for index in 0..crate::MAX_PER_HOST {
        let id = format!("burst-{index}");
        let mut channel = mac
            .ask(&sealed_envelope_bytes(&mac.identity, &request(&id)))
            .await;
        acknowledged(&mut channel, &id).await;
        commit(&mut channel, &id).await;
        waiting.push(channel);
    }
    let mut extra = mac
        .ask(&sealed_envelope_bytes(
            &mac.identity,
            &request("burst-extra"),
        ))
        .await;
    assert_eq!(
        DirectControlV1::parse(&next(&mut extra).await.unwrap()),
        Some(DirectControlV1::refused("busy"))
    );
    drop(extra);
    // Connections are limited as well, with or without a request on them.
    let mut idle = Vec::new();
    while idle.len() < 4 {
        idle.push(mac.dial(HOST_KEY).await.unwrap());
    }
    let mut refused = mac.dial(HOST_KEY).await.unwrap();
    assert_eq!(
        DirectControlV1::parse(&next(&mut refused).await.unwrap()),
        Some(DirectControlV1::refused("busy"))
    );
    // Other hosts and the local socket still have room.
    assert!(mac.admission.reserve_network("another.example").is_some());
    assert!(mac.admission.reserve().is_some());
}
