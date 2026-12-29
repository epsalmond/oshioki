//! Run only by test-msi.ps1 on a disposable debug installation. The fixture
//! can sign only a fixed whoami invocation. It has no product entry point.
#![cfg(all(windows, debug_assertions))]
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use async_nats::{Client, Subscriber};
use futures::StreamExt as _;
use oshioki_protocol::{
    AliveV1, ApproveNativeV1, DecisionV1, DenyV1, DeviceKindV1, DevicePublicRecordV1, OwnerSecret,
    RequestEnvelopeV1, RequestV1, RevocationV1, VERSION_V1, approve_challenge, deny_challenge,
    device_fingerprint, encode_base64url, native_credential_id, unseal_v1,
};
use oshioki_windows::{
    STATE_NAME,
    approval::{Registry, now},
    win,
};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer as _},
    elliptic_curve::Generate as _,
};
use tokio::{io::AsyncWriteExt as _, process::Command, time::timeout};
use x25519_dalek::{PublicKey, StaticSecret};

const ARGS: [&str; 5] = ["whoami.exe", "/user", "/fo", "csv", "/nh"];

struct Fixture {
    signer: SigningKey,
    secret: StaticSecret,
    record: DevicePublicRecordV1,
    bin: PathBuf,
    bus: Client,
    requests: Subscriber,
    digest: String,
}

impl Fixture {
    async fn open() -> Result<Self> {
        assert_eq!(STATE_NAME, "OshiokiDev");
        let dir = win::state_directory()?;
        let bin = PathBuf::from(std::env::var_os("ProgramFiles").unwrap()).join(STATE_NAME);
        let text = fs::read_to_string(dir.join("config.env"))?;
        let get = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key))
                .context("missing fixture setting")
        };
        let url = get("NATS_URL=")?;
        ensure!(
            url.starts_with("nats://127.0.0.1:")
                && get("SERVER_URL=")? == "https://example.invalid",
            "expected an isolated test broker"
        );
        let bus = async_nats::ConnectOptions::new()
            .ignore_discovered_servers()
            .user_and_password(get("NATS_USER=")?.into(), get("NATS_PASS=")?.into())
            .connect(url)
            .await?;
        let requests = bus.subscribe("oshioki.request.*").await?;
        bus.flush().await?;

        // Reopen the same test identity on both sides of a package change.
        let key = dir.join("fixture.bin");
        if !key.try_exists()? {
            let signer = SigningKey::generate();
            let mut bytes = signer.to_bytes().to_vec();
            bytes.extend_from_slice(&rand::random::<[u8; 32]>());
            fs::write(&key, bytes)?;
        }
        let bytes = fs::read(key)?;
        ensure!(bytes.len() == 64);
        let signer = SigningKey::from_slice(&bytes[..32])?;
        let secret = StaticSecret::from(<[u8; 32]>::try_from(&bytes[32..])?);
        let point = signer.verifying_key().to_sec1_point(false);
        let public = point.as_bytes();
        let id = native_credential_id(public);
        let box_key = PublicKey::from(&secret);
        let record = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::SecureEnclave,
            fingerprint: device_fingerprint(&id, public, box_key.as_bytes()),
            credential_id: encode_base64url(&id),
            credential_public_key: encode_base64url(public),
            box_public_key: encode_base64url(box_key.as_bytes()),
            label: "Disposable MSI test".into(),
            api_token_hash: encode_base64url(&[1; 32]),
            sign_count: 0,
            active: true,
        };
        let fixture = Self {
            signer,
            secret,
            record,
            bin,
            bus,
            requests,
            digest: String::new(),
        };
        if !dir.join("devices.json").try_exists()? {
            fixture.pin(&dir).await?;
            // A server enrollment would also leave an owner secret. Make
            // sure it survives servicing and is sent only on revocation.
            fs::write(
                dir.join("owner.json"),
                serde_json::to_vec(&OwnerSecret(rand::random()))?,
            )?;
        }
        ensure!(
            Registry::load(&dir)?.approvers() == [fixture.record.clone()],
            "previous pin was not preserved"
        );
        Ok(fixture)
    }

    async fn pin(&self, dir: &Path) -> Result<()> {
        let public = dir.join("fixture.json");
        fs::write(&public, serde_json::to_vec(&self.record)?)?;
        for (text, accepted) in [("wrong", false), (&self.record.fingerprint[..12], true)] {
            let mut setup = Command::new(self.bin.join("oshioki-elevation-service.exe"))
                .arg("pin-record")
                .arg(&public)
                .stdin(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            setup
                .stdin
                .take()
                .unwrap()
                .write_all(format!("{text}\n").as_bytes())
                .await?;
            ensure!(setup.wait().await?.success() == accepted);
            ensure!(dir.join("devices.json").try_exists()? == accepted);
        }
        Ok(())
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(self.bin.join("osudo.exe"));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        cmd
    }

    async fn respond(&mut self, allow: Option<bool>) -> Result<()> {
        let payload = self.requests.next().await.context("no request")?.payload;
        let envelope: RequestEnvelopeV1 = serde_json::from_slice(&payload)?;
        envelope.validate_at(now())?;
        ensure!(envelope.sealed.len() == 1);
        let raw = unseal_v1(&envelope.sealed[0], &self.secret)?;
        let request: RequestV1 = serde_json::from_slice(&raw)?;
        request.validate_at(now())?;
        let system = format!(r"{}\System32", std::env::var("SystemRoot")?);
        let command = format!(r"{system}\whoami.exe");
        ensure!(
            request.command == command
                && request.cwd == system
                && request.argv[0] == command
                && request.argv[1..] == ARGS[1..]
                && request.runas_uid == 0
                && request.request_id == envelope.request_id
        );
        ensure!(
            request
                .env
                .iter()
                .all(|item| !item.name.starts_with("NATS_"))
        );
        self.digest = oshioki_protocol::v1::request_digest(&raw);
        let id = request.request_id;
        println!("Verified sealed whoami request from {}", request.user);
        self.bus
            .publish(
                format!("oshioki.ack.{id}"),
                serde_json::to_vec(&AliveV1::for_request(&id))?.into(),
            )
            .await?;
        let Some(allow) = allow else {
            return Ok(self.bus.flush().await?);
        };
        let fingerprint = self.record.fingerprint.clone();
        let decision = if allow {
            let signature: Signature = self.signer.sign(&approve_challenge(&raw));
            DecisionV1::ApproveNative(ApproveNativeV1 {
                version: VERSION_V1,
                request_id: id.clone(),
                device_fingerprint: fingerprint,
                signature: encode_base64url(signature.to_der().as_bytes()),
            })
        } else {
            let signature: Signature = self.signer.sign(&deny_challenge(&id, &fingerprint));
            DecisionV1::Deny(DenyV1 {
                version: VERSION_V1,
                request_id: id.clone(),
                device_fingerprint: fingerprint,
                signature: Some(encode_base64url(signature.to_der().as_bytes())),
            })
        };
        self.bus
            .publish(
                format!("oshioki.verdict.{id}"),
                serde_json::to_vec(&decision)?.into(),
            )
            .await?;
        self.bus.flush().await?;
        Ok(())
    }

    async fn invoke(&mut self, allow: bool) -> Result<Output> {
        let client = self.command().args(ARGS).spawn()?;
        self.respond(Some(allow)).await?;
        let output = client.wait_with_output().await?;
        ensure!(
            String::from_utf8_lossy(&output.stderr).contains(&format!("[#{}]", self.digest)),
            "the caller must be able to compare the code on the Mac"
        );
        Ok(output)
    }
}

#[tokio::test]
#[ignore = "requires the disposable debug MSI and loopback broker"]
async fn installed_service() -> Result<()> {
    timeout(Duration::from_secs(45), async {
        let mut fixture = Fixture::open().await?;
        for args in [
            vec!["powershell", "-EncodedCommand", "opaque"],
            vec![r"C:\Users\Public\tool.exe"],
        ] {
            let output = fixture.command().args(args).output().await?;
            ensure!(!output.status.success() && output.stdout.is_empty());
        }
        let mut waiting = fixture.command().args(ARGS).spawn()?;
        fixture.respond(None).await?;
        let denied = fixture.invoke(false).await?;
        ensure!(
            !denied.status.success()
                && denied.stdout.is_empty()
                && String::from_utf8_lossy(&denied.stderr).contains("denied on the Mac")
        );
        // A connected caller with no decision must not block another caller.
        ensure!(waiting.try_wait()?.is_none());
        waiting.kill().await?;
        let approved = fixture.invoke(true).await?;
        ensure!(
            approved.status.success()
                && String::from_utf8_lossy(&approved.stdout).contains("S-1-5-18"),
            "whoami did not report LocalSystem: {}",
            String::from_utf8_lossy(&approved.stderr)
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
#[ignore = "run whoami from a separate standard-user session after the ready message"]
async fn standard_user() -> Result<()> {
    let mut fixture = Fixture::open().await?;
    println!("Waiting for standard user");
    timeout(Duration::from_secs(45), fixture.respond(Some(true))).await?
}

async fn revoke_once(fixture: &Fixture, revokes: &mut Subscriber) -> Result<Output> {
    let dir = win::state_directory()?;
    let fingerprint = &fixture.record.fingerprint;
    let command = Command::new(fixture.bin.join("oshioki-elevation-service.exe"))
        .args(["revoke", fingerprint])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let message = revokes.next().await.context("no revocation")?;
    let sent: RevocationV1 = serde_json::from_slice(&message.payload)?;
    let owner: OwnerSecret = serde_json::from_slice(&fs::read(dir.join("owner.json"))?)?;
    ensure!(
        sent.owner_secret == owner,
        "missing or incorrect revocation owner"
    );
    ensure!(
        Registry::load(&dir)?.approvers().is_empty(),
        "revoke must disable locally first"
    );
    fixture
        .bus
        .publish(
            format!("oshioki.device.revoked.{fingerprint}"),
            Vec::new().into(),
        )
        .await?;
    fixture.bus.flush().await?;
    let output = command.wait_with_output().await?;
    ensure!(
        !output.status.success(),
        "a broker receipt is not proof of server revocation"
    );
    ensure!(String::from_utf8_lossy(&output.stderr).contains("could not verify server status"));
    Ok(output)
}

#[tokio::test]
#[ignore = "requires the disposable debug MSI and loopback broker"]
async fn unconfirmed_revocation() -> Result<()> {
    timeout(Duration::from_secs(35), async {
        let fixture = Fixture::open().await?;
        let dir = win::state_directory()?;
        let fingerprint = &fixture.record.fingerprint;
        let mut revokes = fixture
            .bus
            .subscribe(format!("oshioki.device.revoke.{fingerprint}"))
            .await?;
        fixture.bus.flush().await?;
        revoke_once(&fixture, &mut revokes).await?;
        let mut stored = Registry::load(&dir)?;
        ensure!(
            stored.approvers().is_empty() && stored.devices.devices.len() == 1,
            "keep the inactive record for retry"
        );
        let reply = fixture.command().args(ARGS).output().await?;
        ensure!(!reply.status.success() && reply.stdout.is_empty());

        // Model a definitive "still active" answer followed by recovery of
        // the original owner secret. The installed command must resend it
        // without creating a pin or advancing the epoch again.
        stored.devices.devices.clear();
        fs::write(dir.join("devices.json"), serde_json::to_vec(&stored)?)?;
        fs::write(
            dir.join("owner.json"),
            serde_json::to_vec(&OwnerSecret(rand::random()))?,
        )?;
        let retry = revoke_once(&fixture, &mut revokes).await?;
        ensure!(String::from_utf8_lossy(&retry.stdout).contains("No local pin"));
        ensure!(Registry::load(&dir)? == stored);
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
#[ignore = "requires the disposable debug MSI and loopback broker, includes an 85 second wait"]
async fn unavailable_mac() -> Result<()> {
    timeout(Duration::from_secs(105), async {
        let mut fixture = Fixture::open().await?;
        let unanswered = fixture.command().args(ARGS).spawn()?;
        fixture.requests.next().await.context("missing request")?;
        let failure = timeout(Duration::from_secs(10), unanswered.wait_with_output()).await??;
        ensure!(!failure.status.success() && failure.stdout.is_empty());
        ensure!(String::from_utf8_lossy(&failure.stderr).contains("Mac not responding"));

        // A Mac that acknowledged delivery but dismissed Touch ID sends no
        // signed verdict. This is distinct from a signed denial or a lost pipe.
        let now = tokio::time::Instant::now();
        let dismissed = fixture.command().args(ARGS).spawn()?;
        fixture.respond(None).await?;
        let failure = dismissed.wait_with_output().await?;
        ensure!(!failure.status.success() && failure.stdout.is_empty());
        ensure!(
            now.elapsed() >= Duration::from_secs(80),
            "dismissed request was not kept open for a decision"
        );
        ensure!(String::from_utf8_lossy(&failure.stderr).contains("timed out"));
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
