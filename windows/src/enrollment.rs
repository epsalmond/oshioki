//! Admin-only setup. Reuse the hook's enrollment exchange, ownership secret,
//! registry format, and independent fingerprint confirmation.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal as _, Write as _},
    path::Path,
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use oshioki_protocol::{
    ActivationV1, DeviceKindV1, DevicePublicRecordV1, DeviceRegistryV1, EnrollmentIntentV1,
    EnrollmentSubmissionV1, HookConfigV1, OwnerSecret, VERSION_V1, check_nats_url,
    decode_base64url, encode_base64url, is_uac_device, verify_enrollment_v1,
    verify_native_enrollment_v1,
};
use oshioki_transport::{HookTransport, NatsTransport, https};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::time::{Instant, sleep, timeout};
use url::Url;
use uuid::Uuid;

use crate::approval::{Registry, now};

const CONNECT: Duration = Duration::from_secs(10);
const ACTIVATION: Duration = Duration::from_secs(15);

fn lifecycle_file(directory: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(".lifecycle.lock"))
        .context("open lifecycle lock")
}

pub(crate) fn execution_guard(directory: &Path) -> Result<File> {
    let file = lifecycle_file(directory)?;
    file.try_lock_shared()
        .context("setup or device change in progress; retry shortly")?;
    Ok(file)
}

fn lifecycle_lock(directory: &Path) -> Result<File> {
    let file = lifecycle_file(directory)?;
    file.try_lock()
        .context("another setup or device change is in progress")?;
    Ok(file)
}

/// Never replace live settings with an incomplete file. The parent is
/// private before the first byte is written.
fn replace(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let stage = directory.join(format!("{}.tmp", Uuid::new_v4()));
    let mut file = File::create_new(&stage)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&stage, directory.join(name))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&stage);
    }
    result.context("replace Oshioki state")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    sid: String,
    server: String,
    broker: String,
    user: String,
    password: String,
}

fn origin(text: &str) -> Result<String> {
    let url = Url::parse(text).context("invalid server URL")?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/",
        "use an HTTPS origin without credentials or a path"
    );
    Ok(url.origin().ascii_serialization())
}

pub fn is_account_sid(text: &str) -> bool {
    text.strip_prefix("S-1-5-21-").is_some_and(|rest| {
        rest.split('-').count() == 4
            && rest.split('-').all(|part| {
                part.parse::<u32>()
                    .is_ok_and(|number| number.to_string() == part)
            })
    })
}

impl Settings {
    fn render(&self) -> Result<String> {
        ensure!(
            is_account_sid(&self.sid),
            "expected a Windows user account SID"
        );
        for value in [&self.server, &self.broker, &self.user, &self.password] {
            ensure!(
                value.trim() == value && !value.chars().any(char::is_control),
                "settings cannot contain control characters or surrounding whitespace"
            );
        }
        let server = origin(&self.server)?;
        let broker = Url::parse(&self.broker).context("invalid broker URL")?;
        ensure!(
            broker.host().is_some()
                && broker.username().is_empty()
                && broker.password().is_none()
                && broker.query().is_none()
                && broker.fragment().is_none()
                && matches!(broker.path(), "" | "/"),
            "give a broker URL without credentials or a path"
        );
        check_nats_url(&self.broker, false)?;
        ensure!(
            !self.user.is_empty() && !self.password.is_empty(),
            "enter the host's NATS credentials"
        );
        Ok(format!(
            "SERVER_URL={server}\nNATS_URL={}\nNATS_USER={}\nNATS_PASS={}\nOSHIOKI_ALLOWED_SIDS={}\n",
            self.broker, self.user, self.password, self.sid
        ))
    }
}

pub fn configure(directory: &Path, settings: &Settings, reconfigure: bool) -> Result<()> {
    let _lock = lifecycle_lock(directory)?;
    let config_path = directory.join("config.env");
    let exists = config_path.try_exists()?;
    ensure!(
        reconfigure || !exists,
        "already configured; use -Reconfigure to change the broker or caller"
    );
    let mut rendered = settings.render()?;
    // Preserve optional additive UAC / WebAuthn keys across reconfiguration so
    // rolling back or changing the broker does not discard UAC settings.
    if reconfigure && exists {
        let existing = fs::read_to_string(&config_path).context("read existing config.env")?;
        for key in ["OSHIOKI_RP_ID=", "OSHIOKI_UAC_ADMIN="] {
            if let Some(line) = existing.lines().find(|l| l.trim().starts_with(key)) {
                rendered.push_str(line.trim());
                rendered.push('\n');
            }
        }
    }
    replace(directory, "config.env", rendered.as_bytes())
}

fn read_config_value(directory: &Path, key: &str) -> Result<Option<String>> {
    let path = directory.join("config.env");
    if !path.try_exists()? {
        return Ok(None);
    }
    let text = fs::read_to_string(path).context("read config.env")?;
    let prefix = format!("{key}=");
    Ok(text
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty()))
}

/// Returns the configured dedicated local admin account for Windows UAC, if any.
pub fn read_uac_admin(directory: &Path) -> Result<Option<String>> {
    let Some(account) = read_config_value(directory, "OSHIOKI_UAC_ADMIN")? else {
        return Ok(None);
    };
    crate::uac_admin::validate_uac_admin_account_name(&account)?;
    Ok(Some(account))
}

/// Builds a validated `HookConfigV1` for `WebAuthn` verification using the
/// canonical `SERVER_URL` and optional additive `OSHIOKI_RP_ID` override.
pub fn read_hook_config(directory: &Path) -> Result<HookConfigV1> {
    let server_origin = server(directory)?;
    let parsed = Url::parse(&server_origin).context("invalid SERVER_URL")?;
    let rp_id = match read_config_value(directory, "OSHIOKI_RP_ID")? {
        Some(custom) => custom,
        None => parsed
            .host_str()
            .context("SERVER_URL has no hostname for WebAuthn rp_id")?
            .to_owned(),
    };
    let config = HookConfigV1 {
        version: VERSION_V1,
        origin: server_origin.clone(),
        rp_id,
        server_base_url: server_origin,
    };
    config.validate()?;
    Ok(config)
}

fn update_config_key(directory: &Path, key: &str, value: &str) -> Result<()> {
    let path = directory.join("config.env");
    ensure!(
        path.try_exists()?,
        "configure the host first before enabling Windows UAC"
    );
    let existing = fs::read_to_string(&path).context("read config.env")?;
    let prefix = format!("{key}=");
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| !line.trim().starts_with(&prefix))
        .map(ToOwned::to_owned)
        .collect();
    lines.push(format!("{key}={value}"));
    let mut rendered = lines.join("\n");
    rendered.push('\n');
    replace(directory, "config.env", rendered.as_bytes())
}

/// Provisions the dedicated Windows UAC local admin account (on Windows) and
/// atomically records `OSHIOKI_UAC_ADMIN` in `config.env`.
pub fn configure_uac(directory: &Path, account: &str, allowed_sids: &[String]) -> Result<()> {
    crate::uac_admin::validate_uac_admin_account_name(account)?;
    let _lock = lifecycle_lock(directory)?;
    #[cfg(windows)]
    crate::uac_admin::provision_uac_admin(account, allowed_sids, None)?;
    #[cfg(not(windows))]
    let _ = allowed_sids;
    update_config_key(directory, "OSHIOKI_UAC_ADMIN", account)
}

fn server(directory: &Path) -> Result<String> {
    let text = fs::read_to_string(directory.join("config.env"))?;
    origin(
        text.lines()
            .find_map(|line| line.strip_prefix("SERVER_URL="))
            .context("configure the server before enrolling")?,
    )
}

pub async fn connect(directory: &Path) -> Result<NatsTransport> {
    timeout(CONNECT, NatsTransport::from_config_dir(directory))
        .await
        .context("the approval bus did not answer")?
        .map_err(|_| anyhow::anyhow!("cannot connect to the approval bus; check config.env"))
}

fn read_registry(directory: &Path) -> Result<Registry> {
    if directory.join("devices.json").try_exists()? {
        return Registry::load(directory);
    }
    Ok(Registry {
        devices: DeviceRegistryV1 {
            version: VERSION_V1,
            devices: Vec::new(),
        },
        revocation_epoch: 0,
    })
}

fn save(directory: &Path, registry: &Registry) -> Result<()> {
    registry.devices.validate()?;
    replace(
        directory,
        "devices.json",
        &serde_json::to_vec_pretty(registry)?,
    )
}

fn confirm(device: &DevicePublicRecordV1, typed: &str) -> Result<()> {
    device.validate()?;
    ensure!(
        is_uac_device(device) && device.active,
        "only an active Secure Enclave or WebAuthn device may be pinned"
    );
    let text: String = typed.split_whitespace().collect();
    ensure!(
        text == device.fingerprint || text == device.fingerprint[..12],
        "fingerprint did not match; start a new enrollment"
    );
    Ok(())
}

fn prompt(device: &DevicePublicRecordV1) -> Result<()> {
    match device.kind {
        DeviceKindV1::SecureEnclave => {
            eprintln!(
                "The Mac reports a Secure Enclave key (valid for osudo and Windows UAC). Check that on the Mac."
            );
            eprint!(
                "Type the first 12 fingerprint characters from the Mac, keeping case (Enter cancels): "
            );
        }
        DeviceKindV1::Webauthn => {
            eprintln!(
                "The browser/phone reports a WebAuthn passkey (valid for Windows UAC; osudo still requires a Mac Secure Enclave key)."
            );
            eprint!(
                "Type the first 12 fingerprint characters shown on the device, keeping case (Enter cancels): "
            );
        }
        DeviceKindV1::Software => {
            bail!("software keys cannot be pinned on Windows");
        }
    }
    io::stderr().flush()?;
    let mut typed = String::new();
    io::stdin().read_line(&mut typed)?;
    confirm(device, &typed)
}

fn add(registry: &mut Registry, device: &DevicePublicRecordV1) -> Result<()> {
    if let Some(old) = registry
        .devices
        .devices
        .iter()
        .find(|d| d.fingerprint == device.fingerprint)
    {
        ensure!(
            old == device,
            "this fingerprint already has a different or revoked record"
        );
    } else {
        registry.devices.devices.push(device.clone());
    }
    registry.devices.validate()?;
    Ok(())
}

pub fn pin_record(directory: &Path, path: &Path) -> Result<()> {
    let device: DevicePublicRecordV1 = serde_json::from_slice(&fs::read(path)?)?;
    device.validate()?;
    ensure!(
        is_uac_device(&device) && device.active,
        "expected an active Secure Enclave or WebAuthn key"
    );
    prompt(&device)?;
    let _lock = lifecycle_lock(directory)?;
    let mut registry = read_registry(directory)?;
    add(&mut registry, &device)?;
    save(directory, &registry)?;
    println!("Pinned {}", device.fingerprint);
    Ok(())
}

fn owner(directory: &Path) -> Result<OwnerSecret> {
    let path = directory.join("owner.json");
    if path.try_exists()? {
        return serde_json::from_slice(&fs::read(path)?).context("invalid owner.json");
    }
    let secret = OwnerSecret(rand::random());
    replace(directory, "owner.json", &serde_json::to_vec(&secret)?)?;
    Ok(secret)
}

struct Invitation {
    secret: [u8; 32],
    activation_secret: OwnerSecret,
    intent: EnrollmentIntentV1,
}

impl Invitation {
    fn new(owner: OwnerSecret) -> Self {
        let secret: [u8; 32] = rand::random();
        let activation_secret = OwnerSecret::generate();
        let id = Uuid::new_v4().to_string();
        Self {
            secret,
            intent: EnrollmentIntentV1 {
                owner_secret: Some(owner),
                activation_secret_hash: Some(activation_secret.sha256_hex()),
                version: VERSION_V1,
                reply_subject: format!("oshioki.enrollment.submission.{id}"),
                enrollment_id: id,
                secret_hash: encode_base64url(&Sha256::digest(secret)),
                expires_at: now().saturating_add(300),
            },
            activation_secret,
        }
    }

    fn verify(
        &self,
        submission: &EnrollmentSubmissionV1,
        hook_config: &HookConfigV1,
    ) -> Result<DevicePublicRecordV1> {
        ensure!(
            submission.enrollment_id() == self.intent.enrollment_id,
            "wrong enrollment"
        );
        match submission {
            EnrollmentSubmissionV1::SecureEnclave(submission) => {
                verify_native_enrollment_v1(submission, &self.secret).context("verify enrollment")
            }
            EnrollmentSubmissionV1::Webauthn(submission) => {
                verify_enrollment_v1(submission, &self.secret, hook_config)
                    .context("verify WebAuthn enrollment")
            }
            EnrollmentSubmissionV1::Software(_) => {
                bail!("only a Mac Secure Enclave or browser/phone WebAuthn passkey can enroll")
            }
        }
    }

    fn check_time(&self) -> Result<()> {
        ensure!(
            self.intent.expires_at.saturating_sub(now()) > ACTIVATION.as_secs().cast_signed(),
            "invitation expired or too little time to activate; start again"
        );
        Ok(())
    }
}

pub async fn enroll(directory: &Path) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "enroll in a private terminal"
    );
    let hook_config = read_hook_config(directory)?;
    let base = hook_config.server_base_url.clone();
    let transport = connect(directory).await?;
    let (invitation, epoch) = {
        let _lock = lifecycle_lock(directory)?;
        (
            Invitation::new(owner(directory)?),
            read_registry(directory)?.revocation_epoch,
        )
    };
    let id = &invitation.intent.enrollment_id;
    let deadline = Instant::now() + Duration::from_secs(300);
    let stream = timeout(
        CONNECT,
        transport.publish_enrollment_intent(&invitation.intent),
    )
    .await??;
    let link = format!(
        "{base}/enroll/{id}#{}",
        encode_base64url(&invitation.secret)
    );
    println!(
        "Pair a Mac (osudo + Windows UAC) with:\n  oshioki-agent pair - --label my-mac\nOr open this private link on a phone or browser (Windows UAC) within five minutes:\n  {link}"
    );
    io::stdout().flush()?;
    let submission = transport.await_submission(id, stream, deadline).await?;
    let device = invitation.verify(&submission, &hook_config)?;
    invitation.check_time()?;
    prompt(&device)?;
    let _lock = lifecycle_lock(directory)?;
    invitation.check_time()?;
    let mut registry = read_registry(directory)?;
    ensure!(
        registry.revocation_epoch == epoch && server(directory)? == base,
        "configuration changed; enroll again"
    );
    add(&mut registry, &device)?;
    let activation = ActivationV1 {
        version: VERSION_V1,
        enrollment_id: id.clone(),
        device: device.clone(),
        activation_secret: Some(invitation.activation_secret.clone()),
    };
    let url = format!("{base}/api/v1/devices/{}", device.fingerprint);
    // Only HTTPS read-back can confirm the complete server record. A NATS
    // participant can publish an acknowledgement for its own submission.
    timeout(ACTIVATION, async {
        loop {
            transport.publish_activation(&activation).await?;
            if let Ok(bytes) = https::get(&url).await
                && serde_json::from_slice::<DevicePublicRecordV1>(&bytes)
                    .is_ok_and(|served| served == device)
            {
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .context("server did not confirm the device; no local pin was added")??;
    save(directory, &registry)?;
    println!("Enrolled {}", device.fingerprint);
    Ok(())
}

fn disable(directory: &Path, fingerprint: &str) -> Result<Registry> {
    ensure!(
        decode_base64url(fingerprint).is_ok_and(|bytes| bytes.len() == 16),
        "expected a full fingerprint"
    );
    let mut registry = read_registry(directory)?;
    let Some(pin) = registry
        .devices
        .devices
        .iter_mut()
        .find(|device| device.fingerprint == fingerprint)
    else {
        // The first attempt may have removed a shared pin before the
        // enrolling host recovered its owner secret.
        println!("No local pin for {fingerprint}. Retrying server revocation.");
        return Ok(registry);
    };
    if pin.active {
        pin.active = false;
        registry.revocation_epoch = registry
            .revocation_epoch
            .checked_add(1)
            .context("revocation epoch exhausted")?;
        save(directory, &registry)?;
    }
    println!("Disabled {fingerprint} locally.");
    Ok(registry)
}

pub async fn revoke(directory: &Path, fingerprint: &str) -> Result<()> {
    let _lock = lifecycle_lock(directory)?;
    let registry = disable(directory, fingerprint)?;
    let owner = if directory.join("owner.json").try_exists()? {
        Some(owner(directory)?)
    } else {
        None
    };
    timeout(Duration::from_secs(30), async {
        connect(directory).await?.revoke(fingerprint, owner).await
    })
    .await
    .context("server acknowledgement timed out; retry revoke")?
    .context("could not confirm revocation; retry revoke")?;
    let url = format!("{}/api/v1/devices/{fingerprint}", server(directory)?);
    finish_revocation(
        directory,
        registry,
        fingerprint,
        https::device_active(&url, fingerprint).await,
    )
}

fn finish_revocation(
    directory: &Path,
    mut registry: Registry,
    fingerprint: &str,
    active: Option<bool>,
) -> Result<()> {
    let active =
        active.context("could not verify server status; no active local pin, retry revoke")?;
    // A shared identity can remain active on its original host. Keep the
    // epoch, but free the local slot so a trusted Mac can pair again.
    let pins = &mut registry.devices.devices;
    let count = pins.len();
    pins.retain(|device| device.fingerprint != fingerprint);
    if pins.len() != count {
        save(directory, &registry)?;
    }
    ensure!(
        !active,
        "still active on the server; restore the original owner.json on the enrolling host and retry revoke"
    );
    println!("No active server record. Revoke on every other paired host too.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oshioki_protocol::{
        NativeEnrollmentSubmissionV1, native_enrollment_proof, native_transcript_hmac_for_kind,
    };
    use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
    use p256::elliptic_curve::Generate as _;

    fn settings() -> Settings {
        Settings {
            sid: "S-1-5-21-123-456-789-1001".into(),
            server: "https://example.org:8443/".into(),
            broker: "tls://example.org:4222".into(),
            user: "test".into(),
            password: "test".into(),
        }
    }

    #[test]
    fn setup_does_not_accept_extra_rules_or_remote_plaintext() {
        assert!(
            settings()
                .render()
                .unwrap()
                .contains("SERVER_URL=https://example.org:8443\n")
        );
        for sid in [
            "S-1-1-0",
            "S-1-5-32-544",
            "S-1-5-21-1-2-3-4)",
            "S-1-5-21-1-2-3-4,other",
        ] {
            assert!(!is_account_sid(sid));
        }
        for broker in [
            "nats://example.org",
            "tls://user:pass@host",
            "tls://host\nNATS_USER=other",
        ] {
            assert!(
                Settings {
                    broker: broker.into(),
                    ..settings()
                }
                .render()
                .is_err()
            );
        }
        for server in [
            "https://name@host",
            "http://example.org",
            "https://host/path",
            "https://host/#secret",
        ] {
            assert!(origin(server).is_err());
        }
        assert!(
            Settings {
                password: "test\nOSHIOKI_ALLOWED_SIDS=bad".into(),
                ..settings()
            }
            .render()
            .is_err()
        );
    }

    fn submission(invitation: &Invitation) -> NativeEnrollmentSubmissionV1 {
        let key = SigningKey::generate();
        let public = key.verifying_key().to_sec1_point(false);
        let proof = native_enrollment_proof(
            &invitation.secret,
            public.as_bytes(),
            &[6; 32],
            &[7; 32],
            "test",
        );
        let signature: Signature = key.sign(&proof);
        let mut record = NativeEnrollmentSubmissionV1 {
            version: VERSION_V1,
            enrollment_id: invitation.intent.enrollment_id.clone(),
            credential_public_key: encode_base64url(public.as_bytes()),
            box_public_key: encode_base64url(&[6; 32]),
            api_token_hash: encode_base64url(&[7; 32]),
            label: "test".into(),
            proof_signature: encode_base64url(signature.to_der().as_bytes()),
            transcript_hmac: String::new(),
        };
        record.transcript_hmac = encode_base64url(
            &native_transcript_hmac_for_kind(
                &invitation.secret,
                &record,
                DeviceKindV1::SecureEnclave,
            )
            .unwrap(),
        );
        record
    }

    fn test_hook_config() -> HookConfigV1 {
        HookConfigV1 {
            version: VERSION_V1,
            origin: "https://example.org:8443".into(),
            rp_id: "example.org".into(),
            server_base_url: "https://example.org:8443".into(),
        }
    }

    #[test]
    fn enrollment_requires_the_right_kind_transcript_time_and_fingerprint() {
        let mut invitation = Invitation::new(OwnerSecret([1; 32]));
        invitation.intent.validate().unwrap();
        let cfg = test_hook_config();
        let mut record = submission(&invitation);
        let hardware = |record| EnrollmentSubmissionV1::SecureEnclave(record);
        let device = invitation.verify(&hardware(record.clone()), &cfg).unwrap();
        confirm(&device, &device.fingerprint[..12]).unwrap();
        confirm(&device, &device.fingerprint).unwrap();
        for code in ["", "wrong", &device.fingerprint[..11]] {
            assert!(confirm(&device, code).is_err());
        }
        assert!(
            invitation
                .verify(&EnrollmentSubmissionV1::Software(record.clone()), &cfg)
                .is_err()
        );
        record.label = "other".into();
        assert!(invitation.verify(&hardware(record), &cfg).is_err());
        invitation.intent.expires_at = now();
        assert!(invitation.check_time().is_err());
    }

    #[test]
    fn uac_admin_and_rp_id_survive_reconfigure() {
        let root = std::env::temp_dir().join(format!("oshioki-uac-cfg-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        configure(&root, &settings(), false).unwrap();
        assert_eq!(read_uac_admin(&root).unwrap(), None);
        let cfg = read_hook_config(&root).unwrap();
        assert_eq!(cfg.origin, "https://example.org:8443");
        assert_eq!(cfg.rp_id, "example.org");

        update_config_key(&root, "OSHIOKI_UAC_ADMIN", "oshioki-admin").unwrap();
        update_config_key(&root, "OSHIOKI_RP_ID", "rp.example.org").unwrap();
        assert_eq!(
            read_uac_admin(&root).unwrap().as_deref(),
            Some("oshioki-admin")
        );
        assert_eq!(read_hook_config(&root).unwrap().rp_id, "rp.example.org");

        // Reconfiguring NATS preserves additive UAC/RP settings.
        configure(&root, &settings(), true).unwrap();
        assert_eq!(
            read_uac_admin(&root).unwrap().as_deref(),
            Some("oshioki-admin")
        );
        assert_eq!(read_hook_config(&root).unwrap().rp_id, "rp.example.org");

        for name in ["config.env", ".lifecycle.lock"] {
            let _ = fs::remove_file(root.join(name));
        }
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn shared_mac_can_pair_again_after_a_confirmed_local_revocation() {
        let root = std::env::temp_dir().join(format!("oshioki-revoke-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let invitation = Invitation::new(OwnerSecret([1; 32]));
        let cfg = test_hook_config();
        let device = invitation
            .verify(
                &EnrollmentSubmissionV1::SecureEnclave(submission(&invitation)),
                &cfg,
            )
            .unwrap();
        let mut before = read_registry(&root).unwrap();
        add(&mut before, &device).unwrap();
        save(&root, &before).unwrap();
        let disabled = disable(&root, &device.fingerprint).unwrap();
        // Uncertain remote status retains the inactive entry for retry.
        assert!(finish_revocation(&root, disabled.clone(), &device.fingerprint, None).is_err());
        assert_eq!(Registry::load(&root).unwrap(), disabled);
        assert_eq!(disable(&root, &device.fingerprint).unwrap(), disabled);
        // The owner must still revoke the shared record on the server, but
        // a local operator can explicitly pair the same trusted key again.
        assert!(finish_revocation(&root, disabled, &device.fingerprint, Some(true)).is_err());
        let mut cleared = Registry::load(&root).unwrap();
        assert!(cleared.devices.devices.is_empty());
        // Restoring owner.json must let the enrolling host retry the server
        // operation without re-pairing or changing the local epoch.
        let retry = disable(&root, &device.fingerprint).unwrap();
        assert_eq!(retry, cleared);
        finish_revocation(&root, retry, &device.fingerprint, Some(false)).unwrap();
        assert_eq!(Registry::load(&root).unwrap(), cleared);
        assert!(disable(&root, "bad").is_err());
        add(&mut cleared, &device).unwrap();
        assert!(crate::approval::authorize(&before, &cleared, &device, 100, 99).is_err());
        save(&root, &cleared).unwrap();
        let disabled = disable(&root, &device.fingerprint).unwrap();
        finish_revocation(&root, disabled, &device.fingerprint, Some(false)).unwrap();
        assert!(Registry::load(&root).unwrap().devices.devices.is_empty());
        fs::remove_file(root.join("devices.json")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn private_state_survives_reconfiguration_and_revocation_invalidates_pending_requests() {
        let root = std::env::temp_dir().join(format!("oshioki-windows-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let directory = root.as_path();
        let invitation = Invitation::new(owner(directory).unwrap());
        let cfg = test_hook_config();
        let device = invitation
            .verify(
                &EnrollmentSubmissionV1::SecureEnclave(submission(&invitation)),
                &cfg,
            )
            .unwrap();
        let mut registry = read_registry(directory).unwrap();
        add(&mut registry, &device).unwrap();
        add(&mut registry, &device).unwrap();
        save(directory, &registry).unwrap();
        configure(directory, &settings(), false).unwrap();
        assert!(configure(directory, &settings(), false).is_err());
        configure(directory, &settings(), true).unwrap();
        assert_eq!(Registry::load(directory).unwrap(), registry);
        assert_eq!(
            Some(owner(directory).unwrap()),
            invitation.intent.owner_secret
        );
        let guard = lifecycle_lock(directory).unwrap();
        assert!(lifecycle_lock(directory).is_err());
        assert!(execution_guard(directory).is_err());
        drop(guard);
        let starting = execution_guard(directory).unwrap();
        assert!(execution_guard(directory).is_ok());
        assert!(lifecycle_lock(directory).is_err());
        drop(starting);
        let mut disabled = disable(directory, &device.fingerprint).unwrap();
        assert!(disabled.approvers().is_empty());
        assert_eq!(disabled.revocation_epoch, 1);
        assert!(add(&mut disabled, &device).is_err());
        assert!(crate::approval::authorize(&registry, &disabled, &device, 100, 99).is_err());
        for name in [
            "owner.json",
            "config.env",
            "devices.json",
            ".lifecycle.lock",
        ] {
            fs::remove_file(directory.join(name)).unwrap();
        }
        fs::remove_dir(directory).unwrap();
    }
}
