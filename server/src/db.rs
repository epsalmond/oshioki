use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use oshioki_protocol::{
    AuthDecisionV1, AuthEnvelopeV1, DecisionV1, DeliveryV1, DeviceKindV1, DevicePublicRecordV1,
    EnrollmentStatusV1, EnrollmentSubmissionV1, RequestEnvelopeV1, ToolApprovalDecisionV1,
    ToolApprovalEnvelopeV1, ToolDeliveryV1, UacDecisionV1, UacEnvelopeV1, VerifiedAssertionV1,
    native_credential_id,
};
use p256::elliptic_curve::subtle::ConstantTimeEq as _;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use url::Url;

/// The server keeps request state only briefly after its local receipt time.
/// This bound is intentionally independent of timestamps supplied by a
/// publisher, including timestamps in a conflicting redelivery.
pub const SERVER_REQUEST_RETENTION_SECS: i64 = 5 * 60;
pub const PUSH_MAX_ENDPOINT_BYTES: usize = 2048;
pub const PUSH_AUTH_BYTES: usize = 16;
pub const PUSH_P256DH_BYTES: usize = 65;
// A browser normally has one endpoint. Leave room for overlapping rotations.
const PUSH_MEMBERSHIPS_PER_DEVICE: i64 = 4;
pub const PUSH_MAX_ATTEMPTS: i64 = 5;
pub const PUSH_LEASE_SECS: i64 = 30;
pub const PUSH_DISABLED_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
/// Maximum serialized byte size for a single queued decision outbox payload.
/// Keeps any single browser decision well below NATS's default 1 MiB limit.
pub const MAX_DECISION_BYTES: usize = 64 * 1024;
/// Schema version this binary writes after migrate. Older files snapshot,
/// then move forward; newer files refuse to open. See `docs/compatibility.md`.
pub const SCHEMA_VERSION: i64 = 6;

pub struct Store {
    connection: Mutex<Connection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertResult {
    Inserted,
    Identical,
    Conflict,
}

#[derive(Debug)]
pub struct SealedRequest {
    pub body_json: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct SealedToolRequest {
    pub body_json: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct OutboxItem {
    pub id: i64,
    pub subject: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct PendingRequest {
    lane: String,
    request_id: String,
    expires_at: i64,
}

pub enum BrowserInbox {
    Active(Vec<PendingRequest>),
    Revoked(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct PushStatus {
    pub version: u8,
    pub enabled: bool,
    pub registered: bool,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct PushItem {
    pub id: i64,
    pub endpoint_id: String,
    pub endpoint: String,
    pub p256dh: Vec<u8>,
    pub auth: Vec<u8>,
    pub payload: Vec<u8>,
    pub request_kind: String,
    pub request_id: String,
    pub expires_at: i64,
    pub claim_token: String,
    pub attempts: i64,
}

type ExistingEndpoint = (String, Option<Vec<u8>>, Vec<u8>, Vec<u8>);

type PushClaimRow = (
    i64,
    String,
    String,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    i64,
    i64,
);

#[derive(Debug, Serialize)]
pub struct EnrollmentView {
    pub status: EnrollmentStatusV1,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestLifecycle {
    Pending,
    Gone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionRejected {
    Replayed,
    SignCountRegression { asserted: u32, stored: u32 },
}

impl std::fmt::Display for AssertionRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Replayed => f.write_str("replayed WebAuthn assertion"),
            Self::SignCountRegression { asserted, stored } => {
                write!(
                    f,
                    "WebAuthn sign_count did not advance (asserted {asserted}, stored {stored})"
                )
            }
        }
    }
}

impl std::error::Error for AssertionRejected {}

// Additive on schema 6. Old servers can still read every original table.
const OWNERS: &str = "
CREATE TABLE IF NOT EXISTS enrollment_owners (
  id TEXT PRIMARY KEY REFERENCES enrollments(id), owner_hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollment_activation_policy (
  enrollment_id TEXT PRIMARY KEY REFERENCES enrollments(id),
  activation_secret_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_owners (
  fingerprint TEXT PRIMARY KEY REFERENCES devices(fingerprint), owner_hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox_abandoned (
  id INTEGER PRIMARY KEY REFERENCES outbox(id) ON DELETE CASCADE,
  abandoned_at INTEGER NOT NULL,
  last_error TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS seen_assertions (
  device_fingerprint TEXT NOT NULL,
  assertion_hash TEXT NOT NULL,
  seen_at INTEGER NOT NULL,
  PRIMARY KEY (device_fingerprint, assertion_hash)
);
CREATE INDEX IF NOT EXISTS seen_assertions_seen_at ON seen_assertions(seen_at);
CREATE INDEX IF NOT EXISTS pending_enrollment_expiry ON enrollments(expires_at) WHERE status='pending';";

fn same_owner(stored: Option<&[u8]>, presented: Option<&[u8]>) -> bool {
    matches!((stored, presented), (Some(a), Some(b)) if bool::from(a.ct_eq(b)))
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create state directory {}", parent.display()))?;
        }
        let mut connection = Connection::open(path)
            .with_context(|| format!("open SQLite state {}", path.display()))?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0..=5 => {
                create_verified_restore_snapshot(&connection, path, version)?;
                if version < 1 {
                    connection.execute_batch(MIGRATION_V1)?;
                }
                if version < 2 {
                    connection.execute_batch(MIGRATION_V2)?;
                }
                if version < 3 {
                    connection.execute_batch(MIGRATION_V3)?;
                }
                if version < 4 {
                    connection.execute_batch(MIGRATION_V4)?;
                }
                if version < 5 {
                    migrate_v5(&connection)?;
                }
                migrate_v6(&connection)?;
            }
            SCHEMA_VERSION => {}
            newer => bail!("unsupported database schema version {newer}"),
        }
        connection.execute_batch(OWNERS)?;
        // Older servers can leave extra memberships, including after a rollback.
        // Keep the v5 schema, endpoint capabilities and stable membership IDs.
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let oversized = tx
            .prepare(
                "SELECT device_fingerprint FROM push_subscriptions WHERE disabled_at IS NULL
                 GROUP BY device_fingerprint HAVING COUNT(*) > ?1",
            )?
            .query_map([PUSH_MEMBERSHIPS_PER_DEVICE], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !oversized.is_empty() {
            let now = unix_now();
            for fingerprint in oversized {
                trim_push_memberships(&tx, &fingerprint, None, now)?;
            }
            abandon_ineligible_pushes(&tx, now)?;
        }
        tx.commit()?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    #[cfg(test)]
    fn memory() -> Result<Self> {
        let connection = Connection::open_in_memory()?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.execute_batch(MIGRATION_V1)?;
        connection.execute_batch(MIGRATION_V2)?;
        connection.execute_batch(MIGRATION_V3)?;
        connection.execute_batch(MIGRATION_V4)?;
        migrate_v5(&connection)?;
        migrate_v6(&connection)?;
        connection.execute_batch(OWNERS)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn ready(&self) -> Result<()> {
        let connection = self.lock()?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            bail!("unsupported database schema version {version}");
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn put_device(&self, device: &DevicePublicRecordV1) -> Result<()> {
        device.validate().context("validate device")?;
        let api_token_hash = oshioki_protocol::decode_base64url(&device.api_token_hash)?;
        let public_json = serde_json::to_string(device)?;
        self.lock()?.execute(
            "INSERT INTO devices(fingerprint, credential_id, api_token_hash, public_record_json, active, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, unixepoch())
             ON CONFLICT(fingerprint) DO UPDATE SET credential_id=excluded.credential_id,
               api_token_hash=excluded.api_token_hash, public_record_json=excluded.public_record_json,
               active=excluded.active, updated_at=unixepoch()",
            params![device.fingerprint, device.credential_id, api_token_hash, public_json, device.active],
        )?;
        Ok(())
    }

    pub fn active_device(&self, fingerprint: &str) -> Result<Option<DevicePublicRecordV1>> {
        let json = self
            .lock()?
            .query_row(
                "SELECT public_record_json FROM devices WHERE fingerprint=?1 AND active=1",
                [fingerprint],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        json.map(|value| serde_json::from_str(&value).context("decode stored device"))
            .transpose()
    }

    #[cfg(test)]
    pub fn set_device_active(&self, fingerprint: &str, active: bool) -> Result<bool> {
        assert!(!active);
        self.revoke_device(fingerprint, None)
    }

    pub fn revoke_device(&self, fingerprint: &str, owner: Option<&[u8]>) -> Result<bool> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT owner_hash FROM device_owners WHERE fingerprint=?1",
                [fingerprint],
                |row| row.get(0),
            )
            .optional()?;
        if stored.is_some() && !same_owner(stored.as_deref(), owner) {
            return Ok(false);
        }
        let changed = transaction.execute(
            "UPDATE devices SET active=0, updated_at=unixepoch() WHERE fingerprint=?1",
            [fingerprint],
        )?;
        if changed != 0 {
            transaction.execute(
                "UPDATE push_subscriptions SET disabled_at=unixepoch(), updated_at=unixepoch()
                 WHERE device_fingerprint=?1 AND disabled_at IS NULL",
                [fingerprint],
            )?;
            abandon_ineligible_pushes(&transaction, unix_now())?;
        }
        transaction.commit()?;
        Ok(changed == 1)
    }

    #[cfg(test)]
    fn register_push_subscription(
        &self,
        token: &[u8],
        endpoint: &str,
        p256dh: &[u8],
        auth: &[u8],
        expiration_at: Option<i64>,
        now: i64,
    ) -> Result<String> {
        self.register_push_membership(token, endpoint, p256dh, auth, expiration_at, None, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_push_membership(
        &self,
        token: &[u8],
        endpoint: &str,
        p256dh: &[u8],
        auth: &[u8],
        expiration_at: Option<i64>,
        installation_token: Option<&str>,
        now: i64,
    ) -> Result<String> {
        let token_hash = Sha256::digest(token).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let fingerprint: String = transaction
            .query_row(
                "SELECT fingerprint FROM devices WHERE api_token_hash=?1 AND active=1
             AND COALESCE(json_extract(public_record_json, '$.kind'), 'webauthn')='webauthn'",
                [&token_hash],
                |row| row.get(0),
            )
            .optional()?
            .context("active WebAuthn device not found")?;
        validate_push_endpoint(endpoint)?;
        if p256dh.len() != PUSH_P256DH_BYTES
            || p256dh.first() != Some(&4)
            || p256::PublicKey::from_sec1_bytes(p256dh).is_err()
        {
            bail!("invalid p256dh key");
        }
        if auth.len() != PUSH_AUTH_BYTES {
            bail!("invalid auth secret");
        }
        if expiration_at.is_some_and(|expiry| expiry <= now) {
            bail!("expired subscription");
        }
        let supplied_hash = installation_token
            .map(installation_token_hash)
            .transpose()?;
        let existing: Option<ExistingEndpoint> = transaction.query_row(
            "SELECT id, installation_token_hash, p256dh, auth FROM push_endpoints WHERE endpoint=?1",
            [endpoint], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?;
        let endpoint_id = if let Some((id, stored_hash, stored_key, stored_auth)) = existing {
            let active_member: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM push_subscriptions s JOIN devices d ON d.fingerprint=s.device_fingerprint
                 WHERE s.endpoint_id=?1 AND s.device_fingerprint=?2 AND s.disabled_at IS NULL AND d.active=1)",
                params![id, fingerprint], |row| row.get(0),
            )?;
            if let Some(stored_hash) = stored_hash {
                match supplied_hash.as_ref() {
                    Some(hash) if hash == &stored_hash => {}
                    None if active_member && stored_key == p256dh && stored_auth == auth => {
                        // Safe old-client refresh cannot reactivate a dead physical endpoint.
                        let active: bool = transaction.query_row(
                            "SELECT disabled_at IS NULL FROM push_endpoints WHERE id=?1",
                            [&id],
                            |row| row.get(0),
                        )?;
                        if !active {
                            bail!(
                                "push endpoint capability conflict; replace browser subscription"
                            );
                        }
                    }
                    _ => bail!("push endpoint capability conflict; replace browser subscription"),
                }
            } else if !active_member {
                let owned: bool = transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM push_subscriptions s JOIN devices d ON d.fingerprint=s.device_fingerprint
                     WHERE s.endpoint_id=?1 AND s.disabled_at IS NULL AND d.active=1
                       AND EXISTS (SELECT 1 FROM push_endpoints e WHERE e.id=s.endpoint_id AND e.disabled_at IS NULL))", [&id], |row| row.get(0),
                )?;
                if owned {
                    bail!("push endpoint belongs to another active device");
                }
                transaction.execute(
                    "UPDATE push_subscriptions SET disabled_at=COALESCE(disabled_at,?2), updated_at=?2 WHERE endpoint_id=?1",
                    params![id, now],
                )?;
            }
            transaction.execute(
                "UPDATE push_endpoints SET p256dh=?2, auth=?3, expiration_at=?4,
                 installation_token_hash=COALESCE(installation_token_hash,?5), updated_at=?6,
                 disabled_at=NULL, last_error=NULL WHERE id=?1",
                params![id, p256dh, auth, expiration_at, supplied_hash, now],
            )?;
            id
        } else {
            let id = format!("pe_{}", uuid::Uuid::new_v4().simple());
            transaction.execute(
                "INSERT INTO push_endpoints(id, endpoint, p256dh, auth, expiration_at, installation_token_hash, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?7)",
                params![id, endpoint, p256dh, auth, expiration_at, supplied_hash, now],
            )?;
            id
        };
        let candidate = format!("ps_{}", uuid::Uuid::new_v4().simple());
        let id: String = transaction.query_row(
            "INSERT INTO push_subscriptions(id, endpoint_id, device_fingerprint, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?4) ON CONFLICT(endpoint_id,device_fingerprint)
             DO UPDATE SET updated_at=excluded.updated_at, disabled_at=NULL RETURNING id",
            params![candidate, endpoint_id, fingerprint, now],
            |row| row.get(0),
        )?;
        trim_push_memberships(&transaction, &fingerprint, Some(&id), now)?;
        // Reclaims and rotations can leave queued work without a recipient.
        abandon_ineligible_pushes(&transaction, now)?;
        transaction.commit()?;
        Ok(id)
    }

    // The browser can recover a missed notification without downloading,
    // decrypting or acknowledging any request. Keep all reads on one snapshot.
    pub fn browser_pending(
        &self,
        token: &[u8],
        now: i64,
        include_uac: bool,
    ) -> Result<Option<BrowserInbox>> {
        let mut connection = self.lock()?;
        let tx = connection.transaction()?;
        let device: Option<(String, bool)> = tx
            .query_row(
                "SELECT fingerprint, active FROM devices WHERE api_token_hash=?1
             AND COALESCE(json_extract(public_record_json, '$.kind'), 'webauthn')='webauthn'",
                [Sha256::digest(token).to_vec()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((fingerprint, active)) = device else {
            return Ok(None);
        };
        if !active {
            return Ok(Some(BrowserInbox::Revoked(fingerprint)));
        }
        let sql = if include_uac {
            "SELECT 'request' AS lane, r.id, r.expires_at FROM requests r
               JOIN sealed_bodies b ON b.request_id=r.id
               WHERE b.fingerprint=?1 AND r.state='pending' AND r.expires_at>?2
             UNION ALL
             SELECT 'auth', r.id, r.expires_at FROM auth_requests r
               JOIN auth_sealed_bodies b ON b.request_id=r.id
               WHERE b.fingerprint=?1 AND r.state='pending' AND r.expires_at>?2
             UNION ALL
             SELECT 'tool', r.id, r.expires_at FROM tool_requests r
               JOIN tool_sealed_bodies b ON b.request_id=r.id
               WHERE b.fingerprint=?1 AND r.state='pending' AND r.expires_at>?2
             UNION ALL
             SELECT 'uac', r.id, r.expires_at FROM uac_requests r
               JOIN uac_sealed_bodies b ON b.request_id=r.id
               WHERE b.fingerprint=?1 AND r.state='pending' AND r.expires_at>?2
             ORDER BY expires_at, lane, id LIMIT 128"
        } else {
            "SELECT 'request' AS lane, r.id, r.expires_at FROM requests r
               JOIN sealed_bodies b ON b.request_id=r.id
               WHERE b.fingerprint=?1 AND r.state='pending' AND r.expires_at>?2
             UNION ALL
             SELECT 'auth', r.id, r.expires_at FROM auth_requests r
               JOIN auth_sealed_bodies b ON b.request_id=r.id
               WHERE b.fingerprint=?1 AND r.state='pending' AND r.expires_at>?2
             UNION ALL
             SELECT 'tool', r.id, r.expires_at FROM tool_requests r
               JOIN tool_sealed_bodies b ON b.request_id=r.id
               WHERE b.fingerprint=?1 AND r.state='pending' AND r.expires_at>?2
             ORDER BY expires_at, lane, id LIMIT 128"
        };
        let mut statement = tx.prepare(sql)?;
        let items = statement
            .query_map(params![fingerprint, now], |row| {
                Ok(PendingRequest {
                    lane: row.get(0)?,
                    request_id: row.get(1)?,
                    expires_at: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(BrowserInbox::Active(items)))
    }

    pub fn push_status(&self, token: &[u8]) -> Result<PushStatus> {
        let token_hash = Sha256::digest(token).to_vec();
        let connection = self.lock()?;
        let owner: Option<String> = connection
            .query_row(
                "SELECT fingerprint FROM devices WHERE api_token_hash=?1 AND active=1
                 AND COALESCE(json_extract(public_record_json, '$.kind'), 'webauthn')='webauthn'",
                [&token_hash],
                |row| row.get(0),
            )
            .optional()?;
        let Some(owner) = owner else {
            bail!("active WebAuthn device not found");
        };
        let count: usize = connection
            .query_row(
                "SELECT COUNT(*) FROM push_subscriptions s JOIN push_endpoints e ON e.id=s.endpoint_id
                 WHERE s.device_fingerprint=?1 AND s.disabled_at IS NULL AND e.disabled_at IS NULL
                   AND (e.expiration_at IS NULL OR e.expiration_at>unixepoch())",
                [owner],
                |row| row.get::<_, i64>(0),
            )?
            .try_into()
            .context("push subscription count overflow")?;
        Ok(PushStatus {
            version: 1,
            enabled: true,
            registered: count != 0,
            count,
        })
    }

    pub fn delete_push_subscription(&self, token: &[u8], id: &str, now: i64) -> Result<bool> {
        let token_hash = Sha256::digest(token).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner_exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE api_token_hash=?1 AND active=1
             AND COALESCE(json_extract(public_record_json, '$.kind'), 'webauthn')='webauthn')",
            [&token_hash],
            |row| row.get::<_, i64>(0),
        )? != 0;
        if !owner_exists {
            bail!("active WebAuthn device not found");
        }
        let changed = transaction.execute(
            "UPDATE push_subscriptions SET disabled_at=?3, updated_at=?3
             WHERE id=?1 AND disabled_at IS NULL AND device_fingerprint IN
               (SELECT fingerprint FROM devices WHERE api_token_hash=?2 AND active=1)",
            params![id, token_hash, now],
        )?;
        if changed != 0 {
            abandon_ineligible_pushes(&transaction, now)?;
        }
        transaction.commit()?;
        Ok(changed == 1)
    }

    /// Direct replies have a different trust boundary from broker messages.
    /// Never drain one transport's pending outbox through the other.
    pub fn pin_transport(&self, direct_origin: Option<&str>) -> Result<()> {
        let mut db = self.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pinned: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='tailscale_origin')",
            [], |row| row.get(0))?;
        if pinned {
            let origin: String =
                tx.query_row("SELECT origin FROM tailscale_origin", [], |row| row.get(0))?;
            if direct_origin != Some(&origin) {
                bail!("this state belongs to another Tailscale origin or transport");
            }
        } else if let Some(origin) = direct_origin {
            let populated: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM devices UNION ALL SELECT 1 FROM enrollments
                   UNION ALL SELECT 1 FROM requests UNION ALL SELECT 1 FROM auth_requests
                   UNION ALL SELECT 1 FROM tool_requests UNION ALL SELECT 1 FROM uac_requests
                   UNION ALL SELECT 1 FROM outbox)",
                [],
                |row| row.get(0),
            )?;
            if populated {
                bail!("use new server state for direct Tailscale approvals");
            }
            tx.execute("CREATE TABLE tailscale_origin (origin TEXT NOT NULL)", [])?;
            tx.execute("INSERT INTO tailscale_origin VALUES (?1)", [origin])?;
        }
        tx.commit()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn owns_enrollment(&self, id: &str, owner: &[u8]) -> Result<bool> {
        let stored: Option<Vec<u8>> = self
            .lock()?
            .query_row(
                "SELECT owner_hash FROM enrollment_owners WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(same_owner(stored.as_deref(), Some(owner)))
    }

    #[cfg(target_os = "linux")]
    pub fn owns_browser(
        &self,
        fingerprint: &str,
        owner: &[u8],
        require_active: bool,
    ) -> Result<bool> {
        let stored: Option<Vec<u8>> = self
            .lock()?
            .query_row(
                "SELECT owner_hash FROM devices JOIN device_owners USING(fingerprint)
             WHERE fingerprint=?1 AND (active=1 OR NOT ?2)
             AND COALESCE(json_extract(public_record_json, '$.kind'), 'webauthn')='webauthn'",
                params![fingerprint, require_active],
                |row| row.get(0),
            )
            .optional()?;
        Ok(same_owner(stored.as_deref(), Some(owner)))
    }

    // A lost activation response may be retried over direct HTTPS. A retry
    // can only acknowledge the original live record. It never writes a row.
    #[cfg(target_os = "linux")]
    pub fn direct_activation_matches(
        &self,
        id: &str,
        device: &DevicePublicRecordV1,
        owner: &[u8],
        now: i64,
    ) -> Result<bool> {
        let record: Option<String> = self
            .lock()?
            .query_row(
                "SELECT d.public_record_json FROM enrollments e
             JOIN enrollment_owners eo ON eo.id=e.id
             JOIN devices d ON d.fingerprint=e.fingerprint
             JOIN device_owners own ON own.fingerprint=d.fingerprint
             WHERE e.id=?1 AND e.status='active' AND e.expires_at>?2 AND d.active=1
             AND eo.owner_hash=?3 AND own.owner_hash=?3",
                params![id, now, owner],
                |row| row.get(0),
            )
            .optional()?;
        let Some(record) = record else {
            return Ok(false);
        };
        Ok(serde_json::from_str::<DevicePublicRecordV1>(&record)? == *device)
    }

    #[cfg(target_os = "linux")]
    pub fn direct_reply(&self, kind: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.lock()?
            .query_row(
                "SELECT payload FROM outbox WHERE kind=?1 AND dedupe_key=?2
                 AND NOT EXISTS (SELECT 1 FROM outbox_abandoned a WHERE a.id=outbox.id)",
                params![kind, id],
                |row| row.get(0),
            )
            .optional()
            .context("look up a direct reply")
    }

    pub fn create_enrollment(
        &self,
        id: &str,
        secret_hash: &[u8],
        expires_at: i64,
        reply_subject: &str,
        owner: Option<&[u8]>,
        activation_secret_hash: Option<&str>,
    ) -> Result<InsertResult> {
        if activation_secret_hash.is_some_and(|hash| !oshioki_protocol::valid_sha256_hex(hash)) {
            bail!("invalid activation secret hash");
        }
        let mut db = self.lock()?;
        let connection = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = connection
            .query_row(
                "SELECT secret_hash, expires_at, owner_hash FROM enrollments LEFT JOIN enrollment_owners USING(id) WHERE id=?1",
                [id],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<Vec<u8>>>(2)?)),
            )
            .optional()?;
        // A resumed legacy intent can carry a new field, but stays unowned.
        if let Some((stored_hash, stored_expiry, stored_owner)) = existing {
            let stored_activation_hash: Option<String> = connection
                .query_row(
                    "SELECT activation_secret_hash FROM enrollment_activation_policy WHERE enrollment_id=?1",
                    [id],
                    |row| row.get(0),
                )
                .optional()?;
            let activation_hash_matches =
                match (stored_activation_hash.as_deref(), activation_secret_hash) {
                    (None, None) => true,
                    (Some(a), Some(b)) => bool::from(a.as_bytes().ct_eq(b.as_bytes())),
                    _ => false,
                };
            return Ok(
                if stored_hash == secret_hash
                    && stored_expiry == expires_at
                    && (stored_owner.is_none() || same_owner(stored_owner.as_deref(), owner))
                    && activation_hash_matches
                {
                    connection.execute(
                        "UPDATE enrollments SET reply_subject=?2, updated_at=unixepoch() WHERE id=?1",
                        params![id, reply_subject],
                    )?;
                    connection.execute(
                        "UPDATE outbox SET subject=?2, sent_at=NULL WHERE kind='enrollment_submission' AND dedupe_key=?1",
                        params![id, reply_subject],
                    )?;
                    connection.commit()?;
                    InsertResult::Identical
                } else {
                    InsertResult::Conflict
                },
            );
        }
        connection.execute(
            "INSERT INTO enrollments(id, secret_hash, status, expires_at, reply_subject, updated_at) VALUES (?1, ?2, 'pending', ?3, ?4, unixepoch())",
            params![id, secret_hash, expires_at, reply_subject],
        )?;
        if let Some(hash) = owner {
            connection.execute(
                "INSERT INTO enrollment_owners VALUES (?1,?2)",
                params![id, hash],
            )?;
        }
        if let Some(hash) = activation_secret_hash {
            connection.execute(
                "INSERT INTO enrollment_activation_policy(enrollment_id, activation_secret_hash)
                 VALUES (?1, ?2)",
                params![id, hash],
            )?;
        }
        connection.commit()?;
        Ok(InsertResult::Inserted)
    }

    pub fn submit_enrollment(
        &self,
        id: &str,
        submission: &EnrollmentSubmissionV1,
        now: i64,
    ) -> Result<InsertResult> {
        submission
            .validate_shape()
            .context("validate enrollment submission")?;
        let raw = serde_json::to_vec(submission)?;
        let hash = Sha256::digest(&raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = transaction
            .query_row(
                "SELECT status, expires_at, submission_hash, reply_subject FROM enrollments WHERE id=?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((status, expires_at, old_hash, reply_subject)) = row else {
            bail!("unknown enrollment")
        };
        if expires_at <= now || status == "expired" {
            bail!("expired enrollment");
        }
        if let Some(old_hash) = old_hash {
            return Ok(if old_hash == hash {
                InsertResult::Identical
            } else {
                InsertResult::Conflict
            });
        }
        if status != "pending" {
            return Ok(InsertResult::Conflict);
        }
        transaction.execute(
            "UPDATE enrollments SET submission_hash=?2, submission_json=?3, updated_at=unixepoch() WHERE id=?1",
            params![id, hash, raw],
        )?;
        transaction.execute(
            "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at)
             VALUES ('enrollment_submission', ?1, ?2, ?3, unixepoch())",
            params![id, reply_subject, raw],
        )?;
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    pub fn activate_enrollment(
        &self,
        id: &str,
        device: &DevicePublicRecordV1,
        rp_id: &str,
        activation_secret_hash: Option<&str>,
        now: i64,
    ) -> Result<()> {
        device.validate().context("validate activated device")?;
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, i64, Option<Vec<u8>>)> = transaction
            .query_row(
                "SELECT status, expires_at, submission_json FROM enrollments WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((status, expires_at, submission_json)) = row else {
            bail!("unknown enrollment");
        };
        // Only a live, pending enrollment activates. A replayed activation
        // for an already-active or expired enrollment is not a second device;
        // it is either a duplicate delivery or someone else's enrollment id.
        if status != "pending" {
            bail!("enrollment is not pending");
        }
        if expires_at <= now {
            bail!("enrollment expired");
        }
        verify_activation_policy(&transaction, id, activation_secret_hash)?;
        let owner: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT owner_hash FROM enrollment_owners WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        let raw = submission_json.context("enrollment has no submission")?;
        let submission: EnrollmentSubmissionV1 =
            serde_json::from_slice(&raw).context("decode stored submission")?;
        let SubmissionBinding::Bound {
            proof_assertion_hash,
        } = submission_binds_device(&submission, device, rp_id)?
        else {
            bail!("activation does not match the stored submission");
        };
        let api_token_hash = oshioki_protocol::decode_base64url(&device.api_token_hash)?;
        let public_json = serde_json::to_string(device)?;
        let existing = transaction.query_row(
            "SELECT public_record_json, active, owner_hash FROM devices LEFT JOIN device_owners USING(fingerprint)
             WHERE fingerprint=?1", [&device.fingerprint],
            |row| Ok((row.get::<_,String>(0)?, row.get::<_,bool>(1)?, row.get::<_,Option<Vec<u8>>>(2)?))
        ).optional()?;
        if !device.active {
            bail!("activation requires an active record");
        }
        if let Some((json, active, stored_owner)) = existing {
            let mut stored: DevicePublicRecordV1 = serde_json::from_str(&json)?;
            // Sharing an unchanged active record never transfers ownership.
            if !active || stored != *device {
                stored.label.clone_from(&device.label);
                if stored != *device || !same_owner(stored_owner.as_deref(), owner.as_deref()) {
                    bail!("activation names a different record or owner for an enrolled device");
                }
                transaction.execute(
                    "UPDATE devices SET public_record_json=?2, active=1, updated_at=unixepoch() WHERE fingerprint=?1",
                    params![device.fingerprint, public_json],
                )?;
            }
        } else {
            check_submission_order(&transaction, id, device, owner.as_deref(), now)?;
            transaction.execute(
                "INSERT INTO devices(fingerprint, credential_id, api_token_hash, public_record_json, active, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 1, unixepoch())",
                params![device.fingerprint, device.credential_id, api_token_hash, public_json],
            )?;
            if let Some(hash) = owner {
                transaction.execute(
                    "INSERT INTO device_owners VALUES (?1,?2)",
                    params![device.fingerprint, hash],
                )?;
            }
        }
        let changed = transaction.execute(
            "UPDATE enrollments SET status='active', fingerprint=?2, updated_at=unixepoch()
             WHERE id=?1 AND status='pending'",
            params![id, device.fingerprint],
        )?;
        if changed != 1 {
            bail!("enrollment is not pending");
        }
        if let Some(proof_hash) = proof_assertion_hash {
            transaction.execute(
                "INSERT OR IGNORE INTO seen_assertions(device_fingerprint, assertion_hash, seen_at)
                 VALUES (?1, ?2, ?3)",
                params![device.fingerprint, proof_hash, now],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }
}

fn verify_activation_policy(
    transaction: &Transaction<'_>,
    id: &str,
    activation_secret_hash: Option<&str>,
) -> Result<()> {
    let expected_activation_hash: Option<String> = transaction
        .query_row(
            "SELECT activation_secret_hash FROM enrollment_activation_policy WHERE enrollment_id=?1",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    match (expected_activation_hash.as_deref(), activation_secret_hash) {
        (Some(expected), Some(presented))
            if bool::from(expected.as_bytes().ct_eq(presented.as_bytes())) =>
        {
            Ok(())
        }
        (Some(_), _) => bail!("activation requires matching activation secret"),
        // An enrollment intent stored by an older server before a rolling
        // upgrade has no policy row, even when an updated hook presents an
        // activation secret at activation time.
        (None, _) => Ok(()),
    }
}

// Disable memberships, never a physical endpoint shared by other devices.
// Prefer the current registration even when timestamps tie or the clock moved
// backwards. Count dormant memberships too, since a shared endpoint can revive.
fn trim_push_memberships(
    tx: &Transaction<'_>,
    fingerprint: &str,
    current: Option<&str>,
    now: i64,
) -> Result<()> {
    tx.execute(
        "UPDATE push_subscriptions SET disabled_at=?1, updated_at=?1 WHERE id IN (
             SELECT s.id FROM push_subscriptions s JOIN push_endpoints e ON e.id=s.endpoint_id
             WHERE s.device_fingerprint=?2 AND s.disabled_at IS NULL
             ORDER BY (s.id=?3) DESC,
                      (e.disabled_at IS NULL AND (e.expiration_at IS NULL OR e.expiration_at>?1)) DESC,
                      s.updated_at DESC, s.rowid DESC
             LIMIT -1 OFFSET ?4
         )",
        params![now, fingerprint, current, PUSH_MEMBERSHIPS_PER_DEVICE],
    )?;
    Ok(())
}

// Outbox IDs order submissions even within one second. Sent rows survive a day,
// longer than the five-minute intent lifetime. A retry never extends that lifetime.
fn check_submission_order(
    tx: &Transaction<'_>,
    id: &str,
    device: &DevicePublicRecordV1,
    owner: Option<&[u8]>,
    now: i64,
) -> Result<()> {
    let mut earlier = tx.prepare(
        "SELECT e.submission_json, prior.owner_hash FROM enrollments e
         LEFT JOIN enrollment_owners prior ON prior.id=e.id
         JOIN outbox o ON o.kind='enrollment_submission' AND o.dedupe_key=e.id
         WHERE e.status='pending' AND e.expires_at>?1
           AND o.id < (SELECT id FROM outbox WHERE kind='enrollment_submission' AND dedupe_key=?2)",
    )?;
    let mut rows = earlier.query(params![now, id])?;
    while let Some(row) = rows.next()? {
        // Only a known owner can resume immediately. Two legacy intents
        // with no owner may belong to different hosts.
        if same_owner(row.get::<_, Option<Vec<u8>>>(1)?.as_deref(), owner) {
            continue;
        }
        let submission: EnrollmentSubmissionV1 =
            serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)?;
        let (credential, token) = match submission {
            EnrollmentSubmissionV1::Webauthn(web) => (web.credential_id, web.api_token_hash),
            EnrollmentSubmissionV1::Software(native)
            | EnrollmentSubmissionV1::SecureEnclave(native) => {
                let Ok(key) = oshioki_protocol::decode_base64url(&native.credential_public_key)
                else {
                    continue;
                };
                (
                    oshioki_protocol::encode_base64url(&native_credential_id(&key)),
                    native.api_token_hash,
                )
            }
        };
        // Both columns have independent uniqueness constraints in devices.
        if credential == device.credential_id || token == device.api_token_hash {
            bail!("an earlier enrollment is pending for up to five minutes");
        }
    }
    Ok(())
}

// The candidate row alias p always carries the exact lane, request and physical endpoint.
// Recheck remaining recipients at claim, delete, rotation and device revoke.
const PUSH_ELIGIBLE: &str = "EXISTS (
    SELECT 1 FROM push_endpoints e
    JOIN push_subscriptions s ON s.endpoint_id=e.id
    JOIN devices d ON d.fingerprint=s.device_fingerprint
    WHERE e.id=p.endpoint_id AND e.disabled_at IS NULL
      AND (e.expiration_at IS NULL OR e.expiration_at>?1)
      AND s.disabled_at IS NULL AND d.active=1
      AND ((p.request_kind='request' AND EXISTS
             (SELECT 1 FROM sealed_bodies b WHERE b.request_id=p.request_id AND b.fingerprint=d.fingerprint))
        OR (p.request_kind='auth' AND EXISTS
             (SELECT 1 FROM auth_sealed_bodies b WHERE b.request_id=p.request_id AND b.fingerprint=d.fingerprint))
        OR (p.request_kind='tool' AND EXISTS
             (SELECT 1 FROM tool_sealed_bodies b WHERE b.request_id=p.request_id AND b.fingerprint=d.fingerprint))
        OR (p.request_kind='uac' AND EXISTS
             (SELECT 1 FROM uac_sealed_bodies b WHERE b.request_id=p.request_id AND b.fingerprint=d.fingerprint)))
)";

// Limit each sealed recipient before deduplicating shared endpoints, even
// when reading an oversized membership set written by an older server.
fn enqueue_push<'a>(
    transaction: &Transaction<'_>,
    lane: &str,
    id: &str,
    now: i64,
    recipients: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "lane": lane,
        "request_id": id,
    }))?;
    let mut enqueue = transaction.prepare(
        "INSERT OR IGNORE INTO push_outbox(request_kind,request_id,endpoint_id,payload,created_at,available_at)
         SELECT ?2,?3,s.endpoint_id,?4,?1,?1
         FROM push_subscriptions s JOIN push_endpoints e ON e.id=s.endpoint_id
         JOIN devices d ON d.fingerprint=s.device_fingerprint
         WHERE s.device_fingerprint=?5 AND s.disabled_at IS NULL AND d.active=1
           AND e.disabled_at IS NULL AND (e.expiration_at IS NULL OR e.expiration_at>?1)
         ORDER BY s.updated_at DESC, s.rowid DESC LIMIT ?6",
    )?;
    for fingerprint in recipients {
        enqueue.execute(params![
            now,
            lane,
            id,
            payload,
            fingerprint,
            PUSH_MEMBERSHIPS_PER_DEVICE
        ])?;
    }
    Ok(())
}

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn installation_token_hash(token: &str) -> Result<Vec<u8>> {
    if token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid installation token");
    }
    let bytes = oshioki_protocol::decode_base64url(token).context("invalid installation token")?;
    if bytes.len() != 32 || oshioki_protocol::encode_base64url(&bytes) != token {
        bail!("invalid installation token");
    }
    Ok(Sha256::digest(&bytes).to_vec())
}

fn abandon_ineligible_pushes(transaction: &Transaction<'_>, now: i64) -> Result<()> {
    transaction.execute(
        "UPDATE push_outbox SET abandoned_at=?1, claim_token=NULL, claimed_until=NULL,
         last_error='attempt_limit' WHERE sent_at IS NULL AND abandoned_at IS NULL
         AND attempts>=?2 AND (claimed_until IS NULL OR claimed_until<=?1)",
        params![now, PUSH_MAX_ATTEMPTS],
    )?;
    transaction.execute(&format!(
        "UPDATE push_outbox AS p SET abandoned_at=?1, claim_token=NULL, claimed_until=NULL
         WHERE sent_at IS NULL AND abandoned_at IS NULL
         AND ((request_kind='request' AND NOT EXISTS
              (SELECT 1 FROM requests r WHERE r.id=p.request_id AND r.state='pending' AND r.expires_at>?1))
           OR (request_kind='auth' AND NOT EXISTS
              (SELECT 1 FROM auth_requests a WHERE a.id=p.request_id AND a.state='pending' AND a.expires_at>?1))
           OR (request_kind='tool' AND NOT EXISTS
              (SELECT 1 FROM tool_requests t WHERE t.id=p.request_id AND t.state='pending' AND t.expires_at>?1))
           OR (request_kind='uac' AND NOT EXISTS
              (SELECT 1 FROM uac_requests u WHERE u.id=p.request_id AND u.state='pending' AND u.expires_at>?1))
           OR NOT ({PUSH_ELIGIBLE}))"), [now])?;
    Ok(())
}

enum SubmissionBinding {
    Mismatch,
    Bound {
        proof_assertion_hash: Option<String>,
    },
}

/// Whether an activation names the device its enrollment submitted. The
/// server never sees the enrollment secret, so it cannot re-verify the
/// submission's HMAC transcript the way the hook does; what it does verify
/// is that the activated record matches every cryptographically attested
/// identity field of the stored submission: kind, credential ID, public key
/// (parsed from the `WebAuthn` CBOR attestation object for browsers or directly
/// for native devices), `WebAuthn` proof assertion signature and sign count,
/// box key, API token hash, label, and derived fingerprint.
fn submission_binds_device(
    submission: &EnrollmentSubmissionV1,
    device: &DevicePublicRecordV1,
    rp_id: &str,
) -> Result<SubmissionBinding> {
    device.validate().context("validate activated device")?;
    let expected_kind = match submission {
        EnrollmentSubmissionV1::Webauthn(_) => DeviceKindV1::Webauthn,
        EnrollmentSubmissionV1::Software(_) => DeviceKindV1::Software,
        EnrollmentSubmissionV1::SecureEnclave(_) => DeviceKindV1::SecureEnclave,
    };
    if device.kind != expected_kind {
        return Ok(SubmissionBinding::Mismatch);
    }
    match submission {
        EnrollmentSubmissionV1::Webauthn(submission) => {
            let Ok(attestation_object) =
                oshioki_protocol::decode_base64url(&submission.attestation_object)
            else {
                return Ok(SubmissionBinding::Mismatch);
            };
            let Ok((attested_credential_id, attested_cose_key, registration_count)) =
                oshioki_protocol::parse_attestation(&attestation_object, rp_id)
            else {
                return Ok(SubmissionBinding::Mismatch);
            };
            let Ok(proof_authenticator_data) =
                oshioki_protocol::decode_base64url(&submission.proof_authenticator_data)
            else {
                return Ok(SubmissionBinding::Mismatch);
            };
            let Ok(proof_client_data) =
                oshioki_protocol::decode_base64url(&submission.proof_client_data_json)
            else {
                return Ok(SubmissionBinding::Mismatch);
            };
            let Ok(proof_signature) =
                oshioki_protocol::decode_base64url(&submission.proof_signature)
            else {
                return Ok(SubmissionBinding::Mismatch);
            };
            let Ok(proof) = oshioki_protocol::verify_enrollment_proof_assertion(
                &proof_authenticator_data,
                &proof_client_data,
                &proof_signature,
                &attested_cose_key,
                rp_id,
                None,
                None,
            ) else {
                return Ok(SubmissionBinding::Mismatch);
            };
            let expected_credential_id =
                oshioki_protocol::encode_base64url(&attested_credential_id);
            let expected_public_key = oshioki_protocol::encode_base64url(&attested_cose_key);
            let expected_sign_count = proof.sign_count.max(registration_count);
            if submission.credential_id == expected_credential_id
                && device.credential_id == expected_credential_id
                && device.credential_public_key == expected_public_key
                && device.sign_count == expected_sign_count
                && device.box_public_key == submission.box_public_key
                && device.api_token_hash == submission.api_token_hash
                && device.label == submission.label
            {
                Ok(SubmissionBinding::Bound {
                    proof_assertion_hash: Some(proof.assertion_hash),
                })
            } else {
                Ok(SubmissionBinding::Mismatch)
            }
        }
        EnrollmentSubmissionV1::Software(submission)
        | EnrollmentSubmissionV1::SecureEnclave(submission) => {
            let public_key = oshioki_protocol::decode_base64url(&submission.credential_public_key)
                .context("decode submitted credential key")?;
            let credential_id =
                oshioki_protocol::encode_base64url(&native_credential_id(&public_key));
            if device.credential_id == credential_id
                && device.credential_public_key == submission.credential_public_key
                && device.box_public_key == submission.box_public_key
                && device.api_token_hash == submission.api_token_hash
                && device.label == submission.label
            {
                Ok(SubmissionBinding::Bound {
                    proof_assertion_hash: None,
                })
            } else {
                Ok(SubmissionBinding::Mismatch)
            }
        }
    }
}

fn check_and_record_assertion(
    transaction: &Transaction<'_>,
    fingerprint: &str,
    public_record_json: &str,
    assertion: &VerifiedAssertionV1,
    now: i64,
) -> Result<()> {
    let seen = transaction
        .query_row(
            "SELECT 1 FROM seen_assertions WHERE device_fingerprint=?1 AND assertion_hash=?2",
            params![fingerprint, assertion.assertion_hash],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if seen {
        return Err(anyhow::Error::new(AssertionRejected::Replayed));
    }
    let mut device: DevicePublicRecordV1 =
        serde_json::from_str(public_record_json).context("decode stored device")?;
    if assertion.sign_count > 0
        && device.sign_count > 0
        && assertion.sign_count <= device.sign_count
    {
        return Err(anyhow::Error::new(AssertionRejected::SignCountRegression {
            asserted: assertion.sign_count,
            stored: device.sign_count,
        }));
    }
    if assertion.sign_count > device.sign_count {
        device.sign_count = assertion.sign_count;
        let updated_json = serde_json::to_string(&device)?;
        transaction.execute(
            "UPDATE devices SET public_record_json=?2, updated_at=unixepoch() WHERE fingerprint=?1",
            params![fingerprint, updated_json],
        )?;
    }
    transaction.execute(
        "INSERT INTO seen_assertions(device_fingerprint, assertion_hash, seen_at)
         VALUES (?1, ?2, ?3)",
        params![fingerprint, assertion.assertion_hash, now],
    )?;
    Ok(())
}

impl Store {
    pub fn enrollment_status(&self, id: &str, now: i64) -> Result<Option<EnrollmentView>> {
        let row = self
            .lock()?
            .query_row(
                "SELECT status, expires_at, fingerprint FROM enrollments WHERE id=?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.map(|(status, expiry, fingerprint)| EnrollmentView {
            status: if expiry <= now && status == "pending" {
                EnrollmentStatusV1::Expired
            } else {
                match status.as_str() {
                    "active" => EnrollmentStatusV1::Active,
                    "rejected" => EnrollmentStatusV1::Rejected,
                    "expired" => EnrollmentStatusV1::Expired,
                    _ => EnrollmentStatusV1::Pending,
                }
            },
            fingerprint,
        }))
    }

    pub fn ingest_request(
        &self,
        raw: &[u8],
        envelope: &RequestEnvelopeV1,
        now: i64,
    ) -> Result<InsertResult> {
        if raw.len() > oshioki_protocol::v1::MAX_ENVELOPE_BYTES {
            bail!("oversized request envelope");
        }
        envelope.validate_at(now).context("validate envelope")?;
        let hash = Sha256::digest(raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_hash = transaction
            .query_row(
                "SELECT envelope_hash FROM requests WHERE id=?1",
                [&envelope.request_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(old_hash) = old_hash {
            if old_hash == hash {
                return Ok(InsertResult::Identical);
            }
            transaction.execute(
                "INSERT OR IGNORE INTO tombstones(kind, object_id, payload_hash, expires_at) VALUES ('request_conflict', ?1, ?2, ?3)",
                params![
                    envelope.request_id,
                    hash,
                    envelope
                        .expires_at
                        .min(now.saturating_add(SERVER_REQUEST_RETENTION_SECS))
                ],
            )?;
            transaction.commit()?;
            return Ok(InsertResult::Conflict);
        }
        transaction.execute(
            "INSERT INTO requests(id, envelope_hash, envelope_json, host, user, issued_at, expires_at, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
            params![
                envelope.request_id,
                hash,
                raw,
                envelope.host,
                envelope.user,
                envelope.issued_at,
                envelope.expires_at,
                now,
            ],
        )?;
        for body in &envelope.sealed {
            transaction.execute(
                "INSERT INTO sealed_bodies(request_id, fingerprint, body_json) VALUES (?1, ?2, ?3)",
                params![
                    envelope.request_id,
                    body.device_fingerprint,
                    serde_json::to_vec(body)?
                ],
            )?;
        }
        enqueue_push(
            &transaction,
            "request",
            &envelope.request_id,
            now,
            envelope
                .sealed
                .iter()
                .map(|body| body.device_fingerprint.as_str()),
        )?;
        // Routing is part of the same durable transaction as the request:
        // only an active device record already bound to one of the sealed
        // bodies can cause a server delivery receipt. A browser receipt is a
        // relay commitment, never evidence that a browser has opened the
        // request; that second signal remains the authenticated AliveV1 POST.
        let has_active_browser = transaction.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM sealed_bodies b
                 JOIN devices d ON d.fingerprint=b.fingerprint
                 WHERE b.request_id=?1 AND d.active=1
                   AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')='webauthn'
             )",
            [&envelope.request_id],
            |row| row.get::<_, i64>(0),
        )? != 0;
        if has_active_browser {
            let delivery = serde_json::to_vec(&DeliveryV1::for_request(&envelope.request_id))?;
            transaction.execute(
                "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at, expires_at)
                 VALUES ('delivery', ?1, ?2, ?3, unixepoch(), ?4)",
                params![
                    envelope.request_id,
                    format!("oshioki.delivery.{}", envelope.request_id),
                    delivery,
                    envelope.expires_at
                ],
            )?;
        }
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    /// Stores an encrypted tool approval request in its isolated lane. It
    /// only routes to active `WebAuthn` devices, and keeps the envelope and
    /// first terminal decision in separate tables from sudo and auth.
    pub fn ingest_tool_request(
        &self,
        raw: &[u8],
        envelope: &ToolApprovalEnvelopeV1,
        now: i64,
    ) -> Result<InsertResult> {
        if raw.len() > oshioki_protocol::v1::MAX_ENVELOPE_BYTES {
            bail!("oversized tool approval envelope");
        }
        envelope
            .validate_at(now)
            .context("validate tool approval envelope")?;
        let hash = Sha256::digest(raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_hash = transaction
            .query_row(
                "SELECT envelope_hash FROM tool_requests WHERE id=?1",
                [&envelope.request_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(old_hash) = old_hash {
            if old_hash == hash {
                return Ok(InsertResult::Identical);
            }
            transaction.execute(
                "INSERT OR IGNORE INTO tombstones(kind, object_id, payload_hash, expires_at) VALUES ('tool_request_conflict', ?1, ?2, ?3)",
                params![envelope.request_id, hash, envelope.expires_at.min(now.saturating_add(SERVER_REQUEST_RETENTION_SECS))],
            )?;
            transaction.commit()?;
            return Ok(InsertResult::Conflict);
        }
        transaction.execute(
            "INSERT INTO tool_requests(id, envelope_hash, envelope_json, issued_at, expires_at, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)",
            params![envelope.request_id, hash, raw, envelope.issued_at, envelope.expires_at, now],
        )?;
        for body in &envelope.sealed {
            transaction.execute(
                "INSERT INTO tool_sealed_bodies(request_id, fingerprint, body_json) VALUES (?1, ?2, ?3)",
                params![envelope.request_id, body.device_fingerprint, serde_json::to_vec(body)?],
            )?;
        }
        let browser_count = transaction.query_row(
            "SELECT COUNT(*) FROM tool_sealed_bodies b
             JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE b.request_id=?1 AND d.active=1
               AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')='webauthn'",
            [&envelope.request_id],
            |row| row.get::<_, i64>(0),
        )?;
        if usize::try_from(browser_count).ok() != Some(envelope.sealed.len()) {
            bail!("tool approval recipients must all be active WebAuthn devices");
        }
        enqueue_push(
            &transaction,
            "tool",
            &envelope.request_id,
            now,
            envelope
                .sealed
                .iter()
                .map(|body| body.device_fingerprint.as_str()),
        )?;
        let delivery = serde_json::to_vec(&ToolDeliveryV1::for_request(&envelope.request_id))?;
        transaction.execute(
            "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at, expires_at)
             VALUES ('tool_delivery', ?1, ?2, ?3, ?4, ?5)",
            params![
                envelope.request_id,
                format!("oshioki.tool.delivery.{}", envelope.request_id),
                delivery,
                now,
                envelope.expires_at
            ],
        )?;
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    pub fn sealed_tool_request_for_token(
        &self,
        request_id: &str,
        token: &[u8],
        now: i64,
    ) -> Result<Option<SealedToolRequest>> {
        let token_hash = Sha256::digest(token).to_vec();
        self.lock()?
            .query_row(
                "SELECT CAST(b.body_json AS TEXT), r.expires_at FROM tool_requests r
             JOIN tool_sealed_bodies b ON b.request_id=r.id
             JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE r.id=?1 AND r.state='pending' AND r.expires_at>?2 AND d.active=1
               AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')='webauthn'
               AND d.api_token_hash=?3",
                params![request_id, now, token_hash],
                |row| {
                    Ok(SealedToolRequest {
                        body_json: row.get(0)?,
                        expires_at: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn queue_tool_decision(
        &self,
        request_id: &str,
        fingerprint: &str,
        decision: &ToolApprovalDecisionV1,
        now: i64,
    ) -> Result<InsertResult> {
        decision
            .validate_shape()
            .context("validate tool decision")?;
        if decision.request_id() != request_id {
            bail!("tool decision request id mismatch");
        }
        let raw = serde_json::to_vec(decision)?;
        if raw.len() > MAX_DECISION_BYTES {
            bail!("oversized decision payload");
        }
        let hash = Sha256::digest(&raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = transaction
            .query_row(
                "SELECT state, expires_at, decision_hash FROM tool_requests WHERE id=?1",
                [request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((state, expires_at, old_hash)) = row else {
            bail!("unknown tool approval request")
        };
        if expires_at <= now {
            bail!("expired tool approval request");
        }
        let owns = transaction.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM tool_sealed_bodies b JOIN devices d ON d.fingerprint=b.fingerprint
                 WHERE b.request_id=?1 AND b.fingerprint=?2 AND d.active=1
                   AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')='webauthn'
             )",
            params![request_id, fingerprint],
            |row| row.get::<_, i64>(0),
        )? != 0;
        if !owns {
            bail!("device does not own tool approval request");
        }
        if state != "pending" {
            return Ok(if old_hash.as_deref() == Some(hash.as_slice()) {
                InsertResult::Identical
            } else {
                InsertResult::Conflict
            });
        }
        let tool_assertion = decision.assertion();
        let tool_auth_data = oshioki_protocol::decode_base64url(&tool_assertion.authenticator_data)
            .context("decode tool authenticator data")?;
        let tool_client_data = oshioki_protocol::decode_base64url(&tool_assertion.client_data_json)
            .context("decode tool client data")?;
        let tool_assertion_hash =
            oshioki_protocol::webauthn_assertion_hash(&tool_auth_data, &tool_client_data);
        transaction.execute(
            "INSERT OR IGNORE INTO seen_assertions(device_fingerprint, assertion_hash, seen_at)
             VALUES (?1, ?2, ?3)",
            params![fingerprint, tool_assertion_hash, now],
        )?;
        transaction.execute(
            "UPDATE tool_requests SET state='resolved', decision_hash=?2, resolved_at=?3 WHERE id=?1 AND state='pending'",
            params![request_id, hash, now],
        )?;
        transaction.execute(
            "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at)
             VALUES ('tool_decision', ?1, ?2, ?3, ?4)",
            params![
                request_id,
                format!("oshioki.tool.verdict.{request_id}"),
                raw,
                now
            ],
        )?;
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    pub fn tool_request_lifecycle(
        &self,
        request_id: &str,
        now: i64,
    ) -> Result<Option<RequestLifecycle>> {
        let row = self
            .lock()?
            .query_row(
                "SELECT state, expires_at FROM tool_requests WHERE id=?1",
                [request_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        Ok(row.map(|(state, expiry)| {
            if state == "pending" && expiry > now {
                RequestLifecycle::Pending
            } else {
                RequestLifecycle::Gone
            }
        }))
    }

    /// Stores one contextual sudo authentication envelope.
    ///
    /// Deliberately a separate table from `requests` rather than a type
    /// column on it: the two lanes answer different questions, and keeping
    /// their rows apart is what makes a legacy approval posted against an
    /// authentication id — or the reverse — a plain "no such request"
    /// instead of a lookup that half succeeds. Raw bytes and their hash are
    /// kept exactly as `ingest_request` keeps them: the sealed body is what
    /// a device signs, and the server never re-serializes it.
    pub fn ingest_auth_request(
        &self,
        raw: &[u8],
        envelope: &AuthEnvelopeV1,
        now: i64,
    ) -> Result<InsertResult> {
        if raw.len() > oshioki_protocol::v1::MAX_ENVELOPE_BYTES {
            bail!("oversized authentication envelope");
        }
        envelope
            .validate_at(now)
            .context("validate authentication envelope")?;
        let hash = Sha256::digest(raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_hash = transaction
            .query_row(
                "SELECT envelope_hash FROM auth_requests WHERE id=?1",
                [&envelope.request_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(old_hash) = old_hash {
            if old_hash == hash {
                return Ok(InsertResult::Identical);
            }
            transaction.execute(
                "INSERT OR IGNORE INTO tombstones(kind, object_id, payload_hash, expires_at) VALUES ('auth_request_conflict', ?1, ?2, ?3)",
                params![
                    envelope.request_id,
                    hash,
                    envelope
                        .expires_at
                        .min(now.saturating_add(SERVER_REQUEST_RETENTION_SECS))
                ],
            )?;
            transaction.commit()?;
            return Ok(InsertResult::Conflict);
        }
        transaction.execute(
            "INSERT INTO auth_requests(id, envelope_hash, envelope_json, host, issued_at, expires_at, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
            params![
                envelope.request_id,
                hash,
                raw,
                envelope.host,
                envelope.issued_at,
                envelope.expires_at,
                now,
            ],
        )?;
        for body in &envelope.sealed {
            transaction.execute(
                "INSERT INTO auth_sealed_bodies(request_id, fingerprint, body_json) VALUES (?1, ?2, ?3)",
                params![
                    envelope.request_id,
                    body.device_fingerprint,
                    serde_json::to_vec(body)?
                ],
            )?;
        }
        enqueue_push(
            &transaction,
            "auth",
            &envelope.request_id,
            now,
            envelope
                .sealed
                .iter()
                .map(|body| body.device_fingerprint.as_str()),
        )?;
        // Same rule as the command lane: a delivery receipt is a relay
        // commitment for an enrolled browser recipient, never evidence that
        // a browser opened anything. The authenticated AliveV1 POST remains
        // the only signal that says a browser did.
        let has_active_browser = transaction.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM auth_sealed_bodies b
                 JOIN devices d ON d.fingerprint=b.fingerprint
                 WHERE b.request_id=?1 AND d.active=1
                   AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')='webauthn'
             )",
            [&envelope.request_id],
            |row| row.get::<_, i64>(0),
        )? != 0;
        if has_active_browser {
            let delivery = serde_json::to_vec(&DeliveryV1::for_request(&envelope.request_id))?;
            transaction.execute(
                "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at, expires_at)
                 VALUES ('delivery', ?1, ?2, ?3, unixepoch(), ?4)",
                params![
                    format!("auth:{}", envelope.request_id),
                    format!("oshioki.delivery.{}", envelope.request_id),
                    delivery,
                    envelope.expires_at
                ],
            )?;
        }
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    /// The sealed authentication body addressed to the device holding this
    /// API token, while the request is still answerable.
    pub fn sealed_auth_request_for_token(
        &self,
        request_id: &str,
        token: &[u8],
        now: i64,
    ) -> Result<Option<SealedRequest>> {
        let token_hash = Sha256::digest(token).to_vec();
        self.lock()?.query_row(
            "SELECT CAST(b.body_json AS TEXT), r.expires_at FROM auth_requests r
             JOIN auth_sealed_bodies b ON b.request_id=r.id
             JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE r.id=?1 AND r.state='pending' AND r.expires_at>?2 AND d.active=1 AND d.api_token_hash=?3",
            params![request_id, now, token_hash],
            |row| Ok(SealedRequest { body_json: row.get(0)?, expires_at: row.get(1)? }),
        ).optional().map_err(Into::into)
    }

    /// Records one authentication assertion and queues it for the verdict
    /// subject the hook is waiting on.
    ///
    /// There is no denial counterpart, here or anywhere on this lane: an
    /// authentication either produces a hardware assertion or nothing at
    /// all, and the host then asks for a password.
    pub fn queue_auth_decision(
        &self,
        request_id: &str,
        fingerprint: &str,
        decision: &AuthDecisionV1,
        assertion: &VerifiedAssertionV1,
        now: i64,
    ) -> Result<InsertResult> {
        decision
            .validate_shape()
            .context("validate authentication decision")?;
        let raw = serde_json::to_vec(decision)?;
        if raw.len() > MAX_DECISION_BYTES {
            bail!("oversized decision payload");
        }
        let hash = Sha256::digest(&raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = transaction
            .query_row(
                "SELECT state, expires_at, decision_hash FROM auth_requests WHERE id=?1",
                [request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((state, expires_at, old_hash)) = row else {
            bail!("unknown authentication request")
        };
        if expires_at <= now {
            bail!("expired authentication request");
        }
        // Ownership on this lane also means assurance: only a hardware kind
        // may answer an authentication. The hook re-checks this against its
        // own pinned registry before it accepts anything, but a software
        // device must not even be able to occupy the request by answering
        // first. `kind` is stored as its wire spelling inside
        // `public_record_json`; records written before native devices
        // existed carry no field and are WebAuthn, as elsewhere.
        let public_record_json: Option<String> = transaction
            .query_row(
                "SELECT d.public_record_json FROM auth_sealed_bodies b JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE b.request_id=?1 AND b.fingerprint=?2 AND d.active=1
               AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')
                   IN ('webauthn', 'secure-enclave')",
                params![request_id, fingerprint],
                |row| row.get(0),
            )
            .optional()?;
        let Some(public_record_json) = public_record_json else {
            bail!("device does not own authentication request");
        };
        if state != "pending" {
            return Ok(if old_hash.as_deref() == Some(hash.as_slice()) {
                InsertResult::Identical
            } else {
                InsertResult::Conflict
            });
        }
        check_and_record_assertion(
            &transaction,
            fingerprint,
            &public_record_json,
            assertion,
            now,
        )?;
        transaction.execute(
            "UPDATE auth_requests SET state='resolved', decision_hash=?2, resolved_at=unixepoch() WHERE id=?1 AND state='pending'",
            params![request_id, hash],
        )?;
        transaction.execute(
            "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at)
             VALUES ('auth_decision', ?1, ?2, ?3, unixepoch())",
            params![request_id, format!("oshioki.verdict.{request_id}"), raw],
        )?;
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    /// The retained copy of a queued authentication assertion. Kept in its
    /// own outbox kind, so a command verdict can never be read back as an
    /// authentication or the other way round.
    pub fn recorded_auth_verdict(&self, request_id: &str) -> Result<Option<Vec<u8>>> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT payload FROM outbox WHERE kind='auth_decision' AND dedupe_key=?1
                 AND NOT EXISTS (SELECT 1 FROM outbox_abandoned a WHERE a.id=outbox.id)
                 ORDER BY id DESC LIMIT 1",
                [request_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn auth_request_lifecycle(
        &self,
        request_id: &str,
        now: i64,
    ) -> Result<Option<RequestLifecycle>> {
        let row = self
            .lock()?
            .query_row(
                "SELECT state, expires_at FROM auth_requests WHERE id=?1",
                [request_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        Ok(row.map(|(state, expires_at)| {
            if state == "pending" && expires_at > now {
                RequestLifecycle::Pending
            } else {
                RequestLifecycle::Gone
            }
        }))
    }

    /// Stores one Windows UAC elevation envelope in its dedicated tables and
    /// enqueues Web Push notifications and a browser delivery receipt when any
    /// active `WebAuthn` recipient is addressed.
    pub fn ingest_uac_request(
        &self,
        raw: &[u8],
        envelope: &UacEnvelopeV1,
        now: i64,
    ) -> Result<InsertResult> {
        if raw.len() > oshioki_protocol::v1::MAX_ENVELOPE_BYTES {
            bail!("oversized UAC envelope");
        }
        envelope.validate_at(now).context("validate UAC envelope")?;
        let hash = Sha256::digest(raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_hash = transaction
            .query_row(
                "SELECT envelope_hash FROM uac_requests WHERE id=?1",
                [&envelope.request_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(old_hash) = old_hash {
            if old_hash == hash {
                return Ok(InsertResult::Identical);
            }
            transaction.execute(
                "INSERT OR IGNORE INTO tombstones(kind, object_id, payload_hash, expires_at) VALUES ('uac_request_conflict', ?1, ?2, ?3)",
                params![
                    envelope.request_id,
                    hash,
                    envelope
                        .expires_at
                        .min(now.saturating_add(SERVER_REQUEST_RETENTION_SECS))
                ],
            )?;
            transaction.commit()?;
            return Ok(InsertResult::Conflict);
        }
        transaction.execute(
            "INSERT INTO uac_requests(id, envelope_hash, envelope_json, host, user, issued_at, expires_at, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
            params![
                envelope.request_id,
                hash,
                raw,
                envelope.host,
                envelope.user,
                envelope.issued_at,
                envelope.expires_at,
                now,
            ],
        )?;
        for body in &envelope.sealed {
            transaction.execute(
                "INSERT INTO uac_sealed_bodies(request_id, fingerprint, body_json) VALUES (?1, ?2, ?3)",
                params![
                    envelope.request_id,
                    body.device_fingerprint,
                    serde_json::to_vec(body)?
                ],
            )?;
        }
        enqueue_push(
            &transaction,
            "uac",
            &envelope.request_id,
            now,
            envelope
                .sealed
                .iter()
                .map(|body| body.device_fingerprint.as_str()),
        )?;
        let has_active_browser = transaction.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM uac_sealed_bodies b
                 JOIN devices d ON d.fingerprint=b.fingerprint
                 WHERE b.request_id=?1 AND d.active=1
                   AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')='webauthn'
             )",
            [&envelope.request_id],
            |row| row.get::<_, i64>(0),
        )? != 0;
        if has_active_browser {
            let delivery = serde_json::to_vec(&DeliveryV1::for_request(&envelope.request_id))?;
            transaction.execute(
                "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at, expires_at)
                 VALUES ('delivery', ?1, ?2, ?3, unixepoch(), ?4)",
                params![
                    format!("uac:{}", envelope.request_id),
                    format!("oshioki.delivery.{}", envelope.request_id),
                    delivery,
                    envelope.expires_at
                ],
            )?;
        }
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    /// The sealed UAC elevation body addressed to the hardware device holding
    /// this API token, while the request is still pending and unexpired.
    pub fn sealed_uac_request_for_token(
        &self,
        request_id: &str,
        token: &[u8],
        now: i64,
    ) -> Result<Option<SealedRequest>> {
        let token_hash = Sha256::digest(token).to_vec();
        self.lock()?
            .query_row(
                "SELECT CAST(b.body_json AS TEXT), r.expires_at FROM uac_requests r
             JOIN uac_sealed_bodies b ON b.request_id=r.id
             JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE r.id=?1 AND r.state='pending' AND r.expires_at>?2 AND d.active=1
               AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')
                   IN ('webauthn', 'secure-enclave')
               AND d.api_token_hash=?3",
                params![request_id, now, token_hash],
                |row| {
                    Ok(SealedRequest {
                        body_json: row.get(0)?,
                        expires_at: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Records the first Windows UAC decision (`ApproveWebauthn`,
    /// `ApproveNative`, or authenticated `Deny`) and queues it on
    /// `oshioki.verdict.<id>`.
    pub fn queue_uac_decision(
        &self,
        request_id: &str,
        fingerprint: &str,
        decision: &UacDecisionV1,
        assertion: Option<&VerifiedAssertionV1>,
        now: i64,
    ) -> Result<InsertResult> {
        decision.validate_shape().context("validate UAC decision")?;
        if decision.request_id() != request_id || decision.device_fingerprint() != fingerprint {
            bail!("UAC decision does not match request or device");
        }
        if matches!(decision, UacDecisionV1::ApproveWebauthn(_)) && assertion.is_none() {
            bail!("WebAuthn UAC approval decision requires verified assertion");
        }
        let raw = serde_json::to_vec(decision)?;
        if raw.len() > MAX_DECISION_BYTES {
            bail!("oversized decision payload");
        }
        let hash = Sha256::digest(&raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = transaction
            .query_row(
                "SELECT state, expires_at, decision_hash FROM uac_requests WHERE id=?1",
                [request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((state, expires_at, old_hash)) = row else {
            bail!("unknown UAC request")
        };
        if expires_at <= now {
            bail!("expired UAC request");
        }
        let public_record_json: Option<String> = transaction
            .query_row(
                "SELECT d.public_record_json FROM uac_sealed_bodies b JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE b.request_id=?1 AND b.fingerprint=?2 AND d.active=1
               AND COALESCE(json_extract(d.public_record_json, '$.kind'), 'webauthn')
                   IN ('webauthn', 'secure-enclave')",
                params![request_id, fingerprint],
                |row| row.get(0),
            )
            .optional()?;
        let Some(public_record_json) = public_record_json else {
            bail!("device does not own UAC request");
        };
        if state != "pending" {
            return Ok(if old_hash.as_deref() == Some(hash.as_slice()) {
                InsertResult::Identical
            } else {
                InsertResult::Conflict
            });
        }
        if let Some(assertion) = assertion {
            check_and_record_assertion(
                &transaction,
                fingerprint,
                &public_record_json,
                assertion,
                now,
            )?;
        }
        transaction.execute(
            "UPDATE uac_requests SET state='resolved', decision_hash=?2, resolved_at=unixepoch() WHERE id=?1 AND state='pending'",
            params![request_id, hash],
        )?;
        transaction.execute(
            "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at)
             VALUES ('uac_decision', ?1, ?2, ?3, unixepoch())",
            params![request_id, format!("oshioki.verdict.{request_id}"), raw],
        )?;
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    pub fn recorded_uac_verdict(&self, request_id: &str) -> Result<Option<Vec<u8>>> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT payload FROM outbox WHERE kind='uac_decision' AND dedupe_key=?1
                 AND NOT EXISTS (SELECT 1 FROM outbox_abandoned a WHERE a.id=outbox.id)
                 ORDER BY id DESC LIMIT 1",
                [request_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn uac_request_lifecycle(
        &self,
        request_id: &str,
        now: i64,
    ) -> Result<Option<RequestLifecycle>> {
        let row = self
            .lock()?
            .query_row(
                "SELECT state, expires_at FROM uac_requests WHERE id=?1",
                [request_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        Ok(row.map(|(state, expires_at)| {
            if state == "pending" && expires_at > now {
                RequestLifecycle::Pending
            } else {
                RequestLifecycle::Gone
            }
        }))
    }

    pub fn queue_notification(
        &self,
        request_id: &str,
        endpoint: &str,
        payload: &[u8],
    ) -> Result<()> {
        self.lock()?.execute(
            "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at)
             VALUES ('ntfy', ?1, ?2, ?3, unixepoch())
             ON CONFLICT(kind, dedupe_key) DO NOTHING",
            params![request_id, endpoint, payload],
        )?;
        Ok(())
    }

    pub fn sealed_request_for_token(
        &self,
        request_id: &str,
        token: &[u8],
        now: i64,
    ) -> Result<Option<SealedRequest>> {
        let token_hash = Sha256::digest(token).to_vec();
        self.lock()?.query_row(
            "SELECT CAST(b.body_json AS TEXT), r.expires_at FROM requests r
             JOIN sealed_bodies b ON b.request_id=r.id
             JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE r.id=?1 AND r.state='pending' AND r.expires_at>?2 AND d.active=1 AND d.api_token_hash=?3",
            params![request_id, now, token_hash],
            |row| Ok(SealedRequest { body_json: row.get(0)?, expires_at: row.get(1)? }),
        ).optional().map_err(Into::into)
    }

    pub fn queue_decision(
        &self,
        request_id: &str,
        fingerprint: &str,
        decision: &DecisionV1,
        assertion: Option<&VerifiedAssertionV1>,
        now: i64,
    ) -> Result<InsertResult> {
        if matches!(decision, DecisionV1::Approve(_)) && assertion.is_none() {
            bail!("approval decision requires verified assertion");
        }
        let raw = serde_json::to_vec(decision)?;
        if raw.len() > MAX_DECISION_BYTES {
            bail!("oversized decision payload");
        }
        let hash = Sha256::digest(&raw).to_vec();
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = transaction
            .query_row(
                "SELECT state, expires_at, decision_hash FROM requests WHERE id=?1",
                [request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((state, expires_at, old_hash)) = row else {
            bail!("unknown request")
        };
        if expires_at <= now {
            bail!("expired request");
        }
        let public_record_json: Option<String> = transaction
            .query_row(
                "SELECT d.public_record_json FROM sealed_bodies b JOIN devices d ON d.fingerprint=b.fingerprint
             WHERE b.request_id=?1 AND b.fingerprint=?2 AND d.active=1",
                params![request_id, fingerprint],
                |row| row.get(0),
            )
            .optional()?;
        let Some(public_record_json) = public_record_json else {
            bail!("device does not own request");
        };
        if state != "pending" {
            return Ok(if old_hash.as_deref() == Some(hash.as_slice()) {
                InsertResult::Identical
            } else {
                InsertResult::Conflict
            });
        }
        if let Some(assertion) = assertion {
            check_and_record_assertion(
                &transaction,
                fingerprint,
                &public_record_json,
                assertion,
                now,
            )?;
        }
        transaction.execute(
            "UPDATE requests SET state='resolved', decision_hash=?2, resolved_at=unixepoch() WHERE id=?1 AND state='pending'",
            params![request_id, hash],
        )?;
        transaction.execute(
            "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at)
             VALUES ('decision', ?1, ?2, ?3, unixepoch())",
            params![request_id, format!("oshioki.verdict.{request_id}"), raw],
        )?;
        transaction.commit()?;
        Ok(InsertResult::Inserted)
    }

    /// The retained copy of a queued API verdict, for hooks confirming a
    /// relayed denial they cannot verify by signature. The outbox row is the
    /// server's record of what its authenticated API accepted; mark-sent
    /// rows are kept, so the record survives delivery.
    pub fn recorded_verdict(&self, request_id: &str) -> Result<Option<Vec<u8>>> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT payload FROM outbox WHERE kind='decision' AND dedupe_key=?1
                 AND NOT EXISTS (SELECT 1 FROM outbox_abandoned a WHERE a.id=outbox.id)
                 ORDER BY id DESC LIMIT 1",
                [request_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Claims one eligible push row. The validity check and lease update are
    /// one SQLite transaction, so two worker loops cannot send the same row
    /// concurrently. A stale lease is reclaimable after a worker crash.
    pub fn claim_push(&self, now: i64, lease_secs: i64) -> Result<Option<PushItem>> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<PushClaimRow> = transaction
            .query_row(
                &format!(
                    "SELECT p.id, p.endpoint_id, s.endpoint, s.p256dh, s.auth, p.payload,
                            p.request_kind, p.request_id,
                            CASE p.request_kind WHEN 'request' THEN r.expires_at
                                 WHEN 'auth' THEN a.expires_at
                                 WHEN 'tool' THEN t.expires_at
                                 ELSE u.expires_at END,
                            p.attempts
                     FROM push_outbox p
                     JOIN push_endpoints s ON s.id=p.endpoint_id
                     LEFT JOIN requests r ON p.request_kind='request' AND r.id=p.request_id
                     LEFT JOIN auth_requests a ON p.request_kind='auth' AND a.id=p.request_id
                     LEFT JOIN tool_requests t ON p.request_kind='tool' AND t.id=p.request_id
                     LEFT JOIN uac_requests u ON p.request_kind='uac' AND u.id=p.request_id
                     WHERE p.sent_at IS NULL AND p.abandoned_at IS NULL
                       AND p.available_at<=?1
                       AND (p.claimed_until IS NULL OR p.claimed_until<=?1)
                       AND p.attempts < ?2
                       AND {PUSH_ELIGIBLE}
                       AND ((p.request_kind='request' AND r.state='pending' AND r.expires_at>?1)
                            OR (p.request_kind='auth' AND a.state='pending' AND a.expires_at>?1)
                            OR (p.request_kind='tool' AND t.state='pending' AND t.expires_at>?1)
                            OR (p.request_kind='uac' AND u.state='pending' AND u.expires_at>?1))
                     ORDER BY p.id LIMIT 1"
                ),
                params![now, PUSH_MAX_ATTEMPTS],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            id,
            endpoint_id,
            endpoint,
            p256dh,
            auth,
            payload,
            request_kind,
            request_id,
            expires_at,
            attempts,
        )) = row
        else {
            abandon_ineligible_pushes(&transaction, now)?;
            transaction.commit()?;
            return Ok(None);
        };
        let claim_token = format!("pc_{}", uuid::Uuid::new_v4().simple());
        let changed = transaction.execute(
            "UPDATE push_outbox SET claim_token=?2, claimed_until=?3, attempts=attempts+1
             WHERE id=?1 AND sent_at IS NULL AND abandoned_at IS NULL
               AND (claimed_until IS NULL OR claimed_until<=?4)",
            params![id, claim_token, now.saturating_add(lease_secs), now],
        )?;
        if changed != 1 {
            transaction.commit()?;
            return Ok(None);
        }
        transaction.commit()?;
        Ok(Some(PushItem {
            id,
            endpoint_id,
            endpoint,
            p256dh,
            auth,
            payload,
            request_kind,
            request_id,
            expires_at,
            claim_token,
            attempts: attempts + 1,
        }))
    }

    pub fn mark_push_sent(&self, id: i64, claim_token: &str, now: i64) -> Result<bool> {
        Ok(self.lock()?.execute(
            "UPDATE push_outbox SET sent_at=?3, claim_token=NULL, claimed_until=NULL
             WHERE id=?1 AND claim_token=?2 AND sent_at IS NULL AND abandoned_at IS NULL",
            params![id, claim_token, now],
        )? == 1)
    }

    pub fn retry_push(&self, id: i64, claim_token: &str, now: i64, error: &str) -> Result<bool> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let attempts: Option<i64> = transaction
            .query_row(
                "SELECT attempts FROM push_outbox WHERE id=?1 AND claim_token=?2
                 AND sent_at IS NULL AND abandoned_at IS NULL",
                params![id, claim_token],
                |row| row.get(0),
            )
            .optional()?;
        let Some(attempts) = attempts else {
            transaction.commit()?;
            return Ok(false);
        };
        if attempts >= PUSH_MAX_ATTEMPTS {
            transaction.execute(
                "UPDATE push_outbox SET abandoned_at=?3, claim_token=NULL, claimed_until=NULL, last_error=?4
                 WHERE id=?1 AND claim_token=?2 AND sent_at IS NULL AND abandoned_at IS NULL",
                params![id, claim_token, now, error],
            )?;
        } else {
            let delay = 1_i64 << (attempts - 1).clamp(0, 4);
            transaction.execute(
                "UPDATE push_outbox SET available_at=?3, claim_token=NULL, claimed_until=NULL, last_error=?4
                 WHERE id=?1 AND claim_token=?2 AND sent_at IS NULL AND abandoned_at IS NULL",
                params![id, claim_token, now.saturating_add(delay), error],
            )?;
        }
        let changed = transaction.changes() == 1;
        transaction.commit()?;
        Ok(changed)
    }

    pub fn abandon_push(&self, id: i64, claim_token: &str, now: i64, error: &str) -> Result<bool> {
        Ok(self.lock()?.execute(
            "UPDATE push_outbox SET abandoned_at=?3, claim_token=NULL, claimed_until=NULL, last_error=?4
             WHERE id=?1 AND claim_token=?2 AND sent_at IS NULL AND abandoned_at IS NULL",
            params![id, claim_token, now, error],
        )? == 1)
    }

    pub fn disable_push_for_claim(
        &self,
        id: i64,
        endpoint_id: &str,
        claim_token: &str,
        now: i64,
        error: &str,
    ) -> Result<bool> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owns: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM push_outbox WHERE id=?1 AND endpoint_id=?2 AND claim_token=?3
             AND sent_at IS NULL AND abandoned_at IS NULL)", params![id, endpoint_id, claim_token], |row| row.get(0),
        )?;
        if owns {
            transaction.execute(
                "UPDATE push_endpoints SET disabled_at=?2, updated_at=?2, last_error=?3 WHERE id=?1",
                params![endpoint_id, now, error],
            )?;
            transaction.execute(
                "UPDATE push_outbox SET abandoned_at=?2, claim_token=NULL, claimed_until=NULL, last_error=?3
                 WHERE endpoint_id=?1 AND sent_at IS NULL AND abandoned_at IS NULL",
                params![endpoint_id, now, error],
            )?;
        }
        transaction.commit()?;
        Ok(owns)
    }

    /// Verdicts, delivery receipts, and enrollment relays publish to NATS.
    /// Notifications are deliberately not here: one failed ntfy delivery
    /// must never hold up the approval path, so each lane drains its own rows.
    pub fn pending_verdicts(&self, limit: usize) -> Result<Vec<OutboxItem>> {
        self.pending_outbox_where("kind != 'ntfy'", limit)
    }

    pub fn pending_notifications(&self, limit: usize) -> Result<Vec<OutboxItem>> {
        self.pending_outbox_where("kind = 'ntfy'", limit)
    }

    fn pending_outbox_where(&self, condition: &str, limit: usize) -> Result<Vec<OutboxItem>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(&format!(
            "SELECT id, subject, payload FROM outbox
             WHERE sent_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM outbox_abandoned a WHERE a.id=outbox.id)
               AND {condition}
             ORDER BY id LIMIT ?1",
        ))?;
        let rows = statement.query_map([i64::try_from(limit)?], |row| {
            Ok(OutboxItem {
                id: row.get(0)?,
                subject: row.get(1)?,
                payload: row.get(2)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn abandon_outbox(&self, id: i64, now: i64, error: &str) -> Result<bool> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE id=?1 AND sent_at IS NULL)",
            [id],
            |row| row.get(0),
        )?;
        if !pending {
            transaction.commit()?;
            return Ok(false);
        }
        transaction.execute(
            "INSERT OR REPLACE INTO outbox_abandoned(id, abandoned_at, last_error)
             VALUES (?1, ?2, ?3)",
            params![id, now, error],
        )?;
        transaction.execute("UPDATE outbox SET attempts=attempts+1 WHERE id=?1", [id])?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn request_lifecycle(
        &self,
        request_id: &str,
        now: i64,
    ) -> Result<Option<RequestLifecycle>> {
        let row = self
            .lock()?
            .query_row(
                "SELECT state, expires_at FROM requests WHERE id=?1",
                [request_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        Ok(row.map(|(state, expires_at)| {
            if state == "pending" && expires_at > now {
                RequestLifecycle::Pending
            } else {
                RequestLifecycle::Gone
            }
        }))
    }

    /// Drops undelivered rows whose request deadline has passed.
    ///
    /// Browser delivery receipts carry a deadline. A receipt says a relay
    /// committed a request or tool approval to an enrolled browser while it
    /// could still be answered; past its deadline it says nothing anyone can
    /// act on. The lane drains in id order, so after a NATS outage a backlog
    /// of dead receipts would sit in front of the live request the hook is
    /// waiting on, which is exactly the delay this removes. Verdicts and
    /// enrollment relays carry no deadline and are never touched: a verdict
    /// is delivered whenever it can be.
    ///
    /// Dropping the row rather than marking it keeps request idempotency
    /// intact: the row is the receipt's one-per-request guard only while the
    /// request is still ingestible, and an envelope past its deadline is
    /// refused before it can queue a second one.
    pub fn expire_stale_deliveries(&self, now: i64) -> Result<usize> {
        let dropped = self.lock()?.execute(
            "DELETE FROM outbox WHERE kind IN ('delivery','tool_delivery') AND sent_at IS NULL
             AND expires_at IS NOT NULL AND expires_at<=?1",
            [now],
        )?;
        Ok(dropped)
    }

    pub fn mark_outbox_sent(&self, id: i64) -> Result<()> {
        self.lock()?.execute(
            "UPDATE outbox SET sent_at=unixepoch(), attempts=attempts+1 WHERE id=?1",
            [id],
        )?;
        Ok(())
    }

    pub fn cleanup(&self, now: i64) -> Result<()> {
        self.expire_stale_deliveries(now)?;
        let mut connection = self.lock()?;
        connection.execute(
            "UPDATE enrollments SET status='expired' WHERE status='pending' AND expires_at<=?1",
            [now],
        )?;
        connection.execute(
            "DELETE FROM requests WHERE created_at < ?1",
            [now.saturating_sub(SERVER_REQUEST_RETENTION_SECS)],
        )?;
        connection.execute(
            "DELETE FROM auth_requests WHERE created_at < ?1",
            [now.saturating_sub(SERVER_REQUEST_RETENTION_SECS)],
        )?;
        connection.execute(
            "DELETE FROM tool_requests WHERE created_at < ?1",
            [now.saturating_sub(SERVER_REQUEST_RETENTION_SECS)],
        )?;
        connection.execute(
            "DELETE FROM uac_requests WHERE created_at < ?1",
            [now.saturating_sub(SERVER_REQUEST_RETENTION_SECS)],
        )?;
        connection.execute("DELETE FROM tombstones WHERE expires_at < ?1", [now])?;
        connection.execute(
            "DELETE FROM outbox WHERE sent_at IS NOT NULL AND sent_at < ?1",
            [now - 86_400],
        )?;
        connection.execute(
            "DELETE FROM outbox WHERE id IN (
                 SELECT id FROM outbox_abandoned WHERE abandoned_at < ?1
             )",
            [now - 86_400],
        )?;
        // Retain seen_assertions for active zero-counter passkeys for the
        // lifetime of the device so captured assertions cannot replay after
        // 24h; reap rows older than 24h once the device tracks a nonzero
        // sign_count or is no longer active.
        connection.execute(
            "DELETE FROM seen_assertions
             WHERE seen_at < ?1
               AND NOT EXISTS (
                   SELECT 1 FROM devices d
                   WHERE d.fingerprint = seen_assertions.device_fingerprint
                     AND d.active = 1
                     AND COALESCE(
                         CAST(json_extract(d.public_record_json, '$.sign_count') AS INTEGER),
                         0
                     ) = 0
               )",
            [now - 86_400],
        )?;
        connection.execute(
            "DELETE FROM push_outbox WHERE (sent_at IS NOT NULL OR abandoned_at IS NOT NULL) AND
             COALESCE(sent_at, abandoned_at) < ?1",
            [now - SERVER_REQUEST_RETENTION_SECS],
        )?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM push_subscriptions WHERE disabled_at IS NOT NULL AND disabled_at < ?1
             AND endpoint_id IN (SELECT id FROM push_endpoints WHERE installation_token_hash IS NULL)",
            [now - PUSH_DISABLED_RETENTION_SECS],
        )?;
        // Keep one rotation's worth of disabled IDs for browser retries, even
        // for protected endpoints. A browser can register again after eviction.
        tx.execute(
            "DELETE FROM push_subscriptions WHERE rowid IN (
                 SELECT membership FROM (
                     SELECT rowid AS membership, ROW_NUMBER() OVER (
                         PARTITION BY device_fingerprint ORDER BY disabled_at DESC, rowid DESC
                     ) AS position
                     FROM push_subscriptions WHERE disabled_at IS NOT NULL
                 ) WHERE position > ?1
             )",
            [PUSH_MEMBERSHIPS_PER_DEVICE],
        )?;
        // A shared endpoint still protects its remaining members. Deleting
        // an endpoint would also cascade to any retained delivery receipts.
        tx.execute(
            "DELETE FROM push_endpoints WHERE id NOT IN (SELECT endpoint_id FROM push_subscriptions)
             AND id NOT IN (SELECT endpoint_id FROM push_outbox)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| anyhow::anyhow!("SQLite mutex poisoned"))
    }
}

pub fn validate_push_endpoint(endpoint: &str) -> Result<()> {
    if endpoint.is_empty()
        || endpoint.len() > PUSH_MAX_ENDPOINT_BYTES
        || endpoint.chars().any(char::is_control)
    {
        bail!("invalid push endpoint");
    }
    let url = Url::parse(endpoint).context("parse push endpoint")?;
    if url.scheme() != "https"
        || url.username() != ""
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("invalid push endpoint policy");
    }
    let Some(host) = url.host_str() else {
        bail!("push endpoint has no host");
    };
    if matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)))
        || host.parse::<std::net::IpAddr>().is_ok()
        || url.port().is_some_and(|port| port == 0)
    {
        bail!("push endpoint host is not allowed");
    }
    Ok(())
}

/// Restore snapshot beside the live database: `state.sqlite3` at version 2
/// becomes `state.pre-v2.sqlite3`. Each upgrade attempt writes a fresh copy
/// of the current live file; a previous snapshot at that path is renamed
/// aside so a later rollback cannot rewind past intervening enrollments.
pub fn restore_snapshot_path(path: &Path, from_version: i64) -> PathBuf {
    sibling_with_name(path, &restore_snapshot_name(path, from_version))
}

fn restore_snapshot_name(path: &Path, from_version: i64) -> String {
    let file_name = path.file_name().map_or_else(
        || "state.sqlite3".into(),
        |name| name.to_string_lossy().into_owned(),
    );
    match file_name.rsplit_once('.') {
        Some((stem, ext)) => format!("{stem}.pre-v{from_version}.{ext}"),
        None => format!("{file_name}.pre-v{from_version}"),
    }
}

fn sibling_with_name(path: &Path, name: &str) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn archive_restore_snapshot_path(snapshot: &Path) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let file_name = snapshot.file_name().map_or_else(
        || "state.pre-v.sqlite3".into(),
        |name| name.to_string_lossy().into_owned(),
    );
    match file_name.rsplit_once('.') {
        Some((stem, ext)) => sibling_with_name(snapshot, &format!("{stem}.{stamp}.{ext}")),
        None => sibling_with_name(snapshot, &format!("{file_name}.{stamp}")),
    }
}

fn create_verified_restore_snapshot(
    connection: &Connection,
    live_path: &Path,
    from_version: i64,
) -> Result<()> {
    let snapshot = restore_snapshot_path(live_path, from_version);
    let staging = sibling_with_name(
        &snapshot,
        &format!(
            "{}.creating",
            snapshot.file_name().map_or_else(
                || "state.pre-v.sqlite3".into(),
                |name| name.to_string_lossy().into_owned()
            )
        ),
    );
    if staging.exists() {
        std::fs::remove_file(&staging)
            .with_context(|| format!("remove leftover snapshot staging {}", staging.display()))?;
    }
    let dest = staging
        .to_str()
        .with_context(|| format!("restore snapshot path {} is not UTF-8", staging.display()))?;
    connection
        .execute("VACUUM INTO ?1", [dest])
        .with_context(|| format!("create restore snapshot {}", staging.display()))?;
    if let Err(error) = verify_restore_snapshot(&staging, from_version) {
        let _ = std::fs::remove_file(&staging);
        return Err(error).context(format!(
            "restore snapshot {} failed verification; left the live database unmigrated",
            staging.display()
        ));
    }
    if snapshot.exists() {
        let archived = archive_restore_snapshot_path(&snapshot);
        std::fs::rename(&snapshot, &archived).with_context(|| {
            format!(
                "archive previous restore snapshot {} to {}",
                snapshot.display(),
                archived.display()
            )
        })?;
    }
    std::fs::rename(&staging, &snapshot).with_context(|| {
        format!(
            "install restore snapshot {} from {}",
            snapshot.display(),
            staging.display()
        )
    })?;
    Ok(())
}

fn verify_restore_snapshot(path: &Path, expected_version: i64) -> Result<()> {
    let connection = Connection::open(path)
        .with_context(|| format!("open restore snapshot {}", path.display()))?;
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version != expected_version {
        bail!(
            "restore snapshot {} has schema version {version}, expected {expected_version}",
            path.display()
        );
    }
    if expected_version >= 1 {
        let tables: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='devices'",
            [],
            |row| row.get(0),
        )?;
        if tables != 1 {
            bail!(
                "restore snapshot {} is missing the devices table",
                path.display()
            );
        }
    }
    let mut statement = connection
        .prepare("PRAGMA integrity_check")
        .with_context(|| format!("prepare integrity_check for {}", path.display()))?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .with_context(|| format!("run integrity_check for {}", path.display()))?
        .collect::<rusqlite::Result<Vec<String>>>()
        .with_context(|| format!("read integrity_check for {}", path.display()))?;
    if rows != ["ok"] {
        bail!(
            "restore snapshot {} failed integrity_check: {}",
            path.display(),
            rows.join("; ")
        );
    }
    Ok(())
}

/// The schema, applied on every open. It is additive only and stays at
/// `user_version = 1`: every statement is `CREATE ... IF NOT EXISTS`, so an
/// existing database gains the authentication tables on the next start
/// without a version step, and a server rolled back to an older build still
/// reads the command lane exactly as it did before.
const MIGRATION_V1: &str = r"
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS devices (
  fingerprint TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE,
  api_token_hash BLOB NOT NULL UNIQUE, public_record_json TEXT NOT NULL,
  active INTEGER NOT NULL CHECK(active IN (0,1)), updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollments (
  id TEXT PRIMARY KEY, secret_hash BLOB NOT NULL, status TEXT NOT NULL,
  expires_at INTEGER NOT NULL, reply_subject TEXT NOT NULL, submission_hash BLOB, submission_json BLOB,
  fingerprint TEXT REFERENCES devices(fingerprint), updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY, envelope_hash BLOB NOT NULL, envelope_json BLOB NOT NULL,
  host TEXT NOT NULL, user TEXT NOT NULL, issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, state TEXT NOT NULL, decision_hash BLOB,
  created_at INTEGER NOT NULL, resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS sealed_bodies (
  request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, body_json BLOB NOT NULL,
  PRIMARY KEY(request_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS auth_requests (
  id TEXT PRIMARY KEY, envelope_hash BLOB NOT NULL, envelope_json BLOB NOT NULL,
  host TEXT NOT NULL, issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, state TEXT NOT NULL, decision_hash BLOB,
  created_at INTEGER NOT NULL, resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS auth_sealed_bodies (
  request_id TEXT NOT NULL REFERENCES auth_requests(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, body_json BLOB NOT NULL,
  PRIMARY KEY(request_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS tombstones (
  kind TEXT NOT NULL, object_id TEXT NOT NULL, payload_hash BLOB NOT NULL,
  expires_at INTEGER NOT NULL, PRIMARY KEY(kind, object_id, payload_hash)
);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, dedupe_key TEXT NOT NULL,
  subject TEXT NOT NULL, payload BLOB NOT NULL, created_at INTEGER NOT NULL,
  sent_at INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
  UNIQUE(kind, dedupe_key)
);
CREATE INDEX IF NOT EXISTS requests_expiry_idx ON requests(expires_at);
CREATE INDEX IF NOT EXISTS requests_created_idx ON requests(created_at);
CREATE INDEX IF NOT EXISTS auth_requests_expiry_idx ON auth_requests(expires_at);
CREATE INDEX IF NOT EXISTS auth_requests_created_idx ON auth_requests(created_at);
CREATE INDEX IF NOT EXISTS outbox_pending_idx ON outbox(sent_at, id);
PRAGMA user_version = 1;
COMMIT;
";

/// Adds the deadline an outbox row is worth delivering until.
///
/// `ALTER TABLE ... ADD COLUMN` is not idempotent, so unlike V1 and V2 this
/// step runs exactly once, on the 2 -> 3 upgrade. The column is nullable and
/// only browser delivery receipts carry a value: a verdict or an enrollment
/// relay has no deadline of its own and is delivered whenever it can be.
const MIGRATION_V3: &str = r"
BEGIN IMMEDIATE;
ALTER TABLE outbox ADD COLUMN expires_at INTEGER;
CREATE INDEX IF NOT EXISTS outbox_expiry_idx ON outbox(sent_at, expires_at);
PRAGMA user_version = 3;
COMMIT;
";

/// Adds the phone-only tool lane in separate storage. The push queue's kind
/// constraint is rebuilt additively so existing request/auth rows survive.
const MIGRATION_V4: &str = r"
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS tool_requests (
  id TEXT PRIMARY KEY, envelope_hash BLOB NOT NULL, envelope_json BLOB NOT NULL,
  issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  state TEXT NOT NULL, decision_hash BLOB, created_at INTEGER NOT NULL,
  resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS tool_sealed_bodies (
  request_id TEXT NOT NULL REFERENCES tool_requests(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, body_json BLOB NOT NULL,
  PRIMARY KEY(request_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS tool_requests_expiry_idx ON tool_requests(expires_at);
CREATE INDEX IF NOT EXISTS tool_requests_created_idx ON tool_requests(created_at);
ALTER TABLE push_outbox RENAME TO push_outbox_v3;
CREATE TABLE push_outbox (
  id INTEGER PRIMARY KEY,
  request_kind TEXT NOT NULL CHECK(request_kind IN ('request','auth','tool')),
  request_id TEXT NOT NULL,
  subscription_id TEXT NOT NULL REFERENCES push_subscriptions(id) ON DELETE CASCADE,
  payload BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  available_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  sent_at INTEGER,
  abandoned_at INTEGER,
  claim_token TEXT,
  claimed_until INTEGER,
  last_error TEXT,
  UNIQUE(request_kind, request_id, subscription_id)
);
INSERT INTO push_outbox SELECT * FROM push_outbox_v3;
DROP TABLE push_outbox_v3;
CREATE INDEX push_outbox_pending_idx
  ON push_outbox(sent_at, abandoned_at, available_at, id);
PRAGMA user_version = 4;
COMMIT;
";

/// Preserve the original v4 file in the verified restore snapshot. All v5
/// table rebuilds and the version update commit together with FK protection on.
fn migrate_v5(connection: &Connection) -> Result<()> {
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    transaction.execute_batch(MIGRATION_V5)?;
    let violations: i64 =
        transaction.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if violations != 0 {
        bail!("schema v5 foreign key integrity check failed");
    }
    transaction.commit()?;
    Ok(())
}

const MIGRATION_V5: &str = r"
CREATE TABLE push_endpoints (
  id TEXT PRIMARY KEY,
  endpoint TEXT NOT NULL UNIQUE,
  p256dh BLOB NOT NULL,
  auth BLOB NOT NULL,
  expiration_at INTEGER,
  installation_token_hash BLOB CHECK(installation_token_hash IS NULL OR length(installation_token_hash)=32),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  disabled_at INTEGER,
  last_error TEXT
);
INSERT INTO push_endpoints
  (id,endpoint,p256dh,auth,expiration_at,created_at,updated_at,disabled_at,last_error)
SELECT 'pe_' || id, endpoint,p256dh,auth,expiration_at,created_at,updated_at,disabled_at,last_error
FROM push_subscriptions;
ALTER TABLE push_outbox RENAME TO push_outbox_v4;
ALTER TABLE push_subscriptions RENAME TO push_subscriptions_v4;
CREATE TABLE push_subscriptions (
  id TEXT PRIMARY KEY,
  endpoint_id TEXT NOT NULL REFERENCES push_endpoints(id),
  device_fingerprint TEXT NOT NULL REFERENCES devices(fingerprint),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  disabled_at INTEGER,
  UNIQUE(endpoint_id,device_fingerprint)
);
INSERT INTO push_subscriptions(id,endpoint_id,device_fingerprint,created_at,updated_at,disabled_at)
SELECT id,'pe_' || id,device_fingerprint,created_at,updated_at,disabled_at FROM push_subscriptions_v4;
CREATE TABLE push_outbox (
  id INTEGER PRIMARY KEY,
  request_kind TEXT NOT NULL CHECK(request_kind IN ('request','auth','tool')),
  request_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL REFERENCES push_endpoints(id) ON DELETE CASCADE,
  payload BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  available_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  sent_at INTEGER,
  abandoned_at INTEGER,
  claim_token TEXT,
  claimed_until INTEGER,
  last_error TEXT,
  UNIQUE(request_kind,request_id,endpoint_id)
);
INSERT INTO push_outbox(id,request_kind,request_id,endpoint_id,payload,created_at,available_at,
                        attempts,sent_at,abandoned_at,claim_token,claimed_until,last_error)
SELECT id,request_kind,request_id,'pe_' || subscription_id,payload,created_at,available_at,
       attempts,sent_at,abandoned_at,claim_token,claimed_until,last_error FROM push_outbox_v4;
DROP TABLE push_outbox_v4;
DROP TABLE push_subscriptions_v4;
CREATE INDEX push_subscriptions_device_idx ON push_subscriptions(device_fingerprint,disabled_at);
CREATE INDEX push_outbox_pending_idx ON push_outbox(sent_at,abandoned_at,available_at,id);
-- Request IDs exclude ':', so this namespace cannot overlap command receipt keys.
-- Existing auth request rows remain the ingestion idempotency guard: changing the
-- internal key never resets sent state or requeues a retained receipt.
UPDATE outbox SET dedupe_key='auth:' || dedupe_key
WHERE kind='delivery' AND EXISTS (SELECT 1 FROM auth_requests a WHERE a.id=outbox.dedupe_key);
PRAGMA user_version=5;
";

/// Preserve the original v5 file in the verified restore snapshot. Adds
/// dedicated Windows UAC elevation storage and widens `push_outbox.request_kind`
/// to admit `'uac'` atomically with foreign-key protection on.
fn migrate_v6(connection: &Connection) -> Result<()> {
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    transaction.execute_batch(MIGRATION_V6)?;
    let violations: i64 =
        transaction.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if violations != 0 {
        bail!("schema v6 foreign key integrity check failed");
    }
    transaction.commit()?;
    Ok(())
}

const MIGRATION_V6: &str = r"
CREATE TABLE IF NOT EXISTS uac_requests (
  id TEXT PRIMARY KEY, envelope_hash BLOB NOT NULL, envelope_json BLOB NOT NULL,
  host TEXT NOT NULL, user TEXT NOT NULL, issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, state TEXT NOT NULL, decision_hash BLOB,
  created_at INTEGER NOT NULL, resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS uac_sealed_bodies (
  request_id TEXT NOT NULL REFERENCES uac_requests(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, body_json BLOB NOT NULL,
  PRIMARY KEY(request_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS uac_requests_expiry_idx ON uac_requests(expires_at);
CREATE INDEX IF NOT EXISTS uac_requests_created_idx ON uac_requests(created_at);
ALTER TABLE push_outbox RENAME TO push_outbox_v5;
CREATE TABLE push_outbox (
  id INTEGER PRIMARY KEY,
  request_kind TEXT NOT NULL CHECK(request_kind IN ('request','auth','tool','uac')),
  request_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL REFERENCES push_endpoints(id) ON DELETE CASCADE,
  payload BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  available_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  sent_at INTEGER,
  abandoned_at INTEGER,
  claim_token TEXT,
  claimed_until INTEGER,
  last_error TEXT,
  UNIQUE(request_kind,request_id,endpoint_id)
);
INSERT INTO push_outbox(id,request_kind,request_id,endpoint_id,payload,created_at,available_at,
                        attempts,sent_at,abandoned_at,claim_token,claimed_until,last_error)
SELECT id,request_kind,request_id,endpoint_id,payload,created_at,available_at,
       attempts,sent_at,abandoned_at,claim_token,claimed_until,last_error FROM push_outbox_v5;
DROP TABLE push_outbox_v5;
CREATE INDEX push_outbox_pending_idx ON push_outbox(sent_at,abandoned_at,available_at,id);
PRAGMA user_version = 6;
";

const MIGRATION_V2: &str = r"
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS auth_requests (
  id TEXT PRIMARY KEY, envelope_hash BLOB NOT NULL, envelope_json BLOB NOT NULL,
  host TEXT NOT NULL, issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, state TEXT NOT NULL, decision_hash BLOB,
  created_at INTEGER NOT NULL, resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS auth_sealed_bodies (
  request_id TEXT NOT NULL REFERENCES auth_requests(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, body_json BLOB NOT NULL,
  PRIMARY KEY(request_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS auth_requests_expiry_idx ON auth_requests(expires_at);
CREATE INDEX IF NOT EXISTS auth_requests_created_idx ON auth_requests(created_at);
CREATE TABLE IF NOT EXISTS push_subscriptions (
  id TEXT PRIMARY KEY,
  device_fingerprint TEXT NOT NULL REFERENCES devices(fingerprint),
  endpoint TEXT NOT NULL UNIQUE,
  p256dh BLOB NOT NULL,
  auth BLOB NOT NULL,
  expiration_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  disabled_at INTEGER,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS push_subscriptions_device_idx
  ON push_subscriptions(device_fingerprint, disabled_at);
CREATE TABLE IF NOT EXISTS push_outbox (
  id INTEGER PRIMARY KEY,
  request_kind TEXT NOT NULL CHECK(request_kind IN ('request','auth')),
  request_id TEXT NOT NULL,
  subscription_id TEXT NOT NULL REFERENCES push_subscriptions(id) ON DELETE CASCADE,
  payload BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  available_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  sent_at INTEGER,
  abandoned_at INTEGER,
  claim_token TEXT,
  claimed_until INTEGER,
  last_error TEXT,
  UNIQUE(request_kind, request_id, subscription_id)
);
CREATE INDEX IF NOT EXISTS push_outbox_pending_idx
  ON push_outbox(sent_at, abandoned_at, available_at, id);
PRAGMA user_version = 2;
COMMIT;
";

#[cfg(test)]
pub(crate) mod tests {
    include!("db_push_tests.rs");
    use super::*;
    use oshioki_protocol::{
        DenyV1, DeviceKindV1, EnrollmentSubmissionV1, NativeEnrollmentSubmissionV1,
        SealedDeviceBodyV1, ToolApprovalDecisionV1, ToolApprovalEnvelopeV1, ToolApprovalWebauthnV1,
        ToolSealedBodyV1, WebauthnEnrollmentSubmissionV1, native_credential_id,
        v1::{VERSION_V1, encode_base64url},
    };
    use p256::ecdsa::SigningKey;
    use std::path::{Path, PathBuf};

    fn temporary_database() -> PathBuf {
        // Not a clock reading: macOS counts microseconds, so two tests can collide.
        let dir = std::env::temp_dir().join(format!("oshioki-db-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("state.sqlite3")
    }

    fn remove_database(path: &Path) {
        if let Some(parent) = path.parent() {
            let name = parent
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with("oshioki-db-test-") {
                let _ = std::fs::remove_dir_all(parent);
                let _ = std::fs::create_dir_all(parent);
                return;
            }
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    fn device(token: &[u8]) -> DevicePublicRecordV1 {
        let credential_id = vec![1; 16];
        let signing = SigningKey::from_slice(&[2; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let cose = ciborium::Value::Map(vec![
            (
                ciborium::Value::Integer(1.into()),
                ciborium::Value::Integer(2.into()),
            ),
            (
                ciborium::Value::Integer(3.into()),
                ciborium::Value::Integer((-7).into()),
            ),
            (
                ciborium::Value::Integer((-1).into()),
                ciborium::Value::Integer(1.into()),
            ),
            (
                ciborium::Value::Integer((-2).into()),
                ciborium::Value::Bytes(point.x().unwrap().to_vec()),
            ),
            (
                ciborium::Value::Integer((-3).into()),
                ciborium::Value::Bytes(point.y().unwrap().to_vec()),
            ),
        ]);
        let mut credential_public_key = Vec::new();
        ciborium::ser::into_writer(&cose, &mut credential_public_key).unwrap();
        let box_public_key = vec![3; 32];
        let fingerprint = oshioki_protocol::device_fingerprint(
            &credential_id,
            &credential_public_key,
            &box_public_key,
        );
        DevicePublicRecordV1 {
            version: 1,
            kind: oshioki_protocol::DeviceKindV1::Webauthn,
            fingerprint,
            credential_id: encode_base64url(&credential_id),
            credential_public_key: encode_base64url(&credential_public_key),
            box_public_key: encode_base64url(&box_public_key),
            label: "test".into(),
            api_token_hash: encode_base64url(&Sha256::digest(token)),
            sign_count: 0,
            active: true,
        }
    }

    fn alternate_device(token: &[u8]) -> DevicePublicRecordV1 {
        let mut value = device(token);
        let credential_id = vec![2; 16];
        value.credential_id = encode_base64url(&credential_id);
        value.fingerprint = oshioki_protocol::device_fingerprint(
            &credential_id,
            &oshioki_protocol::decode_base64url(&value.credential_public_key).unwrap(),
            &oshioki_protocol::decode_base64url(&value.box_public_key).unwrap(),
        );
        value
    }

    fn envelope(fingerprint: &str) -> RequestEnvelopeV1 {
        RequestEnvelopeV1 {
            version: 1,
            request_id: "request-1".into(),
            host: "nas".into(),
            user: "eric".into(),
            issued_at: 20,
            expires_at: 110,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: fingerprint.into(),
                ephemeral_pub: encode_base64url(&[4; 32]),
                nonce: encode_base64url(&[5; 12]),
                ciphertext: encode_base64url(&[6; 32]),
            }],
        }
    }

    /// The schema a server carried before the authentication lane existed:
    /// the command-lane statements verbatim, with no `auth_*` tables.
    const COMMAND_ONLY_SCHEMA_V1: &str = include_str!("../../tests/compat/goldens/state-v1.sql");

    fn table_names(store: &Store) -> Vec<String> {
        let connection = store.lock().unwrap();
        let mut statement = connection
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    fn auth_envelope(fingerprint: &str, id: &str, now: i64) -> AuthEnvelopeV1 {
        AuthEnvelopeV1 {
            message_type: oshioki_protocol::AUTH_ENVELOPE_TYPE.into(),
            version: oshioki_protocol::AUTH_WIRE_VERSION,
            request_id: id.into(),
            host: "nas".into(),
            issued_at: now - 1,
            expires_at: now + 60,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: fingerprint.to_owned(),
                ephemeral_pub: encode_base64url(&[4; 32]),
                nonce: encode_base64url(&[5; 12]),
                ciphertext: encode_base64url(&[6; 32]),
            }],
        }
    }

    fn tool_envelope(fingerprint: &str, id: &str, now: i64) -> ToolApprovalEnvelopeV1 {
        ToolApprovalEnvelopeV1 {
            message_type: oshioki_protocol::TOOL_ENVELOPE_TYPE.into(),
            version: oshioki_protocol::TOOL_WIRE_VERSION,
            request_id: id.into(),
            issued_at: now - 1,
            expires_at: now + 89,
            sealed: vec![ToolSealedBodyV1 {
                device_fingerprint: fingerprint.to_owned(),
                ephemeral_pub: encode_base64url(&[4; 32]),
                nonce: encode_base64url(&[5; 12]),
                ciphertext: encode_base64url(&[6; 32]),
            }],
        }
    }

    #[test]
    fn browser_pending_is_private_and_excludes_expired_and_decided_requests() {
        let store = Store::memory().unwrap();
        let token = b"first";
        let first = device(token);
        let second = alternate_device(b"second");
        store.put_device(&first).unwrap();
        store.put_device(&second).unwrap();
        let command = envelope(&first.fingerprint);
        let auth = auth_envelope(&first.fingerprint, &command.request_id, 20);
        let tool = tool_envelope(&first.fingerprint, &command.request_id, 20);
        store
            .ingest_request(&serde_json::to_vec(&command).unwrap(), &command, 20)
            .unwrap();
        store
            .ingest_auth_request(&serde_json::to_vec(&auth).unwrap(), &auth, 20)
            .unwrap();
        store
            .ingest_tool_request(&serde_json::to_vec(&tool).unwrap(), &tool, 20)
            .unwrap();
        let pending = |token: &[u8], now| {
            let Some(BrowserInbox::Active(items)) =
                store.browser_pending(token, now, false).unwrap()
            else {
                panic!("expected an active enrollment");
            };
            serde_json::to_value(items).unwrap()
        };
        crate::tests::assert_http_golden("browser-inbox-items-v1.json", &pending(token, 21));
        assert_eq!(pending(b"second", 21), serde_json::json!([]));
        assert!(
            store
                .browser_pending(b"unknown", 21, false)
                .unwrap()
                .is_none()
        );
        store
            .lock()
            .unwrap()
            .execute("UPDATE tool_requests SET state='decided'", [])
            .unwrap();
        assert_eq!(
            pending(token, 80),
            serde_json::json!([
                {"lane":"request","request_id":"request-1","expires_at":110}
            ])
        );
        assert_eq!(pending(token, 110), serde_json::json!([]));
        assert!(store.revoke_device(&first.fingerprint, None).unwrap());
        assert!(matches!(store.browser_pending(token, 21, false).unwrap(),
            Some(BrowserInbox::Revoked(fingerprint)) if fingerprint == first.fingerprint));
    }

    #[test]
    fn tool_lane_storage_is_isolated_and_first_terminal_decision_wins() {
        let store = Store::memory().unwrap();
        let token = b"tool-browser-token";
        let browser = device(token);
        store.put_device(&browser).unwrap();

        // A request and tool approval may share an ID because their state and
        // terminal decisions live in separate tables and subject trees.
        let command = envelope(&browser.fingerprint);
        let command_raw = serde_json::to_vec(&command).unwrap();
        assert_eq!(
            store.ingest_request(&command_raw, &command, 20).unwrap(),
            InsertResult::Inserted
        );
        let tool = tool_envelope(&browser.fingerprint, &command.request_id, 20);
        let tool_raw = serde_json::to_vec(&tool).unwrap();
        assert_eq!(
            store.ingest_tool_request(&tool_raw, &tool, 20).unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store.request_lifecycle(&command.request_id, 20).unwrap(),
            Some(RequestLifecycle::Pending)
        );
        assert_eq!(
            store.tool_request_lifecycle(&tool.request_id, 20).unwrap(),
            Some(RequestLifecycle::Pending)
        );

        let sealed = store
            .sealed_tool_request_for_token(&tool.request_id, token, 20)
            .unwrap()
            .unwrap();
        let body: ToolSealedBodyV1 = serde_json::from_str(&sealed.body_json).unwrap();
        assert_eq!(body.device_fingerprint, browser.fingerprint);

        let assertion = ToolApprovalWebauthnV1 {
            version: oshioki_protocol::TOOL_WIRE_VERSION,
            request_id: tool.request_id.clone(),
            device_fingerprint: browser.fingerprint.clone(),
            credential_id: browser.credential_id.clone(),
            authenticator_data: encode_base64url(&[7; 37]),
            client_data_json: encode_base64url(br#"{"type":"webauthn.get"}"#),
            signature: encode_base64url(&[8; 64]),
        };
        let deny = ToolApprovalDecisionV1::Deny(assertion.clone());
        assert_eq!(
            store
                .queue_tool_decision(&tool.request_id, &browser.fingerprint, &deny, 21)
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store
                .queue_tool_decision(&tool.request_id, &browser.fingerprint, &deny, 22)
                .unwrap(),
            InsertResult::Identical
        );
        let allow = ToolApprovalDecisionV1::Approve(assertion);
        assert_eq!(
            store
                .queue_tool_decision(&tool.request_id, &browser.fingerprint, &allow, 22)
                .unwrap(),
            InsertResult::Conflict
        );

        let subjects = store
            .pending_verdicts(10)
            .unwrap()
            .into_iter()
            .map(|item| item.subject)
            .collect::<Vec<_>>();
        assert!(
            subjects
                .iter()
                .any(|subject| subject == &format!("oshioki.tool.delivery.{}", tool.request_id))
        );
        assert!(
            subjects
                .iter()
                .any(|subject| subject == &format!("oshioki.tool.verdict.{}", tool.request_id))
        );
        assert!(store.expire_stale_deliveries(tool.expires_at).unwrap() > 0);
        let live_subjects = store
            .pending_verdicts(10)
            .unwrap()
            .into_iter()
            .map(|item| item.subject)
            .collect::<Vec<_>>();
        assert!(
            !live_subjects
                .iter()
                .any(|subject| subject == &format!("oshioki.tool.delivery.{}", tool.request_id))
        );
        assert!(
            live_subjects
                .iter()
                .any(|subject| subject == &format!("oshioki.tool.verdict.{}", tool.request_id))
        );
    }

    #[test]
    fn concurrent_tool_decisions_commit_only_one_terminal_result() {
        let store = std::sync::Arc::new(Store::memory().unwrap());
        let token = b"concurrent-tool-token";
        let browser = device(token);
        store.put_device(&browser).unwrap();
        let envelope = tool_envelope(&browser.fingerprint, "tool-race", 100);
        let raw = serde_json::to_vec(&envelope).unwrap();
        store.ingest_tool_request(&raw, &envelope, 100).unwrap();
        let assertion = ToolApprovalWebauthnV1 {
            version: oshioki_protocol::TOOL_WIRE_VERSION,
            request_id: envelope.request_id.clone(),
            device_fingerprint: browser.fingerprint.clone(),
            credential_id: browser.credential_id.clone(),
            authenticator_data: encode_base64url(&[7; 37]),
            client_data_json: encode_base64url(br#"{"type":"webauthn.get"}"#),
            signature: encode_base64url(&[8; 64]),
        };
        let decisions = [
            ToolApprovalDecisionV1::Approve(assertion.clone()),
            ToolApprovalDecisionV1::Deny(assertion),
        ];
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let workers = decisions.map(|decision| {
            let store = std::sync::Arc::clone(&store);
            let barrier = std::sync::Arc::clone(&barrier);
            let fingerprint = browser.fingerprint.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store
                    .queue_tool_decision("tool-race", &fingerprint, &decision, 101)
                    .unwrap()
            })
        });
        barrier.wait();
        let results = workers.map(|worker| worker.join().unwrap());
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == InsertResult::Inserted)
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == InsertResult::Conflict)
                .count(),
            1
        );
        let verdicts = store
            .pending_verdicts(10)
            .unwrap()
            .into_iter()
            .filter(|item| item.subject == "oshioki.tool.verdict.tool-race")
            .count();
        assert_eq!(verdicts, 1);
    }

    fn endpoint_for(store: &Store, membership: &str) -> String {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT endpoint_id FROM push_subscriptions WHERE id=?1",
                [membership],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn push_material() -> (Vec<u8>, Vec<u8>) {
        let signing = SigningKey::from_slice(&[8; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let mut p256dh = vec![4];
        p256dh.extend_from_slice(point.x().unwrap());
        p256dh.extend_from_slice(point.y().unwrap());
        (p256dh, vec![9; PUSH_AUTH_BYTES])
    }

    #[test]
    fn push_rotation_keeps_the_current_membership_and_other_devices() {
        let f = MultiPush::new();
        let (shared, _) = f.both();
        f.queue("request", "first-only", true, false, 20);
        f.queue("auth", "both", true, true, 20);
        let register = |index| {
            f.store
                .register_push_subscription(
                    b"multi-a",
                    &format!("https://push.example/rotate/{index}"),
                    &f.key,
                    &f.auth,
                    None,
                    21,
                )
                .unwrap()
        };
        for index in 0..4 {
            register(index);
        }
        assert_eq!(f.store.push_status(b"multi-a").unwrap().count, 4);
        assert_eq!(f.store.push_status(b"multi-b").unwrap().count, 1);
        assert!(!f.pending("request", "first-only"));
        assert!(f.pending("auth", "both"));
        assert!(f.register(b"multi-a", None).is_err());
        // The current registration wins even if the clock moves backwards.
        assert_eq!(f.register(b"multi-a", Some(&f.capability)).unwrap(), shared);
        assert_eq!(f.store.push_status(b"multi-a").unwrap().count, 4);
        assert_eq!(f.register(b"multi-a", None).unwrap(), shared);
    }

    #[test]
    fn cleanup_bounds_disabled_memberships_and_removes_unused_endpoints() {
        let f = MultiPush::new();
        let (_, second) = f.both();
        let register = |index: i64| {
            f.store
                .register_push_membership(
                    b"multi-a",
                    &format!("https://push.example/rotation/{index}"),
                    &f.key,
                    &f.auth,
                    None,
                    Some(&f.capability),
                    21 + index,
                )
                .unwrap()
        };
        for index in 0..16 {
            register(index);
        }
        let recent = register(16);
        f.store
            .delete_push_subscription(b"multi-a", &recent, 38)
            .unwrap();
        let legacy = f
            .store
            .register_push_subscription(
                b"multi-a",
                "https://push.example/legacy",
                &f.key,
                &f.auth,
                None,
                39,
            )
            .unwrap();
        f.store
            .delete_push_subscription(b"multi-a", &legacy, 40)
            .unwrap();
        f.store.cleanup(41).unwrap();
        let count = |sql| {
            f.store
                .lock()
                .unwrap()
                .query_row(sql, [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(
            count("SELECT COUNT(*) FROM push_subscriptions WHERE disabled_at IS NOT NULL"),
            4
        );
        assert_eq!(count("SELECT COUNT(*) FROM push_endpoints"), 8);
        f.store.cleanup(41 + PUSH_DISABLED_RETENTION_SECS).unwrap();
        assert_eq!(
            count("SELECT COUNT(*) FROM push_endpoints WHERE installation_token_hash IS NULL"),
            0
        );
        assert_eq!(f.store.push_status(b"multi-b").unwrap().count, 1);
        assert_eq!(f.register(b"multi-b", Some(&f.capability)).unwrap(), second);
        assert_eq!(register(16), recent);
        assert_eq!(f.store.push_status(b"multi-a").unwrap().count, 4);
        // A retired browser can still register its endpoint again.
        register(0);
        assert_eq!(f.store.push_status(b"multi-a").unwrap().count, 4);
    }

    #[test]
    fn oversized_push_sets_are_bounded_at_ingest_and_on_reopen() {
        let path = temporary_database();
        let mut f = MultiPush::new();
        f.store = Store::open(&path).unwrap();
        f.store.put_device(&f.first).unwrap();
        let now = unix_now();
        for index in 0..6 {
            f.store
                .register_push_subscription(
                    b"multi-a",
                    &format!("https://push.example/old/{index}"),
                    &f.key,
                    &f.auth,
                    None,
                    now + index,
                )
                .unwrap();
        }
        // Reproduce a v5 database last written by a server without a limit.
        f.store
            .lock()
            .unwrap()
            .execute(
                "UPDATE push_subscriptions SET disabled_at=NULL, updated_at=created_at",
                [],
            )
            .unwrap();
        for lane in ["request", "auth", "tool"] {
            f.queue(lane, "old", true, false, now);
            let count: i64 = f
                .store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM push_outbox WHERE request_kind=?1",
                    [lane],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 4, "{lane}");
        }
        drop(f);
        let store = Store::open(&path).unwrap();
        store.ready().unwrap();
        assert_eq!(store.push_status(b"multi-a").unwrap().count, 4);
        let oldest: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT min(created_at) FROM push_subscriptions WHERE disabled_at IS NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(oldest, now + 2);
        drop(store);
        remove_database(&path);
    }

    #[test]
    fn tool_requests_queue_separate_web_push_items() {
        let store = Store::memory().unwrap();
        let token = b"tool-push-token";
        let browser = device(token);
        store.put_device(&browser).unwrap();
        let (p256dh, auth) = push_material();
        store
            .register_push_subscription(
                token,
                "https://push.example/send/tool-lane",
                &p256dh,
                &auth,
                None,
                20,
            )
            .unwrap();
        let envelope = tool_envelope(&browser.fingerprint, "tool-push", 20);
        let raw = serde_json::to_vec(&envelope).unwrap();
        store.ingest_tool_request(&raw, &envelope, 20).unwrap();

        let item = store.claim_push(20, 30).unwrap().unwrap();
        assert_eq!(item.request_kind, "tool");
        assert_eq!(item.request_id, "tool-push");
        let payload: serde_json::Value = serde_json::from_slice(&item.payload).unwrap();
        assert_eq!(payload["lane"], "tool");
        assert_eq!(payload["request_id"], "tool-push");
    }

    #[test]
    fn v1_upgrade_is_exact_and_newer_versions_are_refused() {
        let path = temporary_database();
        remove_database(&path);
        {
            let connection = Connection::open(&path).unwrap();
            connection.execute_batch(MIGRATION_V1).unwrap();
        }
        let store = Store::open(&path).unwrap();
        store.ready().unwrap();
        let version: i64 = store
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        drop(store);
        let snapshot = restore_snapshot_path(&path, 1);
        assert!(snapshot.exists(), "{}", snapshot.display());
        verify_restore_snapshot(&snapshot, 1).unwrap();
        let _ = std::fs::remove_file(&snapshot);
        {
            let connection = Connection::open(&path).unwrap();
            connection.pragma_update(None, "user_version", 99).unwrap();
        }
        assert!(Store::open(&path).is_err());
        remove_database(&path);
    }

    #[test]
    fn push_registration_is_owned_and_redelivery_is_deduplicated() {
        let store = Store::memory().unwrap();
        let token = b"push-token";
        let browser = device(token);
        store.put_device(&browser).unwrap();
        let (p256dh, auth) = push_material();
        let id = store
            .register_push_subscription(
                token,
                "https://push.example.test/send/1",
                &p256dh,
                &auth,
                None,
                20,
            )
            .unwrap();
        assert_eq!(store.push_status(token).unwrap().count, 1);
        assert_eq!(
            store
                .register_push_subscription(
                    token,
                    "https://push.example.test/send/1",
                    &p256dh,
                    &auth,
                    None,
                    20,
                )
                .unwrap(),
            id
        );
        let envelope = envelope(&browser.fingerprint);
        let raw = serde_json::to_vec(&envelope).unwrap();
        store.ingest_request(&raw, &envelope, 20).unwrap();
        store.ingest_request(&raw, &envelope, 20).unwrap();
        let item = store.claim_push(20, PUSH_LEASE_SECS).unwrap().unwrap();
        assert_eq!(item.endpoint_id, endpoint_for(&store, &id));
        let payload: serde_json::Value = serde_json::from_slice(&item.payload).unwrap();
        assert_eq!(
            payload,
            serde_json::json!({"version":1,"lane":"request","request_id":"request-1"})
        );
        assert!(store.claim_push(20, PUSH_LEASE_SECS).unwrap().is_none());
        assert!(
            store
                .mark_push_sent(item.id, &item.claim_token, 20)
                .unwrap()
        );
        let id2 = store
            .register_push_subscription(
                token,
                "https://push.example.test/send/2",
                &p256dh,
                &auth,
                None,
                20,
            )
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO push_outbox(request_kind, request_id, endpoint_id, payload, created_at, available_at)
                 VALUES ('request', ?1, (SELECT endpoint_id FROM push_subscriptions WHERE id=?2), ?3, ?4, ?4)",
                params!["request-1", id2, serde_json::to_vec(&payload).unwrap(), 20],
            )
            .unwrap();
        let item2 = store.claim_push(20, PUSH_LEASE_SECS).unwrap().unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE push_outbox SET attempts=?2, claimed_until=?1 WHERE id=?3",
                params![20, PUSH_MAX_ATTEMPTS, item2.id],
            )
            .unwrap();
        assert!(store.claim_push(20, PUSH_LEASE_SECS).unwrap().is_none());
        assert!(
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT abandoned_at IS NOT NULL FROM push_outbox WHERE id=?1",
                    [item2.id],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap()
        );
        assert!(
            !store
                .mark_push_sent(item2.id, &item2.claim_token, 20)
                .unwrap()
        );
        assert!(store.push_status(b"wrong-token").is_err());
    }

    #[test]
    fn push_endpoint_policy_rejects_private_forms_and_key_bounds() {
        for endpoint in [
            "http://push.example.test/send",
            "https://user:pass@push.example.test/send",
            "https://push.example.test/send#fragment",
            "https://127.0.0.1/send",
            "https://[::1]/send",
        ] {
            assert!(validate_push_endpoint(endpoint).is_err(), "{endpoint}");
        }
        let store = Store::memory().unwrap();
        let token = b"push-key-token";
        store.put_device(&device(token)).unwrap();
        let (p256dh, auth) = push_material();
        for malformed in [vec![], p256dh[..64].to_vec(), vec![4; PUSH_P256DH_BYTES]] {
            assert!(
                store
                    .register_push_subscription(
                        token,
                        "https://push.example.test/send",
                        &malformed,
                        &auth,
                        None,
                        20,
                    )
                    .is_err()
            );
        }
        for length in [0, PUSH_AUTH_BYTES - 1, PUSH_AUTH_BYTES + 1] {
            assert!(
                store
                    .register_push_subscription(
                        token,
                        "https://push.example.test/send",
                        &p256dh,
                        &vec![9; length],
                        None,
                        20,
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn push_endpoint_ownership_allows_inactive_reassignment_and_revoke_cleanup() {
        let store = Store::memory().unwrap();
        let first_token = b"first-push-owner";
        let second_token = b"second-push-owner";
        let first = device(first_token);
        let second = alternate_device(second_token);
        store.put_device(&first).unwrap();
        store.put_device(&second).unwrap();
        let (p256dh, auth) = push_material();
        let endpoint = "https://push.example.test/owned";
        let id = store
            .register_push_subscription(first_token, endpoint, &p256dh, &auth, None, 20)
            .unwrap();
        assert!(
            store
                .register_push_subscription(second_token, endpoint, &p256dh, &auth, None, 20)
                .is_err()
        );
        assert!(store.set_device_active(&first.fingerprint, false).unwrap());
        let second_id = store
            .register_push_subscription(second_token, endpoint, &p256dh, &auth, None, 20)
            .unwrap();
        assert_ne!(second_id, id);
        let envelope = envelope(&second.fingerprint);
        store
            .ingest_request(&serde_json::to_vec(&envelope).unwrap(), &envelope, 20)
            .unwrap();
        let owner = [9_u8; 32];
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO device_owners VALUES (?1,?2)",
                params![second.fingerprint, owner.as_slice()],
            )
            .unwrap();
        assert!(
            !store
                .revoke_device(&second.fingerprint, Some(&[8; 32]))
                .unwrap()
        );
        assert!(store.push_status(second_token).unwrap().registered);
        assert!(
            store
                .revoke_device(&second.fingerprint, Some(&owner))
                .unwrap()
        );
        assert!(store.push_status(second_token).is_err());
        assert!(store.claim_push(20, PUSH_LEASE_SECS).unwrap().is_none());
        let disabled: bool = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT disabled_at IS NOT NULL FROM push_subscriptions WHERE id=?1",
                [second_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(disabled);
    }

    #[test]
    fn auth_fanout_payload_is_minimal_and_lane_specific() {
        let store = Store::memory().unwrap();
        let token = b"auth-push-token";
        let browser = device(token);
        store.put_device(&browser).unwrap();
        let (p256dh, auth) = push_material();
        store
            .register_push_subscription(
                token,
                "https://push.example.test/auth",
                &p256dh,
                &auth,
                None,
                20,
            )
            .unwrap();
        let envelope = auth_envelope(&browser.fingerprint, "auth-push", 20);
        store
            .ingest_auth_request(&serde_json::to_vec(&envelope).unwrap(), &envelope, 20)
            .unwrap();
        let item = store.claim_push(20, PUSH_LEASE_SECS).unwrap().unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&item.payload).unwrap();
        assert_eq!(
            payload,
            serde_json::json!({"version":1,"lane":"auth","request_id":"auth-push"})
        );
    }

    /// A database written by a server that predates the authentication lane
    /// gains the new lane and push tables on the next open, keeps every
    /// command-lane row it already held, and advances to schema version 2.
    /// Opening it twice more changes nothing: the migration is idempotent.
    #[test]
    fn an_existing_database_gains_the_authentication_tables_in_place() {
        let path = temporary_database();
        remove_database(&path);
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(COMMAND_ONLY_SCHEMA_V1).unwrap();
            let names: Vec<String> = old
                .prepare("SELECT name FROM sqlite_master WHERE type='table'")
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(!names.iter().any(|name| name.starts_with("auth_")));
        }
        // The shared `envelope` helper is issued at 20 and expires at 110,
        // so the clock here sits inside its window as the other tests' does.
        let now = 30;
        // A command-lane row written against the old schema.
        {
            let store = Store::open(&path).unwrap();
            let device = device(b"token-before-the-auth-lane-000000");
            store.put_device(&device).unwrap();
            let envelope = envelope(&device.fingerprint);
            store
                .ingest_request(&serde_json::to_vec(&envelope).unwrap(), &envelope, now)
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        store.ready().unwrap();
        let names = table_names(&store);
        assert!(names.iter().any(|name| name == "auth_requests"));
        assert!(names.iter().any(|name| name == "auth_sealed_bodies"));
        // The pre-existing row survived the migration untouched.
        assert_eq!(
            store.request_lifecycle("request-1", now).unwrap(),
            Some(RequestLifecycle::Pending)
        );
        // And the new lane works on the upgraded database.
        let device = store
            .active_device(&device(b"token-before-the-auth-lane-000000").fingerprint)
            .unwrap()
            .unwrap();
        let auth = auth_envelope(&device.fingerprint, "auth-upgraded", now);
        assert_eq!(
            store
                .ingest_auth_request(&serde_json::to_vec(&auth).unwrap(), &auth, now)
                .unwrap(),
            InsertResult::Inserted
        );
        drop(store);
        // Re-opening applies the same batch again and changes nothing.
        let reopened = Store::open(&path).unwrap();
        reopened.ready().unwrap();
        assert_eq!(table_names(&reopened), names);
        assert_eq!(
            reopened.request_lifecycle("request-1", now).unwrap(),
            Some(RequestLifecycle::Pending)
        );
        assert_eq!(
            reopened
                .auth_request_lifecycle("auth-upgraded", now)
                .unwrap(),
            Some(RequestLifecycle::Pending)
        );
        drop(reopened);
        remove_database(&path);
    }

    #[test]
    fn request_redelivery_and_token_isolation() {
        let store = Store::memory().unwrap();
        let first = device(b"first");
        store.put_device(&first).unwrap();
        let envelope = envelope(&first.fingerprint);
        let raw = serde_json::to_vec(&envelope).unwrap();
        assert_eq!(
            store.ingest_request(&raw, &envelope, 20).unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store.ingest_request(&raw, &envelope, 20).unwrap(),
            InsertResult::Identical
        );
        assert!(
            store
                .sealed_request_for_token("request-1", b"wrong", 20)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .sealed_request_for_token("request-1", b"first", 20)
                .unwrap()
                .is_some()
        );

        let mut conflicting = envelope.clone();
        conflicting.user = "somebody-else".into();
        let conflicting_raw = serde_json::to_vec(&conflicting).unwrap();
        assert_eq!(
            store
                .ingest_request(&conflicting_raw, &conflicting, 20)
                .unwrap(),
            InsertResult::Conflict
        );
    }

    #[test]
    fn delivery_receipt_is_durable_only_for_an_active_browser_recipient() {
        let store = Store::memory().unwrap();
        let browser = device(b"delivery-token");
        store.put_device(&browser).unwrap();
        let browser_envelope = envelope(&browser.fingerprint);
        let raw = serde_json::to_vec(&browser_envelope).unwrap();
        assert_eq!(
            store.ingest_request(&raw, &browser_envelope, 20).unwrap(),
            InsertResult::Inserted
        );
        let pending = store.pending_verdicts(10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].subject, "oshioki.delivery.request-1");
        let receipt: DeliveryV1 = serde_json::from_slice(&pending[0].payload).unwrap();
        receipt.validate("request-1").unwrap();
        let mut invalid_receipt = receipt.clone();
        invalid_receipt.request_id = "request-2".into();
        assert!(invalid_receipt.validate("request-1").is_err());

        let mut inactive = browser.clone();
        inactive.active = false;
        store.put_device(&inactive).unwrap();
        let mut second = envelope(&inactive.fingerprint);
        second.request_id = "request-2".into();
        let second_raw = serde_json::to_vec(&second).unwrap();
        store.ingest_request(&second_raw, &second, 20).unwrap();
        assert!(
            store
                .pending_verdicts(10)
                .unwrap()
                .iter()
                .all(|item| item.subject != "oshioki.delivery.request-2")
        );

        let (_, native) = native_pair("native-receipt", 9, b"native-token", "native");
        store.put_device(&native).unwrap();
        let mut native_request = envelope(&native.fingerprint);
        native_request.request_id = "request-native".into();
        let native_raw = serde_json::to_vec(&native_request).unwrap();
        store
            .ingest_request(&native_raw, &native_request, 20)
            .unwrap();
        assert!(
            store
                .pending_verdicts(10)
                .unwrap()
                .iter()
                .all(|item| item.subject != "oshioki.delivery.request-native")
        );

        let legacy_json = serde_json::to_value(&browser).unwrap();
        let mut legacy_object = legacy_json.as_object().unwrap().clone();
        legacy_object.remove("kind");
        let legacy_json = serde_json::to_string(&legacy_object).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE devices SET active=1, public_record_json=?1 WHERE fingerprint=?2",
                rusqlite::params![legacy_json, browser.fingerprint.clone()],
            )
            .unwrap();
        let mut legacy_request = envelope(&browser.fingerprint);
        legacy_request.request_id = "request-legacy".into();
        let legacy_raw = serde_json::to_vec(&legacy_request).unwrap();
        store
            .ingest_request(&legacy_raw, &legacy_request, 20)
            .unwrap();
        assert!(
            store
                .pending_verdicts(10)
                .unwrap()
                .iter()
                .any(|item| item.subject == "oshioki.delivery.request-legacy")
        );
    }

    /// #59: a NATS outage leaves the outbox holding receipts for requests
    /// that died while it was down. The lane drains in id order, so those
    /// receipts would sit in front of the one the hook is waiting on now.
    /// A database carrying the V2 schema gains the receipt deadline in
    /// place, keeps the rows it already held, and dates the receipts it
    /// queues from then on. Rows written before the upgrade have no deadline
    /// and are delivered as they always were.
    #[test]
    fn a_v2_database_gains_the_receipt_deadline_in_place() {
        let path = temporary_database();
        remove_database(&path);
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(MIGRATION_V1).unwrap();
            old.execute_batch(MIGRATION_V2).unwrap();
            old.execute(
                "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at)
                 VALUES ('delivery', 'request-before', 'oshioki.delivery.request-before', x'7b7d', 20)",
                [],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        store.ready().unwrap();
        let version: i64 = store
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        let browser = device(b"upgrade-token");
        store.put_device(&browser).unwrap();
        let envelope = envelope(&browser.fingerprint);
        store
            .ingest_request(&serde_json::to_vec(&envelope).unwrap(), &envelope, 20)
            .unwrap();
        store.expire_stale_deliveries(200).unwrap();
        let pending = store.pending_verdicts(10).unwrap();
        assert_eq!(
            pending
                .iter()
                .map(|item| item.subject.as_str())
                .collect::<Vec<_>>(),
            // The row from before the upgrade carries no deadline, so it is
            // not expired; the one queued after it is, at 110.
            vec!["oshioki.delivery.request-before"]
        );
        drop(store);
        let snapshot = restore_snapshot_path(&path, 2);
        assert!(snapshot.exists(), "{}", snapshot.display());
        verify_restore_snapshot(&snapshot, 2).unwrap();
        let old = Connection::open(&snapshot).unwrap();
        let snapshot_version: i64 = old
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(snapshot_version, 2);
        let subject: String = old
            .query_row(
                "SELECT subject FROM outbox WHERE dedupe_key='request-before'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(subject, "oshioki.delivery.request-before");
        let _ = std::fs::remove_file(&snapshot);
        remove_database(&path);
    }

    fn insert_device_on(connection: &Connection, device: &DevicePublicRecordV1) {
        let api_token_hash = oshioki_protocol::decode_base64url(&device.api_token_hash).unwrap();
        connection
            .execute(
                "INSERT INTO devices(fingerprint, credential_id, api_token_hash, public_record_json, active, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 1, unixepoch())",
                rusqlite::params![
                    device.fingerprint,
                    device.credential_id,
                    api_token_hash,
                    serde_json::to_string(device).unwrap(),
                ],
            )
            .unwrap();
    }

    fn device_fingerprints(path: &Path) -> Vec<String> {
        let connection = Connection::open(path).unwrap();
        let mut statement = connection
            .prepare("SELECT fingerprint FROM devices ORDER BY fingerprint")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    #[test]
    fn a_second_upgrade_refreshes_the_restore_snapshot() {
        let path = temporary_database();
        remove_database(&path);
        let first = device(b"first-enroll");
        let later = alternate_device(b"later-enroll");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(MIGRATION_V1).unwrap();
            old.execute_batch(MIGRATION_V2).unwrap();
            insert_device_on(&old, &first);
        }
        let snapshot = restore_snapshot_path(&path, 2);
        {
            let store = Store::open(&path).unwrap();
            store.ready().unwrap();
            drop(store);
        }
        assert_eq!(
            device_fingerprints(&snapshot),
            vec![first.fingerprint.clone()]
        );
        std::fs::copy(&snapshot, &path).unwrap();
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        {
            let old = Connection::open(&path).unwrap();
            assert_eq!(
                old.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                2
            );
            insert_device_on(&old, &later);
        }
        {
            let store = Store::open(&path).unwrap();
            store.ready().unwrap();
            assert!(store.active_device(&later.fingerprint).unwrap().is_some());
            drop(store);
        }
        let mut fingerprints = device_fingerprints(&snapshot);
        fingerprints.sort();
        let mut expected = vec![first.fingerprint.clone(), later.fingerprint.clone()];
        expected.sort();
        assert_eq!(fingerprints, expected);
        remove_database(&path);
    }

    #[test]
    fn a_restore_snapshot_with_corrupt_data_pages_is_rejected() {
        let path = temporary_database();
        remove_database(&path);
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(MIGRATION_V1).unwrap();
            old.execute_batch(MIGRATION_V2).unwrap();
            let device = device(b"corrupt-me");
            let api_token_hash =
                oshioki_protocol::decode_base64url(&device.api_token_hash).unwrap();
            old.execute(
                "INSERT INTO devices(fingerprint, credential_id, api_token_hash, public_record_json, active, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 1, unixepoch())",
                rusqlite::params![
                    device.fingerprint,
                    device.credential_id,
                    api_token_hash,
                    serde_json::to_string(&device).unwrap(),
                ],
            )
            .unwrap();
        }
        let snapshot = restore_snapshot_path(&path, 2);
        {
            let live = Connection::open(&path).unwrap();
            live.execute("VACUUM INTO ?1", [snapshot.to_str().unwrap()])
                .unwrap();
        }
        verify_restore_snapshot(&snapshot, 2).unwrap();
        let mut bytes = std::fs::read(&snapshot).unwrap();
        let offset = if bytes.len() > 8192 {
            4096
        } else {
            bytes.len() / 2
        };
        assert!(offset >= 100, "snapshot too small to corrupt a data page");
        for byte in bytes.iter_mut().skip(offset).take(64) {
            *byte ^= 0xff;
        }
        std::fs::write(&snapshot, bytes).unwrap();
        let result = verify_restore_snapshot(&snapshot, 2);
        let error = result.expect_err("corrupt snapshot must not verify");
        let detail = format!("{error:#}");
        assert!(
            detail.contains("integrity_check")
                || detail.contains("malformed")
                || detail.contains("corrupt")
                || detail.contains("disk image"),
            "{detail}"
        );
        let _ = std::fs::remove_file(&snapshot);
        remove_database(&path);
    }

    #[test]
    fn restore_snapshot_path_keeps_the_live_stem() {
        assert_eq!(
            restore_snapshot_path(Path::new("/var/lib/oshioki/state.sqlite3"), 2),
            PathBuf::from("/var/lib/oshioki/state.pre-v2.sqlite3")
        );
        assert_eq!(
            restore_snapshot_path(Path::new("state.sqlite3"), 1),
            PathBuf::from("state.pre-v1.sqlite3")
        );
    }

    #[test]
    fn expired_delivery_receipts_do_not_delay_live_ones() {
        let store = Store::memory().unwrap();
        let browser = device(b"outage-token");
        store.put_device(&browser).unwrap();
        let stale = envelope(&browser.fingerprint);
        let stale_raw = serde_json::to_vec(&stale).unwrap();
        store.ingest_request(&stale_raw, &stale, 20).unwrap();
        // A verdict for that same dead request: it is not a receipt and must
        // still be delivered whenever the transport comes back.
        let decision = DecisionV1::Deny(DenyV1 {
            version: 1,
            request_id: stale.request_id.clone(),
            device_fingerprint: browser.fingerprint.clone(),
            signature: None,
        });
        store
            .queue_decision(&stale.request_id, &browser.fingerprint, &decision, None, 30)
            .unwrap();

        let mut live = envelope(&browser.fingerprint);
        live.request_id = "request-live".into();
        live.issued_at = 200;
        live.expires_at = 260;
        let live_raw = serde_json::to_vec(&live).unwrap();
        store.ingest_request(&live_raw, &live, 200).unwrap();

        // A row of another kind carrying a deadline: only receipts expire,
        // whatever else a future lane may date its rows with.
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO outbox(kind, dedupe_key, subject, payload, created_at, expires_at)
                 VALUES ('decision', 'request-dated', 'oshioki.verdict.request-dated', x'7b7d', 20, 110)",
                [],
            )
            .unwrap();

        store.expire_stale_deliveries(200).unwrap();
        let pending = store.pending_verdicts(10).unwrap();
        assert!(
            pending
                .iter()
                .all(|item| item.subject != "oshioki.delivery.request-1"),
            "a receipt past its request deadline is not worth delivering"
        );
        assert!(
            pending
                .iter()
                .any(|item| item.subject == "oshioki.verdict.request-dated"),
            "expiry is keyed on the receipt lane, not on carrying a deadline"
        );
        assert_eq!(
            pending
                .iter()
                .map(|item| item.subject.as_str())
                .collect::<Vec<_>>(),
            // The verdict for the dead request stays: expiry is for receipts
            // only, and a verdict is delivered whenever it can be.
            vec![
                "oshioki.verdict.request-1",
                "oshioki.delivery.request-live",
                "oshioki.verdict.request-dated",
            ],
            "the live receipt must not queue behind the outage backlog"
        );
    }

    #[test]
    fn request_receiver_rejects_stale_future_skew_and_long_lived_envelopes() {
        let store = Store::memory().unwrap();
        let fingerprint = device(b"timing-token").fingerprint;
        let now = 1_000;
        let base = envelope(&fingerprint);

        let mut future = base.clone();
        future.issued_at = now + oshioki_protocol::MAX_REQUEST_ISSUANCE_SKEW_SECS + 1;
        future.expires_at = future.issued_at + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS;
        let future_raw = serde_json::to_vec(&future).unwrap();
        assert!(store.ingest_request(&future_raw, &future, now).is_err());

        let mut stale = base.clone();
        stale.issued_at = now - oshioki_protocol::MAX_REQUEST_ISSUANCE_SKEW_SECS - 1;
        stale.expires_at = now + 1;
        let stale_raw = serde_json::to_vec(&stale).unwrap();
        assert!(store.ingest_request(&stale_raw, &stale, now).is_err());

        let mut long_lived = base;
        long_lived.issued_at = now;
        long_lived.expires_at = now + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS + 1;
        let long_lived_raw = serde_json::to_vec(&long_lived).unwrap();
        assert!(
            store
                .ingest_request(&long_lived_raw, &long_lived, now)
                .is_err()
        );
    }

    #[test]
    fn cleanup_uses_server_receipt_time_not_message_expiry() {
        let store = Store::memory().unwrap();
        let device = device(b"retention-token");
        store.put_device(&device).unwrap();
        let received_at = 1_000;
        let mut request = envelope(&device.fingerprint);
        request.issued_at = received_at;
        request.expires_at = received_at + oshioki_protocol::MAX_REQUEST_LIFETIME_SECS;
        let raw = serde_json::to_vec(&request).unwrap();
        store.ingest_request(&raw, &request, received_at).unwrap();

        store
            .cleanup(received_at + SERVER_REQUEST_RETENTION_SECS + 1)
            .unwrap();
        assert_eq!(
            store
                .request_lifecycle("request-1", received_at + SERVER_REQUEST_RETENTION_SECS + 1)
                .unwrap(),
            None
        );
    }

    #[test]
    fn first_decision_wins() {
        let store = Store::memory().unwrap();
        let device = device(b"first");
        store.put_device(&device).unwrap();
        let envelope = envelope(&device.fingerprint);
        let raw = serde_json::to_vec(&envelope).unwrap();
        store.ingest_request(&raw, &envelope, 20).unwrap();
        let decision = DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: "request-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        });
        assert_eq!(
            store
                .queue_decision("request-1", &device.fingerprint, &decision, None, 20)
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store
                .queue_decision("request-1", &device.fingerprint, &decision, None, 20)
                .unwrap(),
            InsertResult::Identical
        );
    }

    /// The retained verdict copy answers hooks confirming relayed denials,
    /// including after delivery: only the request's own record matches.
    #[test]
    fn recorded_verdict_returns_the_queued_decision() {
        let store = Store::memory().unwrap();
        let device = device(b"recorded-token");
        store.put_device(&device).unwrap();
        let envelope = envelope(&device.fingerprint);
        let raw = serde_json::to_vec(&envelope).unwrap();
        store.ingest_request(&raw, &envelope, 20).unwrap();
        let decision = DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: "request-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        });
        store
            .queue_decision("request-1", &device.fingerprint, &decision, None, 20)
            .unwrap();
        assert_eq!(
            store.recorded_verdict("request-1").unwrap(),
            Some(serde_json::to_vec(&decision).unwrap())
        );
        assert_eq!(store.recorded_verdict("request-9").unwrap(), None);
        let pending = store.pending_verdicts(10).unwrap();
        let verdict = pending
            .iter()
            .find(|item| item.subject == "oshioki.verdict.request-1")
            .unwrap();
        store.mark_outbox_sent(verdict.id).unwrap();
        assert_eq!(
            store.recorded_verdict("request-1").unwrap(),
            Some(serde_json::to_vec(&decision).unwrap())
        );
    }

    /// Verdicts and notifications drain through separate lanes: a stuck
    /// notification row is invisible to the verdict reader and vice versa,
    /// so a dead ntfy endpoint cannot head-of-line-block an approval.
    #[test]
    fn verdict_and_notification_lanes_are_separate() {
        let store = Store::memory().unwrap();
        let device = device(b"first");
        store.put_device(&device).unwrap();
        let envelope = envelope(&device.fingerprint);
        let raw = serde_json::to_vec(&envelope).unwrap();
        store.ingest_request(&raw, &envelope, 20).unwrap();
        let decision = DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: "request-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        });
        store
            .queue_decision("request-1", &device.fingerprint, &decision, None, 20)
            .unwrap();
        store
            .queue_notification("request-1", "https://ntfy.example/x", b"{}")
            .unwrap();
        let verdicts = store.pending_verdicts(10).unwrap();
        assert_eq!(verdicts.len(), 2);
        assert_eq!(
            verdicts
                .iter()
                .map(|item| item.subject.as_str())
                .collect::<Vec<_>>(),
            ["oshioki.delivery.request-1", "oshioki.verdict.request-1"]
        );
        let notifications = store.pending_notifications(10).unwrap();
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0].subject, "https://ntfy.example/x");
        let decision = verdicts
            .iter()
            .find(|item| item.subject == "oshioki.verdict.request-1")
            .unwrap();
        store.mark_outbox_sent(decision.id).unwrap();
        assert_eq!(store.pending_verdicts(10).unwrap().len(), 1);
        assert_eq!(store.pending_notifications(10).unwrap().len(), 1);
    }

    #[test]
    fn restart_replays_unsent_outbox_until_marked() {
        let path = temporary_database();
        let device = device(b"restart-token");
        let decision = DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: "request-1".into(),
            device_fingerprint: device.fingerprint.clone(),
            signature: None,
        });

        {
            let store = Store::open(&path).unwrap();
            store.put_device(&device).unwrap();
            let envelope = envelope(&device.fingerprint);
            let raw = serde_json::to_vec(&envelope).unwrap();
            store.ingest_request(&raw, &envelope, 20).unwrap();
            store
                .queue_decision("request-1", &device.fingerprint, &decision, None, 20)
                .unwrap();
            assert_eq!(store.pending_verdicts(10).unwrap().len(), 2);
        }

        {
            let store = Store::open(&path).unwrap();
            store.ready().unwrap();
            assert_eq!(
                store.request_lifecycle("request-1", 20).unwrap(),
                Some(RequestLifecycle::Gone)
            );
            assert!(
                store
                    .sealed_request_for_token("request-1", b"restart-token", 20)
                    .unwrap()
                    .is_none()
            );
            let pending = store.pending_verdicts(10).unwrap();
            assert_eq!(pending.len(), 2);
            assert_eq!(pending[0].subject, "oshioki.delivery.request-1");
            assert_eq!(pending[1].subject, "oshioki.verdict.request-1");
            for item in pending {
                store.mark_outbox_sent(item.id).unwrap();
            }
            assert!(store.pending_verdicts(10).unwrap().is_empty());

            let connection = store.lock().unwrap();
            let foreign_keys: i64 = connection
                .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
                .unwrap();
            let journal_mode: String = connection
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            assert_eq!(foreign_keys, 1);
            assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
        }

        remove_database(&path);
    }

    /// One native device with caller-chosen keys and API token: varying the
    /// token while the keys stay put builds exactly the replay shape that
    /// must not rewrite the stored record.
    fn native_pair(
        enrollment_id: &str,
        key_byte: u8,
        token: &[u8],
        label: &str,
    ) -> (EnrollmentSubmissionV1, DevicePublicRecordV1) {
        let signing = SigningKey::from_slice(&[key_byte; 32]).unwrap();
        let public = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        assert_eq!(public.len(), 65);
        let box_key = vec![key_byte ^ 0xa5; 32];
        let token_hash = Sha256::digest(token).to_vec();
        let credential_id = native_credential_id(&public);
        let fingerprint = oshioki_protocol::device_fingerprint(&credential_id, &public, &box_key);
        let submission = NativeEnrollmentSubmissionV1 {
            version: VERSION_V1,
            enrollment_id: enrollment_id.into(),
            credential_public_key: encode_base64url(&public),
            box_public_key: encode_base64url(&box_key),
            api_token_hash: encode_base64url(&token_hash),
            label: label.into(),
            proof_signature: encode_base64url(&[8; 32]),
            transcript_hmac: encode_base64url(&[0; 32]),
        };
        let device = DevicePublicRecordV1 {
            version: VERSION_V1,
            kind: DeviceKindV1::SecureEnclave,
            fingerprint,
            credential_id: encode_base64url(&credential_id),
            credential_public_key: encode_base64url(&public),
            box_public_key: encode_base64url(&box_key),
            label: label.into(),
            api_token_hash: encode_base64url(&token_hash),
            sign_count: 0,
            active: true,
        };
        device.validate().unwrap();
        (EnrollmentSubmissionV1::SecureEnclave(submission), device)
    }

    const TEST_RP_ID: &str = "sudo.test";

    fn pending_enrollment(store: &Store, id: &str, expires_at: i64) {
        pending_with_owner(store, id, expires_at, None);
    }

    fn pending_with_owner(store: &Store, id: &str, expires_at: i64, owner: Option<&[u8]>) {
        pending_with_policy(store, id, expires_at, owner, None);
    }

    fn pending_with_policy(
        store: &Store,
        id: &str,
        expires_at: i64,
        owner: Option<&[u8]>,
        activation_secret_hash: Option<&str>,
    ) {
        let secret_hash = Sha256::digest(b"enrollment-secret").to_vec();
        assert_eq!(
            store
                .create_enrollment(
                    id,
                    &secret_hash,
                    expires_at,
                    &format!("oshioki.enrollment.submission.{id}"),
                    owner,
                    activation_secret_hash,
                )
                .unwrap(),
            InsertResult::Inserted
        );
    }

    fn submit(store: &Store, id: &str, submission: &EnrollmentSubmissionV1, now: i64) {
        assert_eq!(
            store.submit_enrollment(id, submission, now).unwrap(),
            InsertResult::Inserted
        );
    }

    #[test]
    fn only_original_owner_can_withdraw_or_restore_a_shared_record() {
        let path = temporary_database();
        // Begin with a database opened by the previous release.
        let db = Connection::open(&path).unwrap();
        for migration in [MIGRATION_V1, MIGRATION_V2, MIGRATION_V3, MIGRATION_V4] {
            db.execute_batch(migration).unwrap();
        }
        migrate_v5(&db).unwrap();
        drop(db);
        let store = Store::open(&path).unwrap();
        let owner = [1; 32];
        let other = [2; 32];
        let (_, device) = native_pair("first", 9, b"token", "laptop");
        let activate = |id, label, hash: Option<&[u8]>| {
            pending_with_owner(&store, id, 300, hash);
            let (submission, candidate) = native_pair(id, 9, b"token", label);
            submit(&store, id, &submission, 100);
            store.activate_enrollment(id, &candidate, TEST_RP_ID, None, 100)
        };
        activate("first", "laptop", Some(&owner)).unwrap();
        assert_eq!(
            store
                .create_enrollment(
                    "first",
                    &Sha256::digest(b"enrollment-secret"),
                    300,
                    "oshioki.enrollment.submission.first",
                    Some(&other),
                    None,
                )
                .unwrap(),
            InsertResult::Conflict
        );
        activate("share", "laptop", Some(&other)).unwrap();
        assert!(activate("rename", "other", Some(&other)).is_err());
        let fp = &device.fingerprint;
        assert!(!store.revoke_device(fp, Some(&other)).unwrap());
        assert!(!store.revoke_device(fp, None).unwrap());
        assert_eq!(store.active_device(fp).unwrap().as_ref(), Some(&device));
        assert!(store.revoke_device(fp, Some(&owner)).unwrap());
        assert!(activate("copy", "laptop", Some(&other)).is_err());
        assert!(activate("legacy", "laptop", None).is_err());
        assert!(store.active_device(fp).unwrap().is_none());
        activate("restore", "laptop", Some(&owner)).unwrap();
        drop(store);

        // The upgraded database reaches SCHEMA_VERSION while preserving device lookups,
        // and the pre-v5 restore snapshot retains the v5 schema for rollback.
        let old = Connection::open(&path).unwrap();
        assert_eq!(
            old.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
        let json: String = old
            .query_row(
                "SELECT public_record_json FROM devices WHERE fingerprint=?1 AND active=1",
                [fp],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_str::<DevicePublicRecordV1>(&json).unwrap(),
            device
        );
        drop(old);
        remove_database(&path);
    }

    #[test]
    fn legacy_device_can_only_be_acknowledged_unchanged_while_active() {
        let store = Store::memory().unwrap();
        let (_, device) = native_pair("first", 9, b"token", "laptop");
        store.put_device(&device).unwrap();
        for (id, label, active, allowed) in [
            ("same", "laptop", true, true),
            ("rename", "other", true, false),
            ("restore", "laptop", false, false),
        ] {
            if !active {
                store.set_device_active(&device.fingerprint, false).unwrap();
            }
            let (submission, candidate) = native_pair(id, 9, b"token", label);
            pending_with_owner(&store, id, 300, Some(&[3; 32]));
            submit(&store, id, &submission, 100);
            assert_eq!(
                store
                    .activate_enrollment(id, &candidate, TEST_RP_ID, None, 100)
                    .is_ok(),
                allowed,
                "{id}"
            );
            assert_eq!(
                store.active_device(&device.fingerprint).unwrap(),
                active.then(|| device.clone())
            );
        }
    }

    #[test]
    fn first_live_submission_reserves_credential_until_expiry() {
        let store = Store::memory().unwrap();
        pending_with_owner(&store, "later", 300, Some(&[1; 32]));
        pending_with_owner(&store, "first", 150, Some(&[2; 32]));
        for id in ["first", "later"] {
            let (submission, _) = native_pair(id, 9, id.as_bytes(), "laptop");
            submit(&store, id, &submission, 100);
        }
        let (_, device) = native_pair("later", 9, b"later", "laptop");
        assert!(
            store
                .activate_enrollment("later", &device, TEST_RP_ID, None, 100)
                .is_err()
        );
        assert!(store.active_device(&device.fingerprint).unwrap().is_none());
        store
            .activate_enrollment("later", &device, TEST_RP_ID, None, 150)
            .unwrap();
    }

    pub(crate) fn browser_submission(
        id: &str,
        device: &DevicePublicRecordV1,
    ) -> EnrollmentSubmissionV1 {
        browser_submission_with_counts(id, device, TEST_RP_ID, device.sign_count, device.sign_count)
    }

    fn browser_submission_with_counts(
        id: &str,
        device: &DevicePublicRecordV1,
        rp_id: &str,
        registration_count: u32,
        proof_count: u32,
    ) -> EnrollmentSubmissionV1 {
        let credential_id = oshioki_protocol::decode_base64url(&device.credential_id).unwrap();
        let cose_bytes = if device.kind == DeviceKindV1::Webauthn {
            oshioki_protocol::decode_base64url(&device.credential_public_key).unwrap()
        } else {
            let fallback = self::device(b"fallback");
            oshioki_protocol::decode_base64url(&fallback.credential_public_key).unwrap()
        };
        let mut registration_auth = Sha256::digest(rp_id.as_bytes()).to_vec();
        registration_auth.push(0x45);
        registration_auth.extend_from_slice(&registration_count.to_be_bytes());
        registration_auth.extend_from_slice(&[0; 16]);
        registration_auth
            .extend_from_slice(&u16::try_from(credential_id.len()).unwrap().to_be_bytes());
        registration_auth.extend_from_slice(&credential_id);
        registration_auth.extend_from_slice(&cose_bytes);
        let attestation = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("fmt".into()),
                ciborium::Value::Text("none".into()),
            ),
            (
                ciborium::Value::Text("authData".into()),
                ciborium::Value::Bytes(registration_auth),
            ),
            (
                ciborium::Value::Text("attStmt".into()),
                ciborium::Value::Map(Vec::new()),
            ),
        ]);
        let mut attestation_bytes = Vec::new();
        ciborium::ser::into_writer(&attestation, &mut attestation_bytes).unwrap();

        let mut proof_auth = Sha256::digest(rp_id.as_bytes()).to_vec();
        proof_auth.push(0x05);
        proof_auth.extend_from_slice(&proof_count.to_be_bytes());
        let proof_challenge = Sha256::digest(format!("enroll-proof:{id}").as_bytes());
        let proof_client_data = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{rp_id}","crossOrigin":false}}"#,
            encode_base64url(&proof_challenge),
        )
        .into_bytes();
        let signing = SigningKey::from_slice(&[2; 32]).unwrap();
        let mut proof_message = proof_auth.clone();
        proof_message.extend_from_slice(&Sha256::digest(&proof_client_data));
        let proof_sig: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&signing, &proof_message);

        EnrollmentSubmissionV1::Webauthn(WebauthnEnrollmentSubmissionV1 {
            version: VERSION_V1,
            enrollment_id: id.into(),
            registration_client_data_json: encode_base64url(b"{}"),
            attestation_object: encode_base64url(&attestation_bytes),
            proof_authenticator_data: encode_base64url(&proof_auth),
            proof_client_data_json: encode_base64url(&proof_client_data),
            proof_signature: encode_base64url(proof_sig.to_der().as_bytes()),
            credential_id: device.credential_id.clone(),
            box_public_key: device.box_public_key.clone(),
            api_token_hash: device.api_token_hash.clone(),
            label: device.label.clone(),
            transcript_hmac: encode_base64url(&[0; 32]),
        })
    }

    #[test]
    fn pending_token_is_reserved_across_different_credentials() {
        let store = Store::memory().unwrap();
        let (first, original) = native_pair("first", 9, b"token", "laptop");
        let browser = device(b"token");
        assert_ne!(original.credential_id, browser.credential_id);
        pending_with_owner(&store, "first", 150, Some(&[1; 32]));
        submit(&store, "first", &first, 100);
        pending_with_owner(&store, "other", 300, Some(&[2; 32]));
        submit(&store, "other", &browser_submission("other", &browser), 100);
        assert!(
            store
                .activate_enrollment("other", &browser, TEST_RP_ID, None, 100)
                .is_err()
        );
        store
            .activate_enrollment("first", &original, TEST_RP_ID, None, 100)
            .unwrap();
    }

    #[test]
    fn only_a_matching_owner_can_retry_immediately() {
        for owner in [None, Some([7_u8; 32])] {
            let store = Store::memory().unwrap();
            let browser = device(b"token");
            for id in ["interrupted", "retry"] {
                pending_with_owner(&store, id, 150, owner.as_ref().map(<[u8; 32]>::as_slice));
                submit(&store, id, &browser_submission(id, &browser), 100);
            }
            assert_eq!(
                store
                    .activate_enrollment("retry", &browser, TEST_RP_ID, None, 101)
                    .is_ok(),
                owner.is_some()
            );
        }
    }

    /// The bound device activates: the row is inserted and the enrollment
    /// flips to active pointing at it.
    #[test]
    fn activation_inserts_the_submitted_device() {
        let store = Store::memory().unwrap();
        let (submission, device) = native_pair("enroll-1", 9, b"token-one", "laptop");
        pending_enrollment(&store, "enroll-1", 300);
        submit(&store, "enroll-1", &submission, 100);
        store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 100)
            .unwrap();
        assert_eq!(
            store.active_device(&device.fingerprint).unwrap(),
            Some(device.clone())
        );
        let view = store.enrollment_status("enroll-1", 100).unwrap().unwrap();
        assert_eq!(view.status, EnrollmentStatusV1::Active);
        assert_eq!(
            view.fingerprint.as_deref(),
            Some(device.fingerprint.as_str())
        );
    }

    /// A replay after success is rejected and leaves the device row exactly
    /// as the first activation wrote it.
    #[test]
    fn activation_replay_changes_nothing() {
        let store = Store::memory().unwrap();
        let (submission, device) = native_pair("enroll-1", 9, b"token-one", "laptop");
        pending_enrollment(&store, "enroll-1", 300);
        submit(&store, "enroll-1", &submission, 100);
        store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 100)
            .unwrap();
        let stored_before = store.active_device(&device.fingerprint).unwrap();
        let error = store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 100)
            .unwrap_err();
        assert!(error.to_string().contains("not pending"), "{error:?}");
        assert_eq!(
            store.active_device(&device.fingerprint).unwrap(),
            stored_before
        );
        let view = store.enrollment_status("enroll-1", 100).unwrap().unwrap();
        assert_eq!(view.status, EnrollmentStatusV1::Active);
    }

    /// An enrollment that expired before the activation arrived stays dead,
    /// and no device row is created for it.
    #[test]
    fn activation_rejects_an_expired_enrollment() {
        let store = Store::memory().unwrap();
        let (submission, device) = native_pair("enroll-1", 9, b"token-one", "laptop");
        pending_enrollment(&store, "enroll-1", 150);
        submit(&store, "enroll-1", &submission, 100);
        let error = store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 150)
            .unwrap_err();
        assert!(error.to_string().contains("expired"), "{error:?}");
        assert!(store.active_device(&device.fingerprint).unwrap().is_none());
    }

    /// Same keys, different API token: a second enrollment's activation must
    /// not replace the enrolled record's token, which would let the replay's
    /// author authenticate as the device.
    #[test]
    fn activation_rejects_a_token_replacement() {
        let store = Store::memory().unwrap();
        let (submission_one, device_one) = native_pair("enroll-1", 9, b"token-one", "laptop");
        pending_enrollment(&store, "enroll-1", 300);
        submit(&store, "enroll-1", &submission_one, 100);
        store
            .activate_enrollment("enroll-1", &device_one, TEST_RP_ID, None, 100)
            .unwrap();
        let (submission_two, device_two) = native_pair("enroll-2", 9, b"token-two", "laptop");
        pending_enrollment(&store, "enroll-2", 300);
        submit(&store, "enroll-2", &submission_two, 100);
        let error = store
            .activate_enrollment("enroll-2", &device_two, TEST_RP_ID, None, 100)
            .unwrap_err();
        assert!(error.to_string().contains("different record"), "{error:?}");
        assert_eq!(
            store.active_device(&device_one.fingerprint).unwrap(),
            Some(device_one.clone())
        );
        let view = store.enrollment_status("enroll-2", 100).unwrap().unwrap();
        assert_eq!(view.status, EnrollmentStatusV1::Pending);
    }

    /// An activation for another device than the submitted one is refused,
    /// even while its enrollment is pending and unexpired.
    #[test]
    fn activation_rejects_an_unbound_device() {
        let store = Store::memory().unwrap();
        let (submission, _) = native_pair("enroll-1", 9, b"token-one", "laptop");
        let (_, stranger) = native_pair("enroll-1", 11, b"token-two", "other");
        pending_enrollment(&store, "enroll-1", 300);
        submit(&store, "enroll-1", &submission, 100);
        let error = store
            .activate_enrollment("enroll-1", &stranger, TEST_RP_ID, None, 100)
            .unwrap_err();
        assert!(error.to_string().contains("does not match"), "{error:?}");
        assert!(
            store
                .active_device(&stranger.fingerprint)
                .unwrap()
                .is_none()
        );
    }

    /// Without a stored submission there is nothing to bind the activation
    /// to, so there is nothing to activate.
    #[test]
    fn activation_needs_a_stored_submission() {
        let store = Store::memory().unwrap();
        let (_, device) = native_pair("enroll-1", 9, b"token-one", "laptop");
        pending_enrollment(&store, "enroll-1", 300);
        let error = store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 100)
            .unwrap_err();
        assert!(error.to_string().contains("no submission"), "{error:?}");
        assert!(store.active_device(&device.fingerprint).unwrap().is_none());
    }

    /// The submission kind and the device kind travel together: a `WebAuthn`
    /// submission never binds a Secure Enclave record, even when every
    /// compared field agrees.
    /// Re-enrolling the same identity with a new label converges the served
    /// record: the enrollment activates and the hook's whole-record match
    /// sees the new label, instead of consuming the enrollment on a stale
    /// record and failing after the activation timeout.
    #[test]
    fn a_relabel_reenrollment_converges_the_served_record() {
        let store = Store::memory().unwrap();
        let (submission, device) = native_pair("enroll-1", 9, b"token-one", "laptop");
        pending_with_owner(&store, "enroll-1", 300, Some(&[1; 32]));
        submit(&store, "enroll-1", &submission, 100);
        store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 100)
            .unwrap();
        assert_eq!(
            store
                .active_device(&device.fingerprint)
                .unwrap()
                .unwrap()
                .label,
            "laptop"
        );

        let (resubmission, relabeled) = native_pair("enroll-2", 9, b"token-one", "work laptop");
        assert_eq!(relabeled.fingerprint, device.fingerprint);
        pending_with_owner(&store, "enroll-2", 300, Some(&[1; 32]));
        submit(&store, "enroll-2", &resubmission, 100);
        store
            .activate_enrollment("enroll-2", &relabeled, TEST_RP_ID, None, 100)
            .unwrap();
        assert_eq!(
            store
                .active_device(&device.fingerprint)
                .unwrap()
                .unwrap()
                .label,
            "work laptop"
        );
    }

    /// The converged record still pins the credential: the same label move
    /// with a different API token fails instead of replacing the token.
    #[test]
    fn a_relabel_with_a_new_token_still_fails() {
        let store = Store::memory().unwrap();
        let (submission, device) = native_pair("enroll-1", 9, b"token-one", "laptop");
        pending_with_owner(&store, "enroll-1", 300, Some(&[1; 32]));
        submit(&store, "enroll-1", &submission, 100);
        store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 100)
            .unwrap();

        let (resubmission, relabeled) = native_pair("enroll-2", 9, b"token-two", "work laptop");
        pending_with_owner(&store, "enroll-2", 300, Some(&[1; 32]));
        submit(&store, "enroll-2", &resubmission, 100);
        let error = store
            .activate_enrollment("enroll-2", &relabeled, TEST_RP_ID, None, 100)
            .unwrap_err();
        assert!(error.to_string().contains("different record"), "{error:?}");
        assert_eq!(
            store
                .active_device(&device.fingerprint)
                .unwrap()
                .unwrap()
                .label,
            "laptop"
        );
    }

    #[test]
    fn activation_rejects_a_kind_mismatch() {
        let store = Store::memory().unwrap();
        let (_, device) = native_pair("enroll-1", 9, b"token-one", "laptop");
        let submission = browser_submission("enroll-1", &device);
        pending_enrollment(&store, "enroll-1", 300);
        submit(&store, "enroll-1", &submission, 100);
        let error = store
            .activate_enrollment("enroll-1", &device, TEST_RP_ID, None, 100)
            .unwrap_err();
        assert!(error.to_string().contains("does not match"), "{error:?}");
        assert!(store.active_device(&device.fingerprint).unwrap().is_none());
    }

    #[test]
    fn webauthn_activation_binds_attested_cose_key_credential_id_and_sign_count() {
        let store = Store::memory().unwrap();
        let mut browser = device(b"token-att");
        browser.sign_count = 5;
        let submission = browser_submission_with_counts("enroll-att", &browser, TEST_RP_ID, 2, 5);
        pending_enrollment(&store, "enroll-att", 300);
        submit(&store, "enroll-att", &submission, 100);

        // Substituting a different COSE public key (even with recomputed fingerprint) is rejected.
        let other_signing = SigningKey::from_slice(&[99; 32]).unwrap();
        let other_point = other_signing.verifying_key().to_sec1_point(false);
        let other_cose = ciborium::Value::Map(vec![
            (
                ciborium::Value::Integer(1.into()),
                ciborium::Value::Integer(2.into()),
            ),
            (
                ciborium::Value::Integer(3.into()),
                ciborium::Value::Integer((-7).into()),
            ),
            (
                ciborium::Value::Integer((-1).into()),
                ciborium::Value::Integer(1.into()),
            ),
            (
                ciborium::Value::Integer((-2).into()),
                ciborium::Value::Bytes(other_point.x().unwrap().to_vec()),
            ),
            (
                ciborium::Value::Integer((-3).into()),
                ciborium::Value::Bytes(other_point.y().unwrap().to_vec()),
            ),
        ]);
        let mut other_cose_bytes = Vec::new();
        ciborium::ser::into_writer(&other_cose, &mut other_cose_bytes).unwrap();
        let mut swapped_key = browser.clone();
        swapped_key.credential_public_key = encode_base64url(&other_cose_bytes);
        swapped_key.fingerprint = oshioki_protocol::device_fingerprint(
            &oshioki_protocol::decode_base64url(&swapped_key.credential_id).unwrap(),
            &other_cose_bytes,
            &oshioki_protocol::decode_base64url(&swapped_key.box_public_key).unwrap(),
        );
        swapped_key.validate().unwrap();
        assert!(
            store
                .activate_enrollment("enroll-att", &swapped_key, TEST_RP_ID, None, 100)
                .is_err()
        );

        // Tampering with sign_count is rejected.
        let mut wrong_count = browser.clone();
        wrong_count.sign_count = 4;
        assert!(
            store
                .activate_enrollment("enroll-att", &wrong_count, TEST_RP_ID, None, 100)
                .is_err()
        );

        // Wrong rp_id is rejected.
        assert!(
            store
                .activate_enrollment("enroll-att", &browser, "other.test", None, 100)
                .is_err()
        );

        // Exact attested WebAuthn record succeeds.
        store
            .activate_enrollment("enroll-att", &browser, TEST_RP_ID, None, 100)
            .unwrap();
        assert_eq!(
            store.active_device(&browser.fingerprint).unwrap(),
            Some(browser)
        );
    }

    #[test]
    fn webauthn_activation_rejects_forged_proof_signature_and_bad_proof_client_data() {
        let store = Store::memory().unwrap();
        let browser = device(b"token-proof");

        // Forged proof signature (signed by a different key) is rejected.
        let EnrollmentSubmissionV1::Webauthn(mut forged_sig) =
            browser_submission("enroll-forged-sig", &browser)
        else {
            unreachable!();
        };
        let other_key = SigningKey::from_slice(&[77; 32]).unwrap();
        let mut msg =
            oshioki_protocol::decode_base64url(&forged_sig.proof_authenticator_data).unwrap();
        msg.extend_from_slice(&Sha256::digest(
            oshioki_protocol::decode_base64url(&forged_sig.proof_client_data_json).unwrap(),
        ));
        let bad_sig: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&other_key, &msg);
        forged_sig.proof_signature = encode_base64url(bad_sig.to_der().as_bytes());
        pending_enrollment(&store, "enroll-forged-sig", 300);
        submit(
            &store,
            "enroll-forged-sig",
            &EnrollmentSubmissionV1::Webauthn(forged_sig),
            100,
        );
        assert!(
            store
                .activate_enrollment("enroll-forged-sig", &browser, TEST_RP_ID, None, 100)
                .is_err()
        );
        assert!(store.active_device(&browser.fingerprint).unwrap().is_none());

        // Non-webauthn.get proof clientDataJSON is rejected even when validly signed.
        let EnrollmentSubmissionV1::Webauthn(mut wrong_type) =
            browser_submission("enroll-wrong-type", &browser)
        else {
            unreachable!();
        };
        let bad_client = format!(
            r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://{TEST_RP_ID}","crossOrigin":false}}"#,
            encode_base64url(&[3; 32]),
        )
        .into_bytes();
        let real_key = SigningKey::from_slice(&[2; 32]).unwrap();
        let mut bad_msg =
            oshioki_protocol::decode_base64url(&wrong_type.proof_authenticator_data).unwrap();
        bad_msg.extend_from_slice(&Sha256::digest(&bad_client));
        let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&real_key, &bad_msg);
        wrong_type.proof_client_data_json = encode_base64url(&bad_client);
        wrong_type.proof_signature = encode_base64url(sig.to_der().as_bytes());
        pending_enrollment(&store, "enroll-wrong-type", 300);
        submit(
            &store,
            "enroll-wrong-type",
            &EnrollmentSubmissionV1::Webauthn(wrong_type),
            100,
        );
        assert!(
            store
                .activate_enrollment("enroll-wrong-type", &browser, TEST_RP_ID, None, 100)
                .is_err()
        );
        assert!(store.active_device(&browser.fingerprint).unwrap().is_none());
    }

    #[test]
    fn activation_secret_policy_enforces_single_use_hash_and_preserves_legacy_compat() {
        let path = temporary_database();
        let store = Store::open(&path).unwrap();
        let owner = [11_u8; 32];
        let secret = oshioki_protocol::OwnerSecret([33_u8; 32]);
        let secret_hash = secret.sha256_hex();
        let wrong_hash = oshioki_protocol::OwnerSecret([44_u8; 32]).sha256_hex();

        // Pinned intent rejects missing or mismatched activation secret, and
        // resuming with a missing/different hash is a conflict.
        let (sub1, dev1) = native_pair("pinned", 15, b"tok-1", "laptop");
        pending_with_policy(&store, "pinned", 300, Some(&owner), Some(&secret_hash));
        assert_eq!(
            store
                .create_enrollment(
                    "pinned",
                    &Sha256::digest(b"enrollment-secret"),
                    300,
                    "oshioki.enrollment.submission.pinned",
                    Some(&owner),
                    None,
                )
                .unwrap(),
            InsertResult::Conflict
        );
        assert_eq!(
            store
                .create_enrollment(
                    "pinned",
                    &Sha256::digest(b"enrollment-secret"),
                    300,
                    "oshioki.enrollment.submission.pinned",
                    Some(&owner),
                    Some(&secret_hash),
                )
                .unwrap(),
            InsertResult::Identical
        );
        submit(&store, "pinned", &sub1, 100);
        assert!(
            store
                .activate_enrollment("pinned", &dev1, TEST_RP_ID, None, 100)
                .is_err()
        );
        assert!(
            store
                .activate_enrollment("pinned", &dev1, TEST_RP_ID, Some(&wrong_hash), 100)
                .is_err()
        );
        assert!(store.active_device(&dev1.fingerprint).unwrap().is_none());
        store
            .activate_enrollment("pinned", &dev1, TEST_RP_ID, Some(&secret_hash), 100)
            .unwrap();
        assert_eq!(store.active_device(&dev1.fingerprint).unwrap(), Some(dev1));

        // Legacy intent (no activation_secret_hash) accepts activation both
        // without an activation_secret (legacy hook) and with one (rolling
        // server upgrade where an older server stored the intent before an
        // updated hook activated it).
        let (sub2, dev2) = native_pair("legacy-owned", 16, b"tok-2", "laptop2");
        pending_with_policy(&store, "legacy-owned", 300, Some(&owner), None);
        submit(&store, "legacy-owned", &sub2, 100);
        store
            .activate_enrollment("legacy-owned", &dev2, TEST_RP_ID, None, 100)
            .unwrap();
        assert_eq!(store.active_device(&dev2.fingerprint).unwrap(), Some(dev2));

        let (sub3, dev3) = native_pair("rolling-upgrade", 17, b"tok-3", "laptop3");
        pending_with_policy(&store, "rolling-upgrade", 300, Some(&owner), None);
        submit(&store, "rolling-upgrade", &sub3, 100);
        store
            .activate_enrollment(
                "rolling-upgrade",
                &dev3,
                TEST_RP_ID,
                Some(&secret_hash),
                100,
            )
            .unwrap();
        assert_eq!(store.active_device(&dev3.fingerprint).unwrap(), Some(dev3));

        // Schema version stays SCHEMA_VERSION (6; additive only).
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
        drop(conn);
        drop(store);
        remove_database(&path);
    }

    #[test]
    fn seen_assertions_blocks_replays_and_is_reaped_after_24h() {
        let path = temporary_database();
        let store = Store::open(&path).unwrap();
        let mut browser = device(b"token-replay");
        browser.sign_count = 1;
        let sub = browser_submission("enroll-replay", &browser);
        let EnrollmentSubmissionV1::Webauthn(ref web_sub) = sub else {
            unreachable!();
        };
        let enroll_proof_hash = oshioki_protocol::webauthn_assertion_hash(
            &oshioki_protocol::decode_base64url(&web_sub.proof_authenticator_data).unwrap(),
            &oshioki_protocol::decode_base64url(&web_sub.proof_client_data_json).unwrap(),
        );
        pending_enrollment(&store, "enroll-replay", 2_000);
        submit(&store, "enroll-replay", &sub, 1_000);
        store
            .activate_enrollment("enroll-replay", &browser, TEST_RP_ID, None, 1_000)
            .unwrap();

        // Replaying the enrollment proof assertion on a command request is rejected.
        let cmd1 = ingest_command_for(&store, &browser, "cmd-enroll-replay");
        let err = store
            .queue_decision(
                "cmd-enroll-replay",
                &browser.fingerprint,
                &cmd1,
                Some(&VerifiedAssertionV1 {
                    sign_count: 0,
                    assertion_hash: enroll_proof_hash,
                }),
                1_000,
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AssertionRejected>(),
            Some(&AssertionRejected::Replayed)
        );
        assert_eq!(
            store.request_lifecycle("cmd-enroll-replay", 1_000).unwrap(),
            Some(RequestLifecycle::Pending)
        );

        // Zero sign_count assertion succeeds when fresh; exact replay on cmd-2 fails.
        let zero_a = VerifiedAssertionV1 {
            sign_count: 0,
            assertion_hash: "a".repeat(64),
        };
        assert_eq!(
            store
                .queue_decision(
                    "cmd-enroll-replay",
                    &browser.fingerprint,
                    &cmd1,
                    Some(&zero_a),
                    1_000,
                )
                .unwrap(),
            InsertResult::Inserted
        );
        let cmd2 = ingest_command_for(&store, &browser, "cmd-2");
        let err = store
            .queue_decision("cmd-2", &browser.fingerprint, &cmd2, Some(&zero_a), 1_000)
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AssertionRejected>(),
            Some(&AssertionRejected::Replayed)
        );
        assert_eq!(
            store.request_lifecycle("cmd-2", 1_000).unwrap(),
            Some(RequestLifecycle::Pending)
        );

        // Additive only: user_version stays SCHEMA_VERSION (6). Active zero-counter
        // passkeys retain seen_assertions past 24h; once a nonzero sign_count is
        // tracked or the device is revoked, rows older than 24h are reaped.
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
        let seen_count = || -> i64 {
            conn.query_row("SELECT COUNT(*) FROM seen_assertions", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(seen_count(), 2);
        store.cleanup(1_000 + 86_400).unwrap();
        assert_eq!(seen_count(), 2);
        // `browser` started with sign_count == 1 (nonzero), so its rows reap after 24h.
        store.cleanup(1_000 + 86_401).unwrap();
        assert_eq!(seen_count(), 0);

        drop(conn);
        drop(store);
        remove_database(&path);
    }

    fn uac_envelope(fingerprint: &str, id: &str, now: i64) -> UacEnvelopeV1 {
        UacEnvelopeV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            envelope_type: oshioki_protocol::UAC_ENVELOPE_TYPE.into(),
            request_id: id.into(),
            host: "win-host".into(),
            user: "alice".into(),
            issued_at: now - 1,
            expires_at: now + 60,
            sealed: vec![SealedDeviceBodyV1 {
                device_fingerprint: fingerprint.to_owned(),
                ephemeral_pub: encode_base64url(&[4; 32]),
                nonce: encode_base64url(&[5; 12]),
                ciphertext: encode_base64url(&[6; 32]),
            }],
        }
    }

    #[test]
    fn v5_upgrade_snapshots_and_migrates_to_v6_with_uac_support() {
        let path = temporary_database();
        remove_database(&path);
        let token = b"v5-upgrade-token";
        let browser = device(token);
        let (p256dh, auth) = push_material();
        {
            let old = Connection::open(&path).unwrap();
            old.pragma_update(None, "foreign_keys", true).unwrap();
            for migration in [MIGRATION_V1, MIGRATION_V2, MIGRATION_V3, MIGRATION_V4] {
                old.execute_batch(migration).unwrap();
            }
            migrate_v5(&old).unwrap();
            old.execute_batch(OWNERS).unwrap();
            insert_device_on(&old, &browser);
            old.execute(
                "INSERT INTO push_endpoints(id,endpoint,p256dh,auth,created_at,updated_at)
                 VALUES ('pe_keep','https://push.example/v5',?1,?2,20,20)",
                params![p256dh, auth],
            )
            .unwrap();
            old.execute(
                "INSERT INTO push_subscriptions(id,endpoint_id,device_fingerprint,created_at,updated_at)
                 VALUES ('ps_keep','pe_keep',?1,20,20)",
                params![browser.fingerprint],
            )
            .unwrap();
            let req = envelope(&browser.fingerprint);
            let req_raw = serde_json::to_vec(&req).unwrap();
            old.execute(
                "INSERT INTO requests(id,envelope_hash,envelope_json,host,user,issued_at,expires_at,state,created_at)
                 VALUES ('request-1',?1,?2,'host','alice',20,110,'pending',20)",
                params![Sha256::digest(&req_raw).to_vec(), req_raw],
            )
            .unwrap();
            old.execute(
                "INSERT INTO sealed_bodies(request_id,fingerprint,body_json) VALUES ('request-1',?1,?2)",
                params![browser.fingerprint, serde_json::to_vec(&req.sealed[0]).unwrap()],
            )
            .unwrap();
            old.execute(
                "INSERT INTO push_outbox(request_kind,request_id,endpoint_id,payload,created_at,available_at)
                 VALUES ('request','request-1','pe_keep',x'7b7d',20,20)",
                [],
            )
            .unwrap();
        }

        let store = Store::open(&path).unwrap();
        store.ready().unwrap();
        let snapshot = restore_snapshot_path(&path, 5);
        assert!(snapshot.exists(), "{}", snapshot.display());
        verify_restore_snapshot(&snapshot, 5).unwrap();
        {
            let conn = store.lock().unwrap();
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            let preserved: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM push_outbox WHERE request_kind='request' AND request_id='request-1'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(preserved, 1);
        }
        let tables = table_names(&store);
        assert!(tables.contains(&"uac_requests".to_owned()));
        assert!(tables.contains(&"uac_sealed_bodies".to_owned()));

        // New v6 store accepts UAC requests and UAC push rows.
        let uac = uac_envelope(&browser.fingerprint, "uac-after-v6", 25);
        let uac_raw = serde_json::to_vec(&uac).unwrap();
        assert_eq!(
            store.ingest_uac_request(&uac_raw, &uac, 25).unwrap(),
            InsertResult::Inserted
        );
        let first_claim = store.claim_push(25, PUSH_LEASE_SECS).unwrap().unwrap();
        assert_eq!(first_claim.request_kind, "request");
        let second_claim = store.claim_push(25, PUSH_LEASE_SECS).unwrap().unwrap();
        assert_eq!(second_claim.request_kind, "uac");
        assert_eq!(second_claim.request_id, "uac-after-v6");
        let payload: serde_json::Value = serde_json::from_slice(&second_claim.payload).unwrap();
        assert_eq!(
            payload,
            serde_json::json!({"version":1,"lane":"uac","request_id":"uac-after-v6"})
        );
        drop(store);
        remove_database(&path);
    }

    #[test]
    fn uac_lane_ingestion_dedupe_and_inbox_versioning() {
        let store = Store::memory().unwrap();
        let token = b"uac-browser-token";
        let browser = device(token);
        store.put_device(&browser).unwrap();

        let command = envelope(&browser.fingerprint);
        let auth_env = auth_envelope(&browser.fingerprint, &command.request_id, 20);
        let tool_env = tool_envelope(&browser.fingerprint, &command.request_id, 20);
        let uac_env = uac_envelope(&browser.fingerprint, &command.request_id, 20);
        store
            .ingest_request(&serde_json::to_vec(&command).unwrap(), &command, 20)
            .unwrap();
        store
            .ingest_auth_request(&serde_json::to_vec(&auth_env).unwrap(), &auth_env, 20)
            .unwrap();
        store
            .ingest_tool_request(&serde_json::to_vec(&tool_env).unwrap(), &tool_env, 20)
            .unwrap();
        let uac_raw = serde_json::to_vec(&uac_env).unwrap();
        assert_eq!(
            store.ingest_uac_request(&uac_raw, &uac_env, 20).unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store.ingest_uac_request(&uac_raw, &uac_env, 20).unwrap(),
            InsertResult::Identical
        );
        let mut conflicting = uac_env.clone();
        conflicting.host = "other-win-host".into();
        assert_eq!(
            store
                .ingest_uac_request(&serde_json::to_vec(&conflicting).unwrap(), &conflicting, 20)
                .unwrap(),
            InsertResult::Conflict
        );

        let Some(BrowserInbox::Active(legacy_items)) =
            store.browser_pending(token, 21, false).unwrap()
        else {
            panic!("expected active legacy inbox");
        };
        crate::tests::assert_http_golden(
            "browser-inbox-items-v1.json",
            &serde_json::to_value(&legacy_items).unwrap(),
        );

        let Some(BrowserInbox::Active(v2_items)) = store.browser_pending(token, 21, true).unwrap()
        else {
            panic!("expected active v2 inbox");
        };
        assert_eq!(v2_items.len(), 4);
        assert!(
            v2_items
                .iter()
                .any(|item| item.lane == "uac" && item.request_id == "request-1")
        );

        let delivery_keys: Vec<String> = {
            let conn = store.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT dedupe_key FROM outbox WHERE kind='delivery' ORDER BY dedupe_key")
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(
            delivery_keys,
            vec!["auth:request-1", "request-1", "uac:request-1"]
        );
    }

    #[test]
    fn uac_lane_decisions_hardware_gating_and_expiry_cleanup() {
        let store = Store::memory().unwrap();
        let token = b"uac-browser-token";
        let browser = device(token);
        let (_, mut software) = native_pair("sw-enroll", 7, b"software-token", "software");
        software.kind = DeviceKindV1::Software;
        store.put_device(&browser).unwrap();
        store.put_device(&software).unwrap();

        let sw_uac = uac_envelope(&software.fingerprint, "uac-sw", 20);
        store
            .ingest_uac_request(&serde_json::to_vec(&sw_uac).unwrap(), &sw_uac, 20)
            .unwrap();
        assert!(
            store
                .sealed_uac_request_for_token("uac-sw", b"software-token", 21)
                .unwrap()
                .is_none()
        );
        let sw_deny = UacDecisionV1::Deny(oshioki_protocol::UacDenyV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-sw".into(),
            device_fingerprint: software.fingerprint.clone(),
            mac: encode_base64url(&[9; 32]),
        });
        assert!(
            store
                .queue_uac_decision("uac-sw", &software.fingerprint, &sw_deny, None, 21)
                .is_err()
        );

        let uac_env = uac_envelope(&browser.fingerprint, "uac-1", 20);
        store
            .ingest_uac_request(&serde_json::to_vec(&uac_env).unwrap(), &uac_env, 20)
            .unwrap();
        assert!(
            store
                .sealed_uac_request_for_token("uac-1", token, 21)
                .unwrap()
                .is_some()
        );
        let approve = UacDecisionV1::ApproveWebauthn(oshioki_protocol::UacApproveWebauthnV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-1".into(),
            device_fingerprint: browser.fingerprint.clone(),
            credential_id: encode_base64url(&[1; 16]),
            authenticator_data: encode_base64url(&[7; 37]),
            client_data_json: encode_base64url(b"{\"type\":\"webauthn.get\"}"),
            signature: encode_base64url(&[8; 70]),
        });
        let deny = UacDecisionV1::Deny(oshioki_protocol::UacDenyV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-1".into(),
            device_fingerprint: browser.fingerprint.clone(),
            mac: encode_base64url(&[9; 32]),
        });
        let verified = VerifiedAssertionV1 {
            sign_count: 1,
            assertion_hash: "1".repeat(64),
        };
        assert_eq!(
            store
                .queue_uac_decision("uac-1", &browser.fingerprint, &approve, Some(&verified), 22)
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store
                .queue_uac_decision("uac-1", &browser.fingerprint, &approve, Some(&verified), 23)
                .unwrap(),
            InsertResult::Identical
        );
        assert_eq!(
            store
                .queue_uac_decision("uac-1", &browser.fingerprint, &deny, None, 24)
                .unwrap(),
            InsertResult::Conflict
        );
        let recorded = store.recorded_uac_verdict("uac-1").unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<UacDecisionV1>(&recorded).unwrap(),
            approve
        );
        assert_eq!(
            store.uac_request_lifecycle("uac-1", 25).unwrap(),
            Some(RequestLifecycle::Gone)
        );
    }

    #[test]
    fn uac_lane_deny_expiry_and_retention_cleanup() {
        let store = Store::memory().unwrap();
        let browser = device(b"uac-browser-token");
        store.put_device(&browser).unwrap();

        let uac_deny_req = uac_envelope(&browser.fingerprint, "uac-deny", 20);
        store
            .ingest_uac_request(
                &serde_json::to_vec(&uac_deny_req).unwrap(),
                &uac_deny_req,
                20,
            )
            .unwrap();
        let deny_two = UacDecisionV1::Deny(oshioki_protocol::UacDenyV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-deny".into(),
            device_fingerprint: browser.fingerprint.clone(),
            mac: encode_base64url(&[11; 32]),
        });
        assert_eq!(
            store
                .queue_uac_decision("uac-deny", &browser.fingerprint, &deny_two, None, 22)
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            serde_json::from_slice::<UacDecisionV1>(
                &store.recorded_uac_verdict("uac-deny").unwrap().unwrap()
            )
            .unwrap(),
            deny_two
        );

        let uac_exp = uac_envelope(&browser.fingerprint, "uac-exp", 20);
        store
            .ingest_uac_request(&serde_json::to_vec(&uac_exp).unwrap(), &uac_exp, 20)
            .unwrap();
        assert_eq!(
            store.uac_request_lifecycle("uac-exp", 80).unwrap(),
            Some(RequestLifecycle::Gone)
        );
        let exp_deny = UacDecisionV1::Deny(oshioki_protocol::UacDenyV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-exp".into(),
            device_fingerprint: browser.fingerprint.clone(),
            mac: encode_base64url(&[12; 32]),
        });
        assert!(
            store
                .queue_uac_decision("uac-exp", &browser.fingerprint, &exp_deny, None, 80)
                .is_err()
        );
        store
            .cleanup(20 + SERVER_REQUEST_RETENTION_SECS + 1)
            .unwrap();
        assert!(
            store
                .uac_request_lifecycle("uac-exp", 20)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .uac_request_lifecycle("uac-deny", 20)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pin_transport_refuses_database_with_uac_requests() {
        let store = Store::memory().unwrap();
        let browser = device(b"uac-pin-token");
        let uac = uac_envelope(&browser.fingerprint, "uac-populated", 20);
        store
            .ingest_uac_request(&serde_json::to_vec(&uac).unwrap(), &uac, 20)
            .unwrap();
        assert!(
            store
                .pin_transport(Some("https://host.example.ts.net"))
                .is_err()
        );
    }

    #[test]
    fn submit_enrollment_rejects_invalid_shape() {
        let store = Store::memory().unwrap();
        let browser = device(b"token");
        pending_enrollment(&store, "enroll-bad", 300);
        let EnrollmentSubmissionV1::Webauthn(mut submission) =
            browser_submission("enroll-bad", &browser)
        else {
            unreachable!();
        };
        submission.credential_id = encode_base64url(&vec![1; 1025]);
        assert!(
            store
                .submit_enrollment(
                    "enroll-bad",
                    &EnrollmentSubmissionV1::Webauthn(submission),
                    100
                )
                .is_err()
        );
        assert!(store.pending_verdicts(10).unwrap().is_empty());
    }

    #[test]
    fn queue_decision_enforces_max_decision_bytes() {
        let store = Store::memory().unwrap();
        let browser = device(b"token");
        store.put_device(&browser).unwrap();
        let env = envelope(&browser.fingerprint);
        let raw = serde_json::to_vec(&env).unwrap();
        store.ingest_request(&raw, &env, 20).unwrap();

        let oversized = DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: "request-1".into(),
            device_fingerprint: browser.fingerprint.clone(),
            signature: Some("a".repeat(MAX_DECISION_BYTES + 1)),
        });
        assert!(
            store
                .queue_decision("request-1", &browser.fingerprint, &oversized, None, 20)
                .is_err()
        );
        assert_eq!(
            store.request_lifecycle("request-1", 20).unwrap(),
            Some(RequestLifecycle::Pending)
        );
        assert!(store.recorded_verdict("request-1").unwrap().is_none());
    }

    #[test]
    fn abandoned_outbox_rows_are_excluded_from_drain_and_reaped_after_24h() {
        let path = temporary_database();
        let store = Store::open(&path).unwrap();
        let browser = device(b"token");
        store.put_device(&browser).unwrap();

        let env = envelope(&browser.fingerprint);
        store
            .ingest_request(&serde_json::to_vec(&env).unwrap(), &env, 20)
            .unwrap();
        let decision = DecisionV1::Deny(DenyV1 {
            version: VERSION_V1,
            request_id: "request-1".into(),
            device_fingerprint: browser.fingerprint.clone(),
            signature: None,
        });
        store
            .queue_decision("request-1", &browser.fingerprint, &decision, None, 20)
            .unwrap();

        let uac_env = uac_envelope(&browser.fingerprint, "uac-abandon-1", 20);
        store
            .ingest_uac_request(&serde_json::to_vec(&uac_env).unwrap(), &uac_env, 20)
            .unwrap();
        let uac_deny = UacDecisionV1::Deny(oshioki_protocol::UacDenyV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-abandon-1".into(),
            device_fingerprint: browser.fingerprint.clone(),
            mac: encode_base64url(&[9; 32]),
        });
        store
            .queue_uac_decision("uac-abandon-1", &browser.fingerprint, &uac_deny, None, 20)
            .unwrap();

        let pending = store.pending_verdicts(10).unwrap();
        let verdict_row = pending
            .iter()
            .find(|item| item.subject == "oshioki.verdict.request-1")
            .unwrap();
        let uac_row = pending
            .iter()
            .find(|item| item.subject == "oshioki.verdict.uac-abandon-1")
            .unwrap();
        assert!(
            store
                .abandon_outbox(verdict_row.id, 1_000, "max payload exceeded")
                .unwrap()
        );
        assert!(
            store
                .abandon_outbox(uac_row.id, 1_000, "max payload exceeded")
                .unwrap()
        );
        assert!(
            !store
                .pending_verdicts(10)
                .unwrap()
                .iter()
                .any(|item| item.id == verdict_row.id || item.id == uac_row.id)
        );
        assert!(store.recorded_verdict("request-1").unwrap().is_none());
        assert!(
            store
                .recorded_uac_verdict("uac-abandon-1")
                .unwrap()
                .is_none()
        );

        // Additive only: user_version stays SCHEMA_VERSION (6).
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
        let count_row = || -> (i64, i64) {
            (
                conn.query_row(
                    "SELECT COUNT(*) FROM outbox WHERE id IN (?1, ?2)",
                    params![verdict_row.id, uac_row.id],
                    |r| r.get(0),
                )
                .unwrap(),
                conn.query_row(
                    "SELECT COUNT(*) FROM outbox_abandoned WHERE id IN (?1, ?2)",
                    params![verdict_row.id, uac_row.id],
                    |r| r.get(0),
                )
                .unwrap(),
            )
        };
        assert_eq!(count_row(), (2, 2));

        // Kept until 24h after abandonment, then deleted with FK cascade.
        store.cleanup(1_000 + 86_400).unwrap();
        assert_eq!(count_row(), (2, 2));
        store.cleanup(1_000 + 86_401).unwrap();
        assert_eq!(count_row(), (0, 0));

        drop(conn);
        drop(store);
        remove_database(&path);
    }

    fn ingest_command_for(store: &Store, browser: &DevicePublicRecordV1, id: &str) -> DecisionV1 {
        let mut env = envelope(&browser.fingerprint);
        env.request_id = id.into();
        env.issued_at = 1_000;
        env.expires_at = 1_090;
        store
            .ingest_request(&serde_json::to_vec(&env).unwrap(), &env, 1_000)
            .unwrap();
        DecisionV1::Approve(oshioki_protocol::ApproveV1 {
            version: VERSION_V1,
            request_id: id.into(),
            device_fingerprint: browser.fingerprint.clone(),
            credential_id: browser.credential_id.clone(),
            authenticator_data: encode_base64url(&[0; 37]),
            client_data_json: encode_base64url(b"{}"),
            signature: encode_base64url(&[0; 64]),
        })
    }

    #[test]
    fn seen_assertions_retains_zero_counter_and_records_tool_lane() {
        let path = temporary_database();
        let store = Store::open(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        let seen_count = || -> i64 {
            conn.query_row("SELECT COUNT(*) FROM seen_assertions", [], |r| r.get(0))
                .unwrap()
        };

        // Zero-counter passkey retains seen_assertions past 24h while active,
        // and reaps after revocation.
        let mut zero_dev = device(b"token-zero-counter");
        zero_dev.sign_count = 0;
        store.put_device(&zero_dev).unwrap();
        let cmd_z = ingest_command_for(&store, &zero_dev, "cmd-zero-keep");
        let zero_a = VerifiedAssertionV1 {
            sign_count: 0,
            assertion_hash: "a".repeat(64),
        };
        store
            .queue_decision(
                "cmd-zero-keep",
                &zero_dev.fingerprint,
                &cmd_z,
                Some(&zero_a),
                1_000,
            )
            .unwrap();
        store.cleanup(1_000 + 86_401).unwrap();
        assert_eq!(seen_count(), 1);
        store
            .set_device_active(&zero_dev.fingerprint, false)
            .unwrap();
        store.cleanup(1_000 + 86_401).unwrap();
        assert_eq!(seen_count(), 0);

        // Tool-lane decision also populates seen_assertions so its assertion
        // cannot be replayed onto the command lane.
        let browser = device(b"token-tool-replay");
        store.put_device(&browser).unwrap();
        let tool_env = oshioki_protocol::ToolApprovalEnvelopeV1 {
            message_type: oshioki_protocol::TOOL_ENVELOPE_TYPE.into(),
            version: oshioki_protocol::TOOL_WIRE_VERSION,
            request_id: "tool-replay-1".into(),
            issued_at: 1_000,
            expires_at: 1_060,
            sealed: vec![oshioki_protocol::ToolSealedBodyV1 {
                device_fingerprint: browser.fingerprint.clone(),
                ephemeral_pub: encode_base64url(&[1; 32]),
                nonce: encode_base64url(&[2; 12]),
                ciphertext: encode_base64url(&[3; 32]),
            }],
        };
        let tool_env_raw = serde_json::to_vec(&tool_env).unwrap();
        store
            .ingest_tool_request(&tool_env_raw, &tool_env, 1_000)
            .unwrap();
        let tool_auth = encode_base64url(&[9; 37]);
        let tool_client = encode_base64url(b"{\"type\":\"webauthn.get\"}");
        let tool_hash =
            oshioki_protocol::webauthn_assertion_hash(&[9; 37], b"{\"type\":\"webauthn.get\"}");
        let tool_dec = oshioki_protocol::ToolApprovalDecisionV1::Approve(
            oshioki_protocol::ToolApprovalWebauthnV1 {
                version: oshioki_protocol::TOOL_WIRE_VERSION,
                request_id: "tool-replay-1".into(),
                device_fingerprint: browser.fingerprint.clone(),
                credential_id: browser.credential_id.clone(),
                authenticator_data: tool_auth,
                client_data_json: tool_client,
                signature: encode_base64url(&[4; 64]),
            },
        );
        assert_eq!(
            store
                .queue_tool_decision("tool-replay-1", &browser.fingerprint, &tool_dec, 1_000)
                .unwrap(),
            InsertResult::Inserted
        );
        let cmd_t = ingest_command_for(&store, &browser, "cmd-after-tool");
        let err = store
            .queue_decision(
                "cmd-after-tool",
                &browser.fingerprint,
                &cmd_t,
                Some(&VerifiedAssertionV1 {
                    sign_count: 2,
                    assertion_hash: tool_hash,
                }),
                1_000,
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AssertionRejected>(),
            Some(&AssertionRejected::Replayed)
        );

        drop(conn);
        drop(store);
        remove_database(&path);
    }

    #[test]
    fn sign_count_enforces_monotonic_nonzero_updates_while_allowing_zero() {
        let store = Store::memory().unwrap();
        let browser = device(b"token-counter");
        store.put_device(&browser).unwrap();

        let cmd1 = ingest_command_for(&store, &browser, "cmd-count-1");
        let count_5 = VerifiedAssertionV1 {
            sign_count: 5,
            assertion_hash: "b".repeat(64),
        };
        assert_eq!(
            store
                .queue_decision(
                    "cmd-count-1",
                    &browser.fingerprint,
                    &cmd1,
                    Some(&count_5),
                    1_000,
                )
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store
                .active_device(&browser.fingerprint)
                .unwrap()
                .unwrap()
                .sign_count,
            5
        );

        let cmd2 = ingest_command_for(&store, &browser, "cmd-count-2");
        for stale_count in [5_u32, 4_u32] {
            let err = store
                .queue_decision(
                    "cmd-count-2",
                    &browser.fingerprint,
                    &cmd2,
                    Some(&VerifiedAssertionV1 {
                        sign_count: stale_count,
                        assertion_hash: format!("{stale_count:064x}"),
                    }),
                    1_000,
                )
                .unwrap_err();
            assert_eq!(
                err.downcast_ref::<AssertionRejected>(),
                Some(&AssertionRejected::SignCountRegression {
                    asserted: stale_count,
                    stored: 5,
                })
            );
            assert_eq!(
                store.request_lifecycle("cmd-count-2", 1_000).unwrap(),
                Some(RequestLifecycle::Pending)
            );
        }

        // Zero sign_count is still accepted without lowering the stored nonzero counter.
        let zero_c = VerifiedAssertionV1 {
            sign_count: 0,
            assertion_hash: "c".repeat(64),
        };
        assert_eq!(
            store
                .queue_decision(
                    "cmd-count-2",
                    &browser.fingerprint,
                    &cmd2,
                    Some(&zero_c),
                    1_000,
                )
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store
                .active_device(&browser.fingerprint)
                .unwrap()
                .unwrap()
                .sign_count,
            5
        );
    }

    #[test]
    fn uac_decision_enforces_assertion_replay_and_monotonic_sign_count() {
        let store = Store::memory().unwrap();
        let mut browser = device(b"token-uac-counter");
        browser.sign_count = 5;
        store.put_device(&browser).unwrap();

        let cmd = ingest_command_for(&store, &browser, "cmd-uac-seed");
        let zero_c = VerifiedAssertionV1 {
            sign_count: 0,
            assertion_hash: "c".repeat(64),
        };
        store
            .queue_decision(
                "cmd-uac-seed",
                &browser.fingerprint,
                &cmd,
                Some(&zero_c),
                1_000,
            )
            .unwrap();

        let uac_req = uac_envelope(&browser.fingerprint, "uac-count-1", 1_000);
        store
            .ingest_uac_request(&serde_json::to_vec(&uac_req).unwrap(), &uac_req, 1_000)
            .unwrap();
        let uac_approve = UacDecisionV1::ApproveWebauthn(oshioki_protocol::UacApproveWebauthnV1 {
            version: oshioki_protocol::UAC_WIRE_VERSION,
            request_id: "uac-count-1".into(),
            device_fingerprint: browser.fingerprint.clone(),
            credential_id: browser.credential_id.clone(),
            authenticator_data: encode_base64url(&[7; 37]),
            client_data_json: encode_base64url(b"{\"type\":\"webauthn.get\"}"),
            signature: encode_base64url(&[8; 70]),
        });
        // Replaying zero_c onto UAC is rejected.
        let err = store
            .queue_uac_decision(
                "uac-count-1",
                &browser.fingerprint,
                &uac_approve,
                Some(&zero_c),
                1_000,
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AssertionRejected>(),
            Some(&AssertionRejected::Replayed)
        );
        // Non-advancing nonzero counter is rejected.
        let err = store
            .queue_uac_decision(
                "uac-count-1",
                &browser.fingerprint,
                &uac_approve,
                Some(&VerifiedAssertionV1 {
                    sign_count: 5,
                    assertion_hash: "d".repeat(64),
                }),
                1_000,
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AssertionRejected>(),
            Some(&AssertionRejected::SignCountRegression {
                asserted: 5,
                stored: 5,
            })
        );
        assert_eq!(
            store.uac_request_lifecycle("uac-count-1", 1_000).unwrap(),
            Some(RequestLifecycle::Pending)
        );
        // Advancing nonzero counter succeeds and updates stored sign_count.
        assert_eq!(
            store
                .queue_uac_decision(
                    "uac-count-1",
                    &browser.fingerprint,
                    &uac_approve,
                    Some(&VerifiedAssertionV1 {
                        sign_count: 6,
                        assertion_hash: "e".repeat(64),
                    }),
                    1_000,
                )
                .unwrap(),
            InsertResult::Inserted
        );
        assert_eq!(
            store
                .active_device(&browser.fingerprint)
                .unwrap()
                .unwrap()
                .sign_count,
            6
        );
    }
}
