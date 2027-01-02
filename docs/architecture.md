# Architecture

Oshioki routes end-to-end encrypted approval requests from requesting hosts to
enrolled devices (Mac Secure Enclave or browser passkeys). The requesting host
verifies the device's signature over the original request bytes before allowing
execution; the routing server stores only ciphertext and cannot forge an
approval.

For setup, start with [the README](../README.md). See
[configuration](configuration.md), [server requirements](requirements.md), and
[SECURITY.md](../SECURITY.md) for deployment settings and threat models.

## Operations

| Operation | Scope | Components |
| --- | --- | --- |
| Command approval | Exact `sudo` command (or `sudoedit` target files) and effective environment | Sudo approval plugin, hook, native agent or browser |
| Contextual authentication | Sudo PAM authentication with advisory invocation context | PAM module, hook, hardware-backed native agent or browser |
| Windows CLI elevation (`osudo`) | Noninteractive `SYSTEM` command, arguments, fixed `System32` cwd, and restricted environment | `osudo.exe`, `OshiokiElevation` service, Mac Secure Enclave agent |
| Windows Desktop UAC | Short-lived local administrator lease for `consent.exe` with observed ETW, Authenticode, MOTW, and caller context | `oshioki_uac_cp.dll`, `OshiokiElevation` service, Mac Touch ID or browser passkey |
| Tool permission | One Codex or Claude Code invocation, including its original input | User-owned permission adapter, server, browser |
| Google browser ceremony | Establishing or renewing the configured Google account through the helper | Browser relay, Mac Secure Enclave, optional NATS and SSH |

Each operation uses a distinct signed cryptographic domain—an approval on one
lane cannot be replayed on another.

## Command approval & contextual PAM

- **Approval plugin (default):** The hook serializes `RequestV1` (exact
  executable, argv, working folder, caller chain, effective environment, and
  optional `sudoedit`/isolation fields), seals it per pinned device with
  X25519 + ChaCha20-Poly1305, and delivers it over a local Unix socket,
  NATS/JetStream, or [direct Tailscale HTTPS](tailscale.md). Hardware-backed
  devices (`secure-enclave` or `webauthn`) qualify for the managed
  `/etc/sudoers.d/oshioki` `NOPASSWD` rule once `sudo -V` proves the plugin is
  loaded; interactive password fallback remains available when approval is
  unavailable (defeated only by a verified signed denial, late verdict, or
  revocation).
- **Contextual PAM (opt-in):** Uses `oshioki.auth.<host>` and `/a/<id>` to
  authenticate a sudo session while leaving sudo's own policy, timestamps, and
  password fallback in charge. Software keys cannot authenticate PAM. See
  [the PAM contract](../pam/README.md).

## Decisions and liveness

The hook verifies the device's P-256 (native) or WebAuthn ES256 (browser)
signature against its retained request bytes and pinned device registry. First
valid decision wins (90-second default deadline); invalid or unverified
messages are ignored.

| Message | Meaning |
| --- | --- |
| `AliveV1` | Native agent received the request, or browser decrypted and validated it. |
| `DeliveryV1` | Server durably stored the request for an active browser recipient. |
| Signed decision | Enrolled device signed an approval or denial over the exact request bytes. |

See [transport contract](transports.md) for socket fallback, NATS reply
subjects, and direct Tailscale HTTPS behavior.

## Browser approval trust

Browser approvers trust the Oshioki server operator and any TLS terminator that
can modify the served HTML/JS. Sealing keeps plaintext out of SQLite, logs, and
push payloads, but page code controls display and has access to IndexedDB keys.
Use native Mac Secure Enclave approvals on sensitive hosts. See
[SECURITY.md](../SECURITY.md#who-you-trust-for-browser-approvals).

## Enrollment and identity

The enrolling host holds a private enrollment secret (the server stores only
its hash) and verifies key possession and an HMAC transcript before asking the
operator to confirm the reported device kind and 12-character fingerprint
prefix. Each host also maintains a private `owner.json` secret governing server
record ownership and revocation; NATS enrollments additionally bind activation
with a single-use activation secret.

| Reported kind | Signing key | Use |
| --- | --- | --- |
| `webauthn` | Browser passkey | Browser approvals, PAM, and Windows Desktop UAC |
| `secure-enclave` | Mac Secure Enclave P-256 | Touch ID approvals, PAM, `osudo`, Windows Desktop UAC, ceremonies |
| `software` | Local P-256 key file | Native command approvals with normal sudo password retained |

The X25519 decryption key is software material stored in the macOS login
keychain (or private identity state on Linux). One identity can pair with many
hosts.

## Persistence and notifications

`oshioki-server` stores envelopes, sealed per-recipient bodies, device records,
and a durable delivery outbox in SQLite (WAL mode, versioned migrations with
verified pre-migration snapshots—see [compatibility](compatibility.md)).

Web Push notifications carry only the operation type and request ID (never
plaintext); the browser fetches and decrypts the sealed body on open, or lists
active request IDs via `/api/v1/browser/pending`. Keep `vapid-private.pem`
beside the database across restarts and upgrades. `/healthz` reports schema,
consumption, outbox, and push readiness.

## Windows elevation

Windows 11 x64 uses the `OshiokiElevation` LocalSystem service over
administrator-protected local pipes:

- **`osudo` (`SYSTEM`):** `RequestV1` over NATS, Mac `SecureEnclave` only, no
  password fallback.
- **Desktop UAC (`uac_v1`, wire v6):** `oshioki_uac_cp.dll` runs inside
  `Appinfo`-spawned `consent.exe`, publishes observed target context on
  `oshioki.uac.<host>` (browser route `/u/<id>`), and auto-submits a
  short-lived, disabled-at-rest local admin lease on the first valid Mac or
  browser signature. Explicit **Deny** sends a per-request ECDH-MAC denial with
  a 5-second cooldown; local password entry stays available under **More
  choices**.

See [Windows elevation](windows.md) and
[SECURITY.md](../SECURITY.md#windows-elevation).

## Browser ceremony relay

Local mode signs Google account approval with the Mac's Secure Enclave before
invoking `gcloud`. Remote mode authenticates peer messages over NATS with
separate relay keys and forwards Google's localhost OAuth callback over a
short-lived SSH tunnel—authorization codes and tokens never enter NATS. See
[Google Cloud CLI login](browser-ceremony-relay.md).
