# Security policy

Oshioki sits in the sudo approval path and handles keys and approvals.
Please treat it accordingly.

## Supported versions

Pre-1.0: only the current `main` branch receives security fixes. Once 1.0
ships, the two most recent minor releases will be supported.

From v0.4.1 forward, new commits and annotated release tags are signed, and
published package hashes are bound to their verified source. The public
signer fingerprint, rotation and emergency recovery procedures are in the
[release guide](docs/releases.md). This is prospective: older history is
not rewritten. After a security fix, recovery must use a fixed release or
newer; do not roll back to a version known to be vulnerable.

## Reporting a vulnerability

Do **not** open a public issue or PR for a suspected vulnerability.

Use GitHub's private vulnerability reporting on this repository
(Security tab → Report a vulnerability). Include:

- What you think is affected (crate, endpoint, device kind).
- Steps to reproduce or a proof of concept.
- What an attacker gains and what they need (local user? enrolled device?
  network position?).

You will get an acknowledgement within 72 hours and a remediation plan once
the report is confirmed. Please give us a reasonable window to fix before any
public disclosure, and do not exfiltrate or retain other users' data while
investigating.

## Enrollment trust

The host verifies key possession and the enrollment transcript. Device kind is
reported by the pairing client. Neither native pairing nor browser passkeys
provide hardware attestation. A signature alone cannot establish where a key
is stored, whether it can be copied, or which local check unlocked it.

The operator decides whether to trust the device and its pairing software.
Keep the invitation private. Check the reported kind and type the fingerprint
from the trusted device to confirm. Automation must obtain its expected
fingerprint independently of the server. Browser enrollment also requires
trust in the code served by the configured HTTPS origin.

## Who you trust for browser approvals

Browser approvers trust the Oshioki server operator and every TLS terminator
that can change the page, including a reverse proxy. Sealing protects stored
requests. The page itself can read the browser's decryption key, bearer token
and plaintext, and it controls what you see when you use your passkey.
WebAuthn requires user verification and binds the signature to the request
bytes. It cannot verify that the page showed you those bytes faithfully.

For sensitive hosts, enroll only native Mac Secure Enclave approvers and
revoke existing browser enrollments. The native app displays and signs
requests locally without loading review code from the server.

If a device token is stolen, revoke that device on the host and enroll it
again to get a new token. Removing a push subscription leaves the token valid.

## Who you trust on the approval Mac

On all current macOS builds (not only unsigned or ad-hoc signed builds), the
native agent's "what you see is what you sign" guarantee and Touch-ID-gated
Ledger reading hold against remote requesters, NATS peers, the Oshioki server,
and other local accounts, **not** against other processes running as the same
macOS user.

Specifically, on all current builds another process running as the same macOS
user can:

- read the Secure Enclave key blob in `agent.json` (the signing key is
  ephemeral with its enclave-encrypted blob persisted in `agent.json`, not
  stored in a Data Protection keychain access group);
- swap `history-key.json` and edit `settings.json` (`recording`,
  `capture_commands`) to read *future* Ledger receipts (already-sealed
  receipts remain unreadable without Touch ID); or
- replace the user-owned `LaunchAgent` or `agent.sock`.

Signing `Oshioki.app` with a Developer ID certificate, hardened runtime, and
entitlements (`scripts/mac/bundle-agent --sign`) blocks
`DYLD_INSERT_LIBRARIES` library injection and restricts the Data Protection
box-secret item, which unsigned and ad-hoc signed builds do not. It does
**not** yet isolate the `agent.json` enclave blob or Ledger `history-key.json`
/ `settings.json`, which would require moving those keys into a keychain
access group.

Even with same-user access, signing any approval still requires a genuine
Touch ID touch. See [native identities and pairing](docs/native-agent.md#same-user-boundary-on-macos)
and [Mac approvals](docs/mac-approvals.md).

## Who can reach the approval Mac

The [direct Mac listener](docs/direct-mac.md) is off by default and opens only
on the Tailscale interface. Reaching the port gives no authority. The agent
answers only peers that prove one of the keys its operator allowed, and shows a
request only under the host name that key was allowed for. A host sends a
request only after the peer proves the paired device's key, and accepts only a
signature it can verify. An allowed host, or anyone who copies its private
`/etc/oshioki/direct.json`, can raise prompts in that host's name within the
agent's limits. It cannot approve anything or read other hosts' requests.

## Windows elevation

### CLI elevation (`osudo`)

Treat the caller, its process environment, working folder and pipe messages
as untrusted. The service accepts only local connections, verifies the
Windows token SID against its configured callers, and sends a sealed request
to active, locally pinned Secure Enclave devices. It rechecks the pin,
expiry and revocation epoch before starting a command. A broker receipt,
a browser decision or an unsigned response cannot authorize elevation.
Loss of connectivity or Touch ID leaves no password fallback.

Approval grants SYSTEM rights to the program and its children. The Mac signs
the resolved executable path, arguments, working directory and selected
environment. A script's contents, indirect inputs and network downloads are
outside that signature. Only approve commands whose effects and inputs you
trust. The protected directory search and encoded PowerShell refusal help
review commands. They cannot make a shell or arbitrary installer safe.
Disconnects close the job. Effects that have already happened can persist.

### Windows Desktop UAC

Desktop UAC uses a separate `SYSTEM`-only named pipe whose DACL
(`O:SYD:P(A;;GA;;;SY)`) excludes `BUILTIN\Administrators` (`BA`) and rejects
remote clients. `OshiokiElevation` verifies via
`GetNamedPipeClientProcessId` that the connected peer is
`%SystemRoot%\System32\consent.exe` spawned directly by the `Appinfo`
service; `oshioki_uac_cp.dll` likewise refuses every usage scenario except
`CPUS_CREDUI` with `CREDUIWIN_ENUMERATE_ADMINS` running as `SYSTEM` inside
`%SystemRoot%\System32\consent.exe`, rejecting `CPUS_LOGON`, non-admin
CredUI, and non-`consent.exe` hosts. Together these checks mitigate
`CREDUIWIN_SECURE_PROMPT` credential-harvesting attacks where an unprivileged
or non-`Appinfo` caller invokes Credential UI to capture the ephemeral
credential. `OshiokiElevation` also enforces `OSHIOKI_ALLOWED_SIDS` on the
requesting user SID before inspecting target binaries or publishing to NATS,
and applies a 5-second per-SID post-denial cooldown after an explicit
**Deny** verdict to prevent back-to-back approver spam.

The dedicated local administrator account (`oshioki-admin` by default) is
never the built-in `Administrator` (RID 500 or other built-in RIDs), never
the invoking administrator running `configure-uac`, never a pre-existing
local account lacking Oshioki's ownership marker, and never any SID in
`OSHIOKI_ALLOWED_SIDS`. It is hidden from the sign-in screen
(`Winlogon\SpecialAccounts\UserList`), denied network and Remote Desktop
logon rights (`SeDenyNetworkLogonRight`,
`SeDenyRemoteInteractiveLogonRight`), and kept disabled with a freshly
scrambled 32-character random password at rest and on service startup and
shutdown. Teardown uses disable-first ordering (`UF_ACCOUNTDISABLE` before
password scramble), logs teardown failures to `service.log`, and enforces
startup lock verification: if startup disable/scramble fails, the service
refuses all Desktop UAC requests while keeping `osudo` running. On a verified
approval, a serialized lock rechecks the pin and enables the account under a
drop-guarded lease that hands the one-time password directly to `consent.exe`
and performs best-effort disable-first teardown when `consent.exe` exits or
after a 10-second cap (teardown cannot run across a hard process abort or
transient OS error, which startup locking and failure logging mitigate).

Desktop UAC requires a pinned `SecureEnclave` or `Webauthn` approver (never
`Software`). Neither kind provides hardware attestation: `SecureEnclave` is
self-reported by the pairing client and `WebAuthn` is unattested, so a
software or synced passkey qualifies if the operator enrolls it (see
[enrollment trust](#enrollment-trust)). Enrolling a browser or phone for UAC
carries the same [browser approval trust](#who-you-trust-for-browser-approvals)
trade-off: you trust the `oshioki-server` operator and TLS terminators for
what the approval page displays, whereas `osudo` remains `SecureEnclave`-only.
Fast-fail **Deny** uses a per-request ECDH-MAC derived under separate HMAC
domains (`oshioki/uac/deny-key/v1` and `oshioki/uac/deny/v1`); it can abort a
pending prompt without enabling the admin account and prevents unauthenticated
NATS co-tenants from injecting denials to cause denial of service.

`Microsoft-Antimalware-UacScan` ETW records (filtered to live
`SYSTEM`-owned `consent.exe` emitters and timestamps at or after the
connecting `consent.exe` process creation time) and service enrichment
(`WinVerifyTrust`, file SHA-256, `Zone.Identifier`, caller process chain,
COM CLSID) are **observed context, not execution enforcement**.
`WinVerifyTrust` performs local trust verification using cached trust data
without online OCSP or CRL revocation enforcement (`WTD_REVOKE_NONE` /
`WTD_CACHE_ONLY_URL_RETRIEVAL`), and target inspection rejects non-local-disk
paths before touching the filesystem. Windows `AppInfo` launches the elevated
process after `consent.exe` succeeds. Approving an interactive shell or an
installer with file dialogs grants full local administrator reach inside that
desktop session.

Windows administrators and SYSTEM control the installation, pipe policy
and private state. Protect backups of `%ProgramData%\Oshioki` the same way.
Check the [signed release provenance](docs/windows.md#get-and-verify-the-installer)
before installation. The MSI lacks an Authenticode publisher signature.
See [Windows recovery and revocation](docs/windows.md#revoke-and-recover).

## Scope notes for reviewers

- Plaintext sudo commands and encrypted Windows UAC target context must never
  enter SQLite, logs, notifications, or metrics. As with command and auth
  envelopes, unencrypted envelope routing headers (`host`, `user`,
  `request_id`, and timestamps) are stored in SQLite for routing and
  retention, and ntfy messages may carry host, user, request ID, and
  `/r/<id>` (or `/u/<id>`) URL only.
- The server alone must never be able to produce an approval the hook accepts.
  The hook must verify a pinned device's signature over the request, even
  when the server also delivers the browser's review page.
- The sudo lanes (`oshioki check`, `oshioki authenticate`) never consult the
  caller's environment or working directory for configuration, transport, or
  helper execution: they restart in `/` with only a fixed `PATH`, read configuration
  from `/etc/oshioki`, and run curl with `-q`. Command approval also checks
  whether `/etc/sudoers.d/oshioki` exists.
- Release agent builds must offer no prompt bypass: `run --auto` exists only
  under the `unattended` cargo feature (and never answers Windows UAC
  requests).
- Keep `unsafe` inside the macOS `enclave` crate, the sudo plugin and PAM
  boundaries, `windows/src/win.rs` (Win32 handles, ACLs, pipe authentication
  and process jobs), `windows/src/uac_*.rs` (ETW, Win32, NetAPI and LSA
  boundaries), and `windows-uac-cp/` (COM/Win32 Credential Provider boundary).
  Review every ownership, threading and impersonation invariant. Keep Windows
  policy and parsing in safe Rust.
