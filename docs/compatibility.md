# Upgrade compatibility

You can upgrade directly from **0.5.1** or any later published stable
release and go straight back to it. This always includes the previous
release. Within a major version the oldest supported release stays covered.
Before 1.0 the same rule applies within a minor version. At a new boundary
the [oldest direct upgrade](../packaging/oldest-direct-upgrade) can advance
only to the last release of the previous line. Use that release as the
stepping stone in either direction.

An enrolled user must still be able to authenticate during replacement
and after restoring the previous release. Compatibility does not extend
[security support](../SECURITY.md) for older releases.

For operator steps, see [update and restore](update.md).
This page is the release contract. Protocol, persistence, and CI changes
must keep it true. The v1 cryptographic domain strings (`oshioki/...`) and
existing test vectors do not change.

## Windows

The supported unit is the Windows x64 MSI, including `osudo.exe`, the
`OshiokiElevation` LocalSystem service, and `oshioki_uac_cp.dll` (the Desktop
UAC Credential Provider). Only versions with a published MSI are installation
targets. The experimental 0.5.2 branch requires
[one-time migration](windows.md#prototype-migration). No release through
0.6.3 included Windows.

Both ends of a version change must allow the move. Each package takes its
floor from `packaging/oldest-direct-upgrade`. The installed version and its
floor remain under `HKLM\SOFTWARE\Oshioki` across removal. If a forward jump
is refused, update to the incoming package's floor first. On rollback, use
the installed version's floor as the next step. Recheck the contract at
each step. Neither install nor removal rewrites the private enrollment,
owner secret or settings under `%ProgramData%\Oshioki`.

`oshioki_uac_cp.dll` and its Credential Provider registry keys use
`Permanent="no"` so downgrading or uninstalling the MSI removes them cleanly.
`%ProgramData%\Oshioki` and the dedicated local UAC admin account (which stays
disabled with a scrambled password) are preserved across upgrades, downgrades
and removal. In Windows `config.env`, `SERVER_URL` remains canonical; the
additive `OSHIOKI_RP_ID` and `OSHIOKI_UAC_ADMIN` keys are ignored on rollback
to an older `OshiokiElevation` service.

Windows Installer removes the previous package inside the rollback
transaction. The replacement must load the local state, create its
restricted pipes and report a running service before the transaction commits.
Broker and approver availability are per-request checks. A service stop cancels
active requests and jobs and scrambles/disables any configured UAC admin
account. An earlier approval never carries over to a new process. Retry after
the service returns. Keep administrator access for recovery throughout
replacement.

Windows Desktop UAC uses a dedicated lane (`uac_v1`, wire version 6, subject
`oshioki.uac.<host>`, frozen goldens `uac-envelope-v6.json`,
`uac-request-v6.json`, `uac-decision-v6.json`). Existing `osudo` (`RequestV1`,
`SecureEnclave`-only) stays unchanged for backwards compatibility.

| Requester and approver | Required result |
| --- | --- |
| Previous Windows `osudo` requester and updated Mac | The native agent opens the sealed v1 request. The previous requester verifies the signature over its original bytes. |
| Updated Windows `osudo` requester and previous v1 Mac | Ordinary v1 command bodies omit `execution`. The target UID stays zero, representing SYSTEM. |
| Missing Mac, expired request, disconnected caller, revoked pin or invalid signature (`osudo`) | No new command may run. `osudo` has no password fallback. |
| Updated Windows Desktop UAC (`uac_v1`, wire version 6) and updated Mac or WebAuthn browser | First valid `SecureEnclave` or `Webauthn` signature submits `consent.exe` via the short-lived local admin lease. Older agents/servers without `oshioki.uac.>` ignore or cannot serve UAC; local password entry stays available under **More choices**. |

The Windows job tests an installed development service with a disposable
signer. It checks forced startup failure, settings preservation, upgrade,
downgrade, refused jumps in both directions, removal and reinstall. The
hosted runner also verifies and installs the release MSI and each published
Windows package in range. `scripts/test-compat-upgrade` builds the previous
Windows request and verification code against the current native agent.
For tags before Windows, it exercises the candidate pair and retains a
fixed prototype request in `tests/compat/goldens`. Real Touch ID remains a
separate hardware check.

## Compatibility sets

Test the previous release and the oldest direct upgrade with enrolled
devices and a request in flight. Update these components together when
they share a private or control protocol:

- hook + sudo plugin + PAM module (private plugin/hook protocol; currently 2)
- hook + agent (socket `AliveV1` / decision frames, direct Mac messages)
- server + browser bundle + hook (NATS `DeliveryV1` / ack subjects)
- server + SQLite file + NATS stream/consumer config

Both orders of replacing the hook and its plugin or PAM module must work
throughout the supported range, including a pause between replacements.
The supported previous-release requester must still work with the candidate
approver and server as specified below. Other rolling combinations are
allowed only where the matrix says so.

## Existing sudo enrollments

Existing enrolled sudo requesters continue working with the updated approver
and server, including valid, unexpired requests already pending during an
upgrade. They retain their enrollment and do not need a requester upgrade,
re-enrollment, or sudo-access recovery. The browser keeps its existing
credential, bearer, and encryption identity.

Push setup and delivery are independent of approval. Missing push capability,
failed push initialization, or initialization that remains pending must not
prevent an explicit approval with the existing enrollment. Ownership,
signature, expiry, and revocation checks continue to apply. This contract
does not promise availability while a phone or server is offline, extend a
request's lifetime, or grant access to an invalid or revoked enrollment.

## Browser and transport upgrades in 0.8.0

An existing installation keeps its socket or NATS configuration and
enrollments. The browser inbox reads only live request IDs, types and expiry
times for the current enrollment. An older server may lack that endpoint.
A missing endpoint, an unknown token or a failed connection must leave
browser keys intact. Only a confirmed revocation for the matching
fingerprint removes that enrollment from the browser.

[Direct Tailscale HTTPS](tailscale.md) requires a 0.8.0 or newer server and
requester, a separate database and a fresh enrollment. The server pins the
direct origin in SQLite. It refuses to reuse a populated broker database in
direct mode or to start in broker mode against direct state. Restore the
original configuration and its matching state together when rolling back.
Native Mac agents and Windows SYSTEM requests continue to use their
existing transports.

## Direct Mac connections

The [direct Mac](direct-mac.md) route is off until an operator turns it on at
both ends, and it uses the existing pairing. It changes no existing message.
Its own messages are in `direct-v1.json`, and the first byte of a connection
is a version number.

| Host | Mac | Result |
| --- | --- | --- |
| Previous | Updated | The host uses its socket or NATS. The Mac answers there as before, with or without its listener. |
| Updated, route set up | Previous, or listener off | The connection is refused and the host uses NATS. |
| Updated | Updated | The Mac takes the request directly. NATS is used when it does not. |
| Rolled back | Any | The previous hook ignores `/etc/oshioki/direct.json`. Keep the socket or NATS configured, because a host with only the direct route has none left. |
| Any | Rolled back | The previous agent ignores `direct.json` and does not listen. Its history counts receipts of direct requests under `unreadable` until retention prunes that day. |

A reader ignores unknown fields and unknown message types. A new required
message or a different handshake needs a new version byte.

## Managed phone server migration

Managed Tailscale phone setup runs `nats-server` and `oshioki-server` as
root-managed system services under a dedicated unprivileged account
(`oshioki` on Linux, `_oshioki` on macOS), with configuration under
`/etc/oshioki-phone-server` (Linux) or
`/Library/Application Support/Oshioki/phone-server/etc` (macOS) and runtime
state under `/var/lib/oshioki/phone-server` (Linux) or
`/Library/Application Support/Oshioki/phone-server/state` (macOS). The SQLite
schema (`user_version` 5), wire formats, cryptographic domains, browser origin,
RP ID, and ports do not change.

Re-running `oshioki-phone-setup` on a host with a `0.8.0` user-level setup
under `~/.local/share/oshioki/phone-server` migrates in place:

- Legacy user units/LaunchAgents stay running during the `sudo` approval prompt
  so phone-only accounts can approve the migration, then are stopped in the
  root phase while the Tailscale Serve route stays intact and archived aside
  (`*.migrated-<timestamp>`) after migration succeeds.
- `oshioki-phone-server.socket` (Linux) or the LaunchDaemon `Sockets`
  dictionary (macOS) holds `127.0.0.1:<server-port>` in PID 1 across restarts
  and package upgrades.
- `state.sqlite3` (plus WAL/SHM and `state.pre-v*.sqlite3` snapshots),
  `vapid-private.pem`, and the JetStream store are copied into the system state
  directory via `O_NOFOLLOW`, verified with `PRAGMA integrity_check` and
  `PRAGMA user_version <= 6`, and chowned to the service account. Re-migrating
  after a rollback archives any stale system `state.sqlite3` to
  `state.pre-remigrate-<timestamp>.sqlite3` before importing the newer legacy
  database.
- Internal `server_pass` is rotated; `hook_pass` and the user's `0600`
  `requester.env` (`oshioki-tools`) are preserved so paired hooks and rollback
  remain intact. Operators should rotate `hook_pass` afterward per
  [phone enrollment](phone-enrollment.md#rotate-an-existing-hosts-nats-credentials).
- The legacy user directory stays intact as a rollback backup with a
  `MIGRATED-TO-SYSTEM` marker. Package upgrades keep `--run-service` working
  for unmigrated `0.8.0` user units until the operator runs
  `oshioki-phone-setup`.
- Rollback stops/removes the system services and socket
  (`oshioki-phone-setup --uninstall`), checkpoints and restores any
  post-migration SQLite/VAPID updates to the user directory, removes
  `MIGRATED-TO-SYSTEM`, and re-enables the archived user units before
  downgrading to `0.8.0`.

## Server record ownership

| Hook | Server | Enrollment and revocation |
| --- | --- | --- |
| Previous | Updated | New records are unowned when the intent omits `owner_secret`. Legacy hooks that omit `activation_secret_hash` still activate without an activation secret. Empty revokes still disable unowned devices. For owned devices the old hook disables locally and receives an acknowledgement even if the server record stays active. |
| Updated | Previous | The server ignores the optional intent fields (`owner_secret`, `activation_secret_hash`), activation `activation_secret`, and revoke body. Server records have no ownership or single-use activation-secret protection until both ends are updated and a fresh identity is enrolled. |
| Updated | Updated | New records belong to the enrolling host. NATS intents commit `activation_secret_hash` and activations present the matching single-use `activation_secret` (separate from the reusable `owner_secret`), so only the enrolling host can activate, and only the matching owner can change or disable them. See [device revocation](configuration.md#device-revocation). |

Agent and browser pairing messages are unchanged. Ownership, activation-policy,
abandoned-outbox, and seen-assertion tables are additive without bumping
`user_version`. Rolling back the server leaves the database readable and
removes enforcement for as long as the old server runs.

## Mixed-version matrix

Must keep working:

- New writer, old reader of public v1/v2 JSON (`RequestV1`, `DecisionV1`,
  authentication envelopes, device records, identity JSON) when the change
  is a new field with `#[serde(default)]` / `skip_serializing_if`.
- Old writer, new reader of those same types (missing fields default).
- New server opening a previous-release SQLite file that only needs additive
  objects (`CREATE TABLE IF NOT EXISTS`, nullable extra columns the old SQL
  never named).
- New server against a stream or durable consumer that still lacks a newly
  required subject: the server repairs it on start. It does not warn and
  continue.
- New agent loading a previous-release identity file (embedded `box_secret`
  or `box_secret_ref`).
- An updated browser can open an enrolled request on a previous server
  without the inbox. An updated server still accepts the previous browser's
  per-request calls. The browser inbox `/api/v1/browser/pending` keeps the
  3-lane v1 response by default (preserving `browser-inbox-items-v1.json` and
  cached 0.8.x PWAs) and includes `"uac"` when requested with `?v=2`.
- Windows Desktop UAC (`uac_v1`, wire version 6, `oshioki.uac.<host>`) uses
  frozen goldens `uac-envelope-v6.json`, `uac-request-v6.json`, and
  `uac-decision-v6.json` while leaving existing `osudo` (`RequestV1`,
  `SecureEnclave`-only) unchanged.
- Mac Ledger rollback: `Lane::WindowsUac` receipts written into day files do
  not corrupt `Command` or `Authentication` receipts on rollback; an older
  agent continues reading the existing lanes and counts `WindowsUac` entries
  under `unreadable` until retention prunes that day.
- Direct requesters and servers from 0.8 onward use the v1 grant checks in
  `tailscale-grant-checks-v1.json`. A broker-only server cannot grant either
  scope. Setup must stop before changing the requester's configuration.
- Previous-release enrolled hook with the candidate server and native or
  browser approver, including completing the same request across a server
  restart before its original expiry.
- Additive per-enrollment activation secret
  (`EnrollmentIntentV1.activation_secret_hash` and
  `ActivationV1.activation_secret`). Older servers ignore the new fields
  without changing `EnrollmentIntentV1.version` or `ActivationV1.version`;
  updated servers require a matching single-use `activation_secret` whenever
  `activation_secret_hash` was set on the intent while continuing to accept
  legacy activations without an activation secret (or activations arriving
  after a rolling server upgrade when no policy row was stored for the intent).
- Additive agent context (`reason`, `origin`, `supports_filter_deny`) on
  `RequestV1` and `SubmittedAuthContextV1`. Older approvers ignore the new
  fields without changing `RequestV1.version` or `AuthRequestV1.version`.
  Updated approvers only emit `DecisionV1::FilterDeny` (authenticated via a
  per-request ECDH MAC) when the requester sets `supports_filter_deny: true`;
  for older requesters, hosts configured for `auto_deny` automatically
  downgrade to `annotate` so an older hook never waits out its deadline on an
  unknown verdict variant.

Must fail closed with an actionable diagnostic (not hang, not silent allow,
not silent drop of an authentication lane):

- Plugin/hook private protocol mismatch.
- Hook/agent control-frame mismatch that is not an unknown skipped kind
  (wrong kind in a committed position, truncated frame after acknowledgement).
- Server binary versus a SQLite `user_version` the binary does not know how
  to read.
- NATS stream missing and uncreatable (misconfiguration, not an upgrade).

When the hook reports unavailable, the plugin can still authenticate locally
on a foreground terminal. Linux starts PAM alongside the hook. macOS waits
for the hook to finish before offering a password. Keep a restore path during
upgrades, especially with an older Mac plugin that lacks this fallback.

### Command execution details

| Writer and reader | Result |
| --- | --- |
| Previous plugin → updated hook | With two working folders, the first comes from policy and the last from the caller. A chroot without a policy folder starts in `/`. |
| Updated plugin → previous hook | The hook receives one execution folder and the caller’s identity. It still cannot sign extra credentials or isolation settings. Upgrade the hook first. |
| Previous hook → updated agent or browser | Ordinary v1 requests, including pending requests, still work. |
| Updated hook → previous agent or browser | Ordinary commands and folder changes, including `sudo -i`, still work. Older readers reject commands with extra credentials or isolation settings before approval. |

The v1 body already shows the intended working folder. If the caller’s
folder differs or the change is optional, the signed `execution` object
adds those details for updated readers. Older approvers do not show the
fallback folder or warn that sudo may use it.

The previous plugin used one key for both folders. With a chroot and
only one folder, the hook treats it as the caller’s unless a later policy
field identifies it as the policy folder. If the caller’s folder is missing
and the policy folder is the last policy field, the two cases look alike.
Upgrade the plugin with the hook to remove that ambiguity.

Extra effective IDs, group changes, preserved groups, chroot, SELinux
and AppArmor settings require version 4 of the sealed command body.
The hook compares group membership without regard to order or duplicates.
When membership differs or lookup fails, it keeps the supplied list.
The envelope, decision, signature domain, device keys and server database
stay at their existing versions.

When the hook sends a version 4 request on Linux or macOS, the terminal
lists the unusual settings and says that the approver needs Oshioki
0.6.1 or later.

Update the approver first, then the hook and plugin. For phones, upgrade
the server first, then reload the approval page on the phone to get the
current bundle. If no updated approver answers, use the
interactive password path where available. For restore, keep a root shell
open and restore the plugin and hook together. An older hook lacks the
additional execution checks. Retry any pending version 4 request with
an updated approver. No device needs re-enrollment.

### `sudoedit` file edits

| Writer and reader | Result |
| --- | --- |
| Previous hook → updated agent or browser | Ordinary v1 and v4 requests, including pending requests, still work. |
| Updated hook → previous agent or browser | Ordinary v1 and v4 commands still work. Older readers reject version 5 `sudoedit` requests before display or approval; sudo falls back to a local password prompt where available. |
| Updated hook → updated agent or browser | `sudoedit` requests use version 5 (`request-v5-sudoedit.json`) with signed `execution.edit` (`files`, `editor_argv`, optional `follow_symlinks`). |

`sudoedit` requests require version 5 of the sealed command body even when
version 4 execution fields are also present. Both writers and readers
require `version == 5` if and only if `execution.edit` is present, and verify
that `command` is a valid non-empty editor executable path and `argv` equals
`[...editor_argv, "--", ...files]` (`command` may differ from `editor_argv[0]`,
for example when `SUDO_EDITOR=vim` resolves `command` to `/usr/bin/vim` while
`editor_argv[0]` stays `vim`). The envelope, decision, signature domain, device
keys and server database stay at their existing versions.

When the hook sends a version 5 request, the terminal lists the target files
and editor and says that the approver needs Oshioki 0.8.1 or later. If sudo
supplies missing or malformed `sudoedit` metadata, the hook reports
unavailable so sudo can fall back to local password authentication.

Update the approver first (or reload the phone page after upgrading the
server), then upgrade the hook. No device needs re-enrollment.

## Wire rule

Additive fields stay on the current numeric version. A semantic or
incompatible change gets a new protocol version and an explicit dual-read
(and dual-write if rollback of the writer is in the matrix) plan in the same
PR. Do not set `#[serde(deny_unknown_fields)]` on public wire types.

Goldens live in `tests/compat/goldens/`. A protocol PR that changes a
serialized shape must update the matching golden and a matrix row, not only
a unit test. Regenerate with `OSHIOKI_WRITE_COMPAT_GOLDENS=1` as documented
in each golden test.

## SQLite rule

Two classes, no third:

1. **Additive (no `user_version` bump).** Extra tables or nullable columns.
   Old binaries keep working because every `SELECT` names columns. Do not
   bump `user_version` for this class.
2. **Breaking (`user_version` bump).** Anything that would make an older
   binary's SQL or `ready()` wrong. Before applying it, the server writes a
   verified restore snapshot of the **current** live file next to
   `OSHIOKI_STATE_PATH`, named `<stem>.pre-v<from>.sqlite3` (for
   `state.sqlite3` at version 2, `state.pre-v2.sqlite3`). A snapshot already
   at that path is renamed aside (`<stem>.pre-v<from>.<timestamp>.sqlite3`)
   so a second upgrade after rollback cannot rewind past enrollments made
   on the older binary. The snapshot is accepted only if `PRAGMA
   integrity_check` returns `ok`. Rollback is: stop the new binary, replace
   the live database with that snapshot, start the previous binary.

Schema version 3 (outbox `expires_at`) already shipped as class 2 in
v0.1.14. Older binaries than that release cannot read a version-3 file;
the snapshot is the rollback path. This binary still snapshots before
applying V3 if it opens a version 0–2 file.

Schema version 5 separates canonical Web Push endpoints from enrollment
memberships and deduplicates delivery by endpoint and exact request lane/ID.
This is class 2: the previous server cannot use the new SQL shape. Upgrading
from version 4 first verifies `state.pre-v4.sqlite3`; that snapshot retains
original devices, subscription IDs, keys, and queued/sent delivery state in
the old schema. Restore it using the procedure above before running the
previous binary. Versions 0–3 likewise snapshot their original version and
advance through version 5. Cleanup retains up to four disabled memberships
per device, preserving their IDs and endpoint capability hashes. The browser
can register again after eviction and save the new membership ID. Endpoints
remain protected while any membership or outbox row refers to them. V5 also
namespaces retained authentication delivery receipt keys internally; payloads,
NATS subjects, sent state, and request-ingestion idempotency remain unchanged.

The push HTTP API stays version 1 and adds `multi_enrollment: true` to config.
New browsers require this capability before sharing one browser subscription
among enrollments. Old clients can safely refresh an existing enabled
membership with identical transport material; they cannot add a protected
endpoint membership or reset its capability without the installation token.
Refresh/reopen an old browser bundle before using several enrollments: cached
older JavaScript still implements single-owner subscription replacement.

Schema version 6 adds dedicated Windows Desktop UAC storage (`uac_requests`,
`uac_sealed_bodies`) and rebuilds `push_outbox` with
`CHECK(request_kind IN ('request','auth','tool','uac'))`. This is class 2: an
older server cannot open a version-6 database. Before applying V6, the server
writes `<stem>.pre-v5.sqlite3` (verified via `PRAGMA integrity_check`; versions
0–4 likewise snapshot their original version first). Rollback stops the new
server, restores that snapshot over the live database, and starts the previous
server. `oshioki-phone-setup` bumps `MAX_SCHEMA_VERSION` to 6.

The server refuses `user_version` newer than it writes.

## Identity-file rule

Do not write both `box_secret` and `box_secret_ref` in the live file:
current and previous loaders treat that as corrupt.

Before rewriting a legacy file, the agent persists a 0600 sibling
`agent.json.prev` (original bytes, fsync, then atomic replace of
`agent.json`). Load verifies the new representation. Leave `.prev` until
an operator removes it. Restore is: copy `.prev` back to `agent.json` and
run the previous agent. A missing secret-store entry names that restore
as well as `--force`.

## NATS rule

On server start, after opening the existing `OSHIOKI` stream:

1. If stream subjects do not cover the consumer filters this build needs,
   update the stream (additive subject list). Fail startup if update fails.
2. If the durable's filters do not match, drain pending deliveries with a
   short timeout, delete the durable, and recreate it. Fail startup if the
   result still does not match.
3. Recreating the durable can drop in-flight command-lane deliveries. The
   hook then hits unavailable / password fallback rather than a silent
   authentication-lane black hole. The server logs the pending count.

A missing stream is still a misconfigured deployment; the server does not
create one.

For deployments with an external NATS broker and per-role ACLs, widen the ACLs
before upgrading agents or Windows hosts to Desktop UAC: grant `oshioki-hook`
publish on `oshioki.uac.>`, `oshioki-agent` subscribe on `oshioki.uac.>`, and
`oshioki-server` subscribe on `oshioki.uac.>`. Keep `oshioki-tools` barred
from `oshioki.uac.>`.

## Release checks

CI must fail the release if a compatibility case would silently discard
auth state, require re-enrollment, or turn a recoverable upgrade into a
permanent outage. The required checks are:

1. Previous-release goldens load on the candidate.
2. Old-reader/new-writer and new-reader/old-writer pass wherever this
   matrix allows it.
3. An upgrade completes the same previous-release in-flight request with the
   existing enrollment, and a fresh previous-release request still approves.
   The updated browser also approves previous-release requests when push
   capability is missing, push config returns 503, or push initialization
   remains pending, without changing the saved enrollment.
4. Rollback via the SQLite snapshot and `agent.json.prev` lets the previous
   release authenticate again.
5. Stale NATS filters are repaired on start.
6. For every published release in range, `scripts/test-upgrade-packages`
   checks real sudo in both Linux setups before and after unpack, configure,
   rollback and a second upgrade without `install.env`. It tests both crossed
   binary pairs and verifies that refused replacements preserve access.
   A separate account relies solely on the managed rule. Tests require
   signed decisions for that account, exercise the 0.4.2 helper left
   behind by older packages and recover an interrupted refresh.
   A disposable signer simulates a successful biometric match. Cancelling a
   PAM request must leave password authentication available. A signed command
   denial must stop execution.
7. Unsupported mixes fail closed with a diagnostic or unavailable-with-fallback;
   they do not hang or silently allow.

The package and mixed-version CI jobs run `scripts/select-compat-previous-release --window`.
The selector reads every release page, checks the floor and prints all
published stable versions from the floor up to but excluding the candidate
version in `Cargo.toml`. This includes maintenance releases from other
branches. Drafts, prereleases and unpublished tags are excluded. Fetch full
Git history and tags so the selector can verify the predecessor's floor.

CI sets `OSHIOKI_COMPAT_PREV_TAG` to the highest version in that range.
The server, agent and browser test also runs from the floor when it differs
from the predecessor. The selector without `--window` retains its local
ancestor-based behavior.

For local runs, set `OSHIOKI_COMPAT_PREV_TAG` explicitly to select a baseline
when unpublished tags exist. This operator override requires an existing
version tag pointing to a different commit; it does not enforce GitHub
publication or ancestry. Without an override, the upgrade script selects the
newest local tag pointing to a different commit. To use CI's published-release
policy locally, export `GITHUB_REPOSITORY=epsalmond/oshioki` and run
`tags="$(scripts/select-compat-previous-release --window)" && OSHIOKI_COMPAT_PREV_TAG="$(head -n1 <<< "$tags")" scripts/test-compat-upgrade`.

`scripts/test-compat-upgrade` keeps the previous-release hook waiting while
the server restarts. The candidate native agent subscribes before that
request is published, retains the previous identity, and receives an explicit
answer only after the candidate server becomes healthy. The check requires
the original hook to exit successfully and the agent to publish an approval
for that exact request ID. It separately compares the pending SQLite row,
encrypted envelope, and sealed bodies before and after the restart. Native
verdicts go directly to NATS and do not resolve the server's database row;
browser API decisions resolve it to `resolved`, with an approve verdict.
Fresh requests from both hook versions and the previous stack after rollback
remain required checks.

Before its temporary previous-release artifacts are cleaned up, the upgrade
runner requires `scripts/test-browser-local --compat-continuity`. It passes
`OSHIOKI_COMPAT_PREV_HOOK`, `OSHIOKI_COMPAT_PREV_APP_JS`, and
`OSHIOKI_COMPAT_PREV_TAG` from that same prior-release build. The browser lane
must fail if required artifacts are missing. It enrolls using the old hook
and app assets once, then retains the browser profile and virtual
authenticator while navigating to candidate assets. Every push-failure case
requires one real approval, an unchanged complete saved device record, no
additional enrollment, and the old hook's successful exit. Chromium virtual
WebAuthn verifies these fixtures; physical-phone and Home Screen push
acceptance require separate device validation.

The mixed hook/agent checks accept a successful result or any nonzero result
and reject a timeout. They do not verify that a failed mix printed an
actionable diagnostic.

Darwin Keychain / Secure Enclave is not in GitHub Actions; software-identity
Linux provides the automated coverage. Restore a Keychain-migrated identity with
`agent.json.prev` the same way.
