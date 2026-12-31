# Architecture

Oshioki's server routes encrypted requests and stores ciphertext. The host
verifies the device's signature before accepting approval; the server cannot
manufacture that signature.

For operating instructions, start with [the README](../README.md).
[Configuration](configuration.md) and [server requirements](requirements.md)
describe deployment settings.

## What a decision authorizes

| Operation | What approval authorizes | Components |
| --- | --- | --- |
| Command approval | Exact sudo command and effective environment | Sudo approval plugin, hook, native agent or browser |
| Contextual authentication | Sudo authentication with advisory invocation context | PAM module, hook, hardware-backed native agent or browser |
| Tool permission | One Codex or Claude Code invocation, including its original input | User-owned permission adapter, server and browser |
| Google browser ceremony | Establishing or renewing the configured Google account through the helper | Browser relay, Mac Secure Enclave; optional NATS and SSH |

These use distinct signed purposes. A ceremony approval is not a sudo approval,
and neither substitutes for Google's own authentication.

## Command approval

The hook serializes `RequestV1` once, derives its challenge from those bytes,
and seals the same bytes to each eligible active pinned device. If the managed
`/etc/sudoers.d/oshioki` rule exists or its absence is uncertain, only devices
pinned as `secure-enclave` or `webauthn` receive the command. The hook checks
again at final authorization. No eligible device means approval is unavailable
and the Linux password fallback remains eligible. The hook checks only this
fixed path. It cannot detect a custom sudoers directory or passwordless rules
defined elsewhere. Keep the managed grant at its default path.

The request includes the complete effective environment in original order,
including duplicate names.
The working folder comes from sudo policy when supplied. Otherwise sudo
starts in `/` inside a chroot or stays in the caller’s folder. If sudo
cannot report that folder, for example after deletion, the hook signs
`[working folder unavailable]` in place of an absolute path.
The sealed command can also carry the caller’s distinct folder,
effective IDs, group changes, chroot and SELinux or AppArmor settings.
[Older approvers](compatibility.md#command-execution-details) show the
intended working folder, including for login shells. They reject commands
that require displaying extra credentials or isolation settings.
Unrepresentable private-protocol input is rejected.

Sudo remains responsible for platform and resource controls such as
`umask`, `noexec`, login class, `execfd`, `closefrom`, `use_pty`, timeouts
and resource limits. They can affect execution, but the command approval
covers the command, environment, identity, folders and isolation settings
described above. Oshioki does not sign or show those other controls or
refuse a command because they are present. It treats unknown future sudo
keys the same way so a sudo upgrade can add fields without blocking commands.

The plugin's private payload carries an environment-complete marker and count.
The hook checks both, so an older plugin cannot silently omit environment data.
Display emphasis and truncated prompt summaries do not limit signature coverage.

Locally the hook can send the envelope over the agent's Unix socket.
It can also send it straight to a paired Mac over an
[authenticated connection on Tailscale](direct-mac.md).
Other remote approvals use NATS/JetStream or [direct HTTPS over Tailscale](tailscale.md)
for browser-only profiles. The server commits the envelope and each
recipient's sealed body to SQLite before acknowledging delivery. Repeated
identical request IDs are idempotent; different bytes under the same ID are
rejected.

A browser bearer token selects one recipient's encrypted body. The supplied
client decrypts it locally and keeps plaintext commands and environments out
of server storage, notifications and logs.

## Browser approval trust

Browser approvers trust the server operator and any TLS terminator that can
change the delivered HTML or JavaScript. Sealing protects requests in the
database. Page code can read the decryption key and bearer token in IndexedDB,
read decrypted requests and choose what to display. WebAuthn requires user
verification, but its signature covers the request bytes, not the display.

On sensitive hosts, use only native Mac Secure Enclave approvals and revoke
browser enrollments. The installed app handles display and signing without
relying on code served by the routing server.

## Decisions and liveness

The hook verifies WebAuthn request ID, fingerprint, credential ID, origin,
RP ID, challenge, flags, public key, and signature against retained request
bytes. Native approvals sign the corresponding challenge with P-256.

The first valid decision wins, at the hook as well as the server. A decision
that does not verify for the request (wrong request ID, unpinned device, bad
signature, or an unsigned denial naming a native device) is ignored and the
hook keeps waiting, because anyone who can publish on the verdict subject can
send one. A verified signed denial from a native device ends command approval
and cancels password fallback. An unsigned browser denial is vouched for only
by the server, so the hook ends the approval wait as unavailable and leaves
password fallback eligible without contacting the server to confirm it. No
valid decision by the deadline is unavailable, never a denial. The hook's
command-approval deadline is 90 seconds. Server decisions and outbox records
commit together.
A broker-backed server retries NATS publication after restart. Direct
requesters wait on the original HTTPS connection for their own reply.

Liveness is separate from approval:

| Message | What it proves |
| --- | --- |
| `AliveV1` | The native agent received a request, or the browser authenticated, decrypted, and checked it. |
| `DeliveryV1` | The server durably routed a request to an active browser recipient. It does not prove the browser opened it. |
| Signed decision | An enrolled device made the bound decision. |

Native attempts require an acknowledgement within three seconds. A browser
delivery receipt permits waiting for the browser within the overall deadline.
See [transport rules](transports.md) for fallback behavior.

On Linux, the command plugin also starts the system sudo PAM service on
an interactive terminal. PAM can authenticate without a prompt, for example
with a fingerprint reader. When a module asks for a secret, the plugin
displays its prompt with terminal controls escaped. Only a verified signed denial,
a genuine verdict that arrives after the request expired, or a revocation found at final authorization
defeats that fallback. Invalid decisions,
unsigned browser denials, transport outages, host faults (configuration, registry, no active device),
a hook that cannot be executed, and a hook killed by a signal or panic leave it open. `sudo -n` never opens this
plugin password prompt. On macOS the plugin waits for the hook first.
If the hook is unavailable or fails locally, it checks that Apple's
`login` service requires Open Directory for authentication and account
validation. Only a password entered on a foreground terminal can complete
that fallback. Denial and interruption end the request.

Both platforms check the helper and its parent directories before execution.
A missing or unsafe helper leaves local authentication available. On Linux
the plugin follows PAM auth includes before using `sudo`. If that stack contains
Oshioki or cannot be verified, the plugin checks the separate login service.
The `login` service must request a nonempty password. It can require fewer
factors than `sudo` on hosts that enforce a second factor only for sudo.
All local paths require successful PAM authentication and an account check,
and the final PAM user must resolve to the invoking UID. If no eligible
service is available, only command approval remains available.

## Contextual PAM

The opt-in PAM installation removes the Oshioki approval plugin and its
passwordless sudoers rule. A service-specific PAM entry invokes the hook's
`authenticate` command; sudo retains its own policy, timestamps, and password
path.

Authentication requests use `oshioki.auth.<host>` and browser route `/a/<id>`,
separate from command requests and `/r/<id>`. Their trusted principal/service
context is distinct from the advisory invocation. Software native identities
cannot authenticate sudo.

There is no signed Deny action on this operation. Unavailability, cancellation,
and assertions that do not verify allow password fallback; over NATS the helper
ignores an unverifiable assertion and keeps waiting for a valid one. A verified
assertion that fails final authorization (revocation, expiry) is a failure. The
installed Linux and macOS PAM controls differ for hard failures.
The [PAM contract](../pam/README.md) defines exact results, cancellation,
and process cleanup.

## Enrollment and identity

The host owns an enrollment secret; the server stores its hash. Enrollment
binds registration and proof of key possession with an HMAC transcript.
For a browser, the hook verifies origin, RP ID, user presence and verification,
and the ES256 key. The host spends the invitation before asking the operator
to confirm the reported device kind and the first 12 base64url characters
(72 bits) of the fingerprint shown on the device. The host reveals the
fingerprint only after confirmation. Three attempts are available, with the
last 15 seconds reserved for activation. Automated enrollment compares the
full fingerprint from an independent source. A failed confirmation,
cancellation or expiry leaves the registry unchanged and sends no activation.

Device kind is a claim by the enrollment client. Native key possession and
WebAuthn user verification do not attest hardware provenance, key export
policy or biometric method. The operator must trust the client and device,
including the HTTPS origin serving the browser client. The hook relies on
that decision when it selects devices for passwordless sudo and PAM.

A separate host secret controls changes to newly enrolled server records.
Only the private enrollment intent and revocation request carry that secret.
NATS enrollments from updated hosts additionally commit a fresh single-use
activation secret hash in the intent and present that one-time secret in the
activation message so activation is bound to the enrolling host without
exposing the reusable owner secret on the activation subject.
The server stores its hash and checks it before changing a record. It cannot
verify the invitation HMAC itself. For a new record, the earliest pending
submission for a credential ID or API token hash has priority until its
intent expires (at most five minutes). The same owner can retry immediately.
Two legacy intents without owner secrets have to wait for the first to expire.

When the server has no record of a known identity, for example after database
loss, it has no ownership history to check. Another publisher with the public
record could register it first and block re-enrollment. Existing local pins
still require genuine device signatures. Restore a trusted backup to recover
ownership or pair a fresh identity on each host.
See [broker permissions](requirements.md#nats-network-and-roles).

Native pairing publishes its signed proof through NATS. Native agents do not
use the HTTP submission endpoint. After pinning, the host confirms server
activation by reading the matching public device record over HTTPS, for up to
15 seconds. A timeout leaves the local pin intact but server activation uncertain.

| Reported device kind | Expected signing key | Use |
| --- | --- | --- |
| `webauthn` | Browser authenticator | Browser approval and authentication |
| `secure-enclave` | Mac Secure Enclave P-256 | Touch ID approval and authentication |
| `software` | P-256 secret in the agent file | Native command approval with normal sudo password retained |

The X25519 decryption key is software material even on a Mac. macOS stores it in
the login keychain; other platforms keep it in private identity state. One
identity can pair with multiple hosts. See [native identities](native-agent.md).

## Persistence and notifications

SQLite uses WAL, foreign keys, a busy timeout, and versioned migrations. One
active server owns each database. Unsupported schema versions prevent startup;
breaking migrations first write a verified restore snapshot.
[Compatibility](compatibility.md) specifies migration and rollback rules.

Web Push keeps up to four active subscriptions per enrolled device. A browser
usually needs one, leaving room for rotation. Registration keeps the current
endpoint and favors recently refreshed, usable subscriptions. Startup applies
the same limit to older databases. Cleanup retains up to four recently
disabled memberships per device for retries and drops endpoints once no
membership or outbox row refers to them. Removing one membership leaves other
enrollments on that endpoint intact. Delivery uses leased outbox work with
bounded attempts. Revocation disables subscriptions and abandons work with no
remaining recipient. Preserve the private VAPID key across restarts and updates.

The browser can also list pending requests with each enrollment's bearer.
The inbox returns only the type, ID and expiry for active, addressed requests.
It neither downloads the sealed bodies nor acknowledges delivery. A confirmed
revocation removes just the matching local enrollment. A connection error
or an unrecognized bearer leaves local keys in place.

Push payloads contain only version, operation type, and request ID. The service
worker opens a same-origin request route; approval still requires local
decryption and WebAuthn. Delivery validates public destination addresses,
disables redirects, and bounds timeouts. Duplicate notifications can coalesce.

Browser responses use no-store caching, no-referrer, MIME sniffing protection,
and a CSP restricting scripts, styles, and API calls to local resources.
`/healthz` checks schema, request consumption, outbox progress, and push readiness.

## Browser ceremony relay

Local mode asks the Secure Enclave to approve the configured Google account,
then invokes gcloud and lets it own the browser and callback.

Remote mode signs peer messages with separate relay keys. Account approval
binds the lane, attempt, expiry, receiver nonce, and account. The requester
verifies the Mac's approval before starting gcloud. When a browser is needed,
the Mac validates the Google authorization URL and forwards the callback over
short-lived SSH connections. Codes and tokens never enter NATS.

The [ceremony guide](browser-ceremony-relay.md) documents configuration and the
current Google-only scope. [Contributing](../CONTRIBUTING.md) describes automated
and supervised verification.
