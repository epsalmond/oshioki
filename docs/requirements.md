# Run an approval server

Local Mac sudo and local Google login need no server.
For a phone on your tailnet, [phone setup](phone-enrollment.md) provisions the
server and broker. For [direct HTTPS over Tailscale](tailscale.md), use a
separate Linux server with a fresh database and follow the grant and TLS
instructions there. The storage, browser and notification requirements
below apply to both deployments.

## Runtime

Provide:

- In broker mode, NATS 2.10 or newer with JetStream, reachable by hooks, server and native agents.
- In broker mode, an existing `OSHIOKI` stream covering `oshioki.request.>`,
  `oshioki.auth.>`, `oshioki.tool.request`, and `oshioki.uac.>`.
  The server repairs an older stream's subjects, but does not create a missing one.
- One active Oshioki server per SQLite database, with a persistent writable
  `OSHIOKI_STATE_PATH` and persistent VAPID key for Web Push.
- A trusted HTTPS origin reachable from enrolled browsers and hooks, serving
  the approval pages (`/r/:id`, `/a/:id`, `/t/:id`, `/u/:id`, `/enroll/:id`)
  and JSON APIs (including `/api/v1/requests/*`, `/api/v1/auth/*`,
  `/api/v1/tool-requests/*`, `/api/v1/uac/*`, and `/api/v1/browser/pending`).
  Set `OSHIOKI_ORIGIN=https://sudo.example.com` and
  `OSHIOKI_RP_ID=sudo.example.com`.
- Service supervision, backups, health monitoring, and a previous release for restore.

Each sudo host on the approval plugin lane needs Todd Miller's sudo 1.9 or
newer with approval-plugin support. sudo-rs, the default on Ubuntu 25.10
and later, cannot load the plugin. The installer refuses that lane there, and
refuses the passwordless rule while the `sudo-rs` package is installed at all.
See [supported sudo](install.md#supported-sudo).

The Debian package includes `oshioki-server.service`, running as user
`oshioki` with `/etc/oshioki/server.env`. Start it after provisioning its
environment and selected transport. A fresh package install enables the unit but does not
start it. An example environment ships under
`/usr/share/doc/oshioki/examples/server.env.example`.

Homebrew includes the server binary. Manage it through phone setup or your
own service supervisor. The repository also has a Compose development stack;
its credentials and plaintext networking are for tests.

## NATS network and roles

Use TLS for NATS outside loopback, with a certificate trusted by the client
and matching its hostname. Give the hook, agent, and server separate users.
The plaintext override is for development only.

Configure permissions for the traffic each role handles:

| Subjects/resources | Use and roles |
| --- | --- |
| `oshioki.request.>`, `oshioki.auth.>` | Encrypted requests from hooks (`oshioki-hook` publish; `oshioki-agent` and `oshioki-server` subscribe) |
| `oshioki.uac.>` | Encrypted Windows Desktop UAC requests (`oshioki-hook` publish; `oshioki-agent` and `oshioki-server` subscribe; `oshioki-tools` excluded) |
| `oshioki.verdict.*` | Decisions sent back to hooks |
| `oshioki.ack.*` | Device liveness acknowledgements |
| `oshioki.delivery.*` | Server delivery receipts for browser recipients |
| `oshioki.enrollment.*` | Pairing submissions and activation |
| `oshioki.device.>` | Device revocation and confirmation |
| JetStream stream `OSHIOKI` and durable `oshioki-server-v1` | Server consumption and startup repair |

**Keep enrollment intents and revocations private.** Allow only the server to
subscribe to `oshioki.enrollment.intent` and `oshioki.device.revoke.>`.
Exclude both from streams readable by other users, message tracing, and
payload logs. They carry the enrolling host’s reusable owner secret. The
server stores only its hash. Anyone who obtains the secret can manage those
server records. The hook still checks each approval against local pins.

`oshioki.enrollment.activation.>` never carries the host’s reusable owner
secret; updated hooks send a fresh single-use per-enrollment activation secret
whose SHA-256 hash was committed in the private enrollment intent. Even though
a native agent pairing over NATS subscribes to
`oshioki.enrollment.activation.<id>` to observe pairing completion, it never
sees the host’s reusable revocation secret. Still exclude
`oshioki.enrollment.activation.>` from streams readable by other users,
message tracing, and payload logs, and keep it server-only for subscribe in
browser-only deployments.

A shared hook login lets publishers fabricate prompts and read request
metadata including host, user and request ID. Native agents admit at most
four concurrent network requests per claimed host across command and
authentication requests. Six of eight slots are available to the network,
leaving two for local sockets. When a limit is reached, the agent holds up
to six additional requests for one retry after 250 milliseconds. If the
retry fails or the waiting list is full, the agent sends no acknowledgement
and the hook can fall back to a password. Changing claimed names can fill
all six network slots and delay prompts.
Enforcing sender identity at the broker requires per-host logins and
subject permissions.

This table describes the traffic each role needs.
Include the JetStream API and reply permissions required by the server's role.
Native agents receive requests over NATS; they do not need browser HTTP APIs.

Web Push is built in; ntfy is optional. Neither notifications nor infrastructure
logs may contain decrypted command/environment data. Web Push carries only
request identifiers. The push provider must resolve to public addresses,
even when the approval server is private. DNS64 with the well-known
`64:ff9b::/96` prefix is supported for public IPv4 providers.
ntfy may also carry the host, user and request URL.

## Verify and maintain

Check `/healthz`, enroll a device, then complete an approval from each host.
For phones, verify actual notification receipt and approval; health metadata
does not prove delivery.

Use [configuration](configuration.md) for runtime variables,
[update and restore](update.md) for rollout, and
[the runbook](../RUNBOOK.md#authentication-subject-upgrade) for stale NATS filters.
