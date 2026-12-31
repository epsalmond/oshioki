# Browser approvals on Tailscale

Choose the path that fits the machines you already have.

| Where requests start | Setup | What runs on the server |
| --- | --- | --- |
| One Mac or Linux host | [Managed phone server](phone-enrollment.md) | Tailscale Serve, Oshioki and a private loopback NATS broker |
| A Codex or Claude Code account on that host | [Managed server only](harness-approvals.md) | The same local services, with separate tool credentials and no sudo changes |
| One or more machines using a separate Linux server | [Direct HTTPS](#direct-https) | Oshioki and the existing Tailscale daemon |
| One or more hosts, approved on a paired Mac | [Direct Mac](direct-mac.md) | Nothing. The Mac answers, with the broker as the next route |

Use the existing broker for Windows `osudo`, and for native Mac agents as the
route behind a direct Mac. An upgrade keeps those connections. Use a fresh
browser profile for direct HTTPS. Keep working sudo access while you test it.

## Direct HTTPS

A requester sends a sealed command, authentication or tool request to
the server. The server checks the connected peer with Tailscale's local
WhoIs API and checks that the host owns every destination enrollment.
The response stays open until the browser answers or the request expires.
The host verifies the decision against its original request and pinned
device. A network grant alone cannot authorize a command.

### 1. Give the machines access

Use a Linux server with the kernel `tailscale0` interface, MagicDNS and
[HTTPS certificates](https://tailscale.com/docs/how-to/set-up-https-certificates).
Use a separate requesting machine. Both it and the browser need direct
access to the server's Tailscale IP and HTTPS port. This listener relies on
the actual peer address. Keep reverse proxies, Serve, Funnel and other
forwarders off this port. A user-space Tailscale proxy cannot supply the
required interface.

Adapt these entries to your [tailnet policy](https://tailscale.com/docs/reference/syntax/grants).
Replace the sample tags and group with ones you control. The browser
needs network access. Give each requester only its required
[application capability](https://tailscale.com/docs/features/access-control/grants/grants-app-capabilities).
The `sudo` grant covers command approval and PAM authentication. The
`tools` grant covers the signed one-shot permission adapter.

```json
{
  "grants": [
    {
      "src": ["group:approvers", "tag:sudo-host", "tag:tools-host"],
      "dst": ["tag:approval-server"],
      "ip": ["tcp:18444"]
    },
    {
      "src": ["tag:sudo-host"],
      "dst": ["tag:approval-server"],
      "app": { "github.com/epsalmond/oshioki": [{ "sudo": true }] }
    },
    {
      "src": ["tag:tools-host"],
      "dst": ["tag:approval-server"],
      "app": { "github.com/epsalmond/oshioki": [{ "tools": true }] }
    }
  ]
}
```

Grants apply to the entire node. Give them only to machines you trust.
Keep separate profile directories and protect `owner.json` on each
requester. The server binds it to the stable node ID and the requested
scope. Copying that file to a different node cannot transfer ownership.
Keep the original node identity and a protected backup for revocation.

### 2. Start the Linux server

Install the [Debian package](install.md). Check `tailscale ip -4` and the
full DNS name in `tailscale status --json` under `Self.DNSName`. Remove
the trailing dot. Choose an unused port on this node and a fresh state
file. A populated NATS database cannot be converted to direct approvals.

Write `/etc/oshioki/server.env` as root with mode 0600, replacing both
sample addresses. Keep the same DNS name, port and state on upgrades.

```dotenv
OSHIOKI_TRANSPORT=tailscale
OSHIOKI_STATE_PATH=/var/lib/oshioki/tailscale.sqlite3
OSHIOKI_LISTEN=100.64.0.7:18444
OSHIOKI_ORIGIN=https://node.example.ts.net:18444
OSHIOKI_RP_ID=node.example.ts.net
```

The service account needs status, WhoIs and certificate access through
`/var/run/tailscale/tailscaled.sock`. On Debian, Tailscale supports
[delegating certificate access to a non-root service](https://tailscale.com/docs/integrations/web-servers/caddy/caddy-certificates)
with `TS_PERMIT_CERT_UID=oshioki` in `/etc/default/tailscaled`. This gives
the account access to the node's TLS private key. Check for an existing
delegation before changing it. Arrange independent access before restarting
the Tailscale daemon, especially over a remote session.

Start `oshioki-server.service` with `sudo systemctl enable --now oshioki-server`.
The server checks the node's name, address and port, binds to `tailscale0`,
and obtains and refreshes the certificate in memory. It waits up to a minute
for the daemon and interface at startup. If Tailscale replaces the interface,
Oshioki checks the node again before reopening the listener. The packaged
service retries a failed start after five seconds. A changed node address
or name needs attention. Keep the original browser origin and check the
server log before making changes.

Back up the server state and VAPID key together. See [server requirements](requirements.md)
for notification delivery and monitoring.

### 3. Connect a requester

Use Oshioki 0.8.0 or later on the server and requester. Replace the example
origin everywhere below. On Debian or Ubuntu, from a regular user account,
verify the HTTPS endpoint and this node's sudo grant before changing any files.

```sh
origin=https://node.example.ts.net:18444
/usr/sbin/oshioki-phone-setup --direct --server-url "$origin" --check
```

To set up sudo on a fresh requester, run the following commands. On a Mac,
use `oshioki-phone-setup` and `oshioki` from Homebrew.

```sh
/usr/sbin/oshioki-phone-setup --direct --server-url "$origin"
sudo /usr/share/oshioki/oshioki enroll
```

Finish [browser enrollment and verification](phone-enrollment.md#2-enroll).
Test approval and denial, then follow the host activation steps there.
Setup refuses to move paired native agents or existing broker enrollments
to the new transport. Keep existing hosts on their working configuration.

For **tool approvals only**, skip sudo setup. From the account that runs
Codex or Claude Code, use the `tools` grant and a separate profile.

```sh
origin=https://node.example.ts.net:18444
/usr/share/oshioki/oshioki approvals setup --profile work --tailscale --server-url "$origin"
```

Then [install the permission hook](harness-approvals.md).

### Check a connection

- From a browser's network, `oshioki-phone-setup --check --server-url "$origin"`
  checks the certificate, origin and relying party without credentials or changes.
- From the requester, `curl --fail "$origin/api/v1/tailscale/tools/check"`
  checks the tool grant. Use `sudo/check` for a sudo host. A forbidden response
  means the peer or its grant could not be verified. Check the source tag,
  destination and app capability on that specific node.
- If the service cannot start, check `journalctl -u oshioki-server` for
  certificate permission, address, interface or state mismatches. Keep the
  existing state file intact. A new identity needs fresh enrollment.
- A healthy server and a valid grant do not prove notification delivery.
  Use a test request and complete the passkey prompt on the intended device.

### Test without a tailnet

On Linux, build the release hook and server, run `npm --prefix server/web ci`
and install Playwright Chromium. Run `scripts/test-tailscale-direct` as a
regular user with Docker Compose 2.36 or later and OpenSSL. The test creates
an isolated bridge, a disposable CA and a simulated Tailscale local API.
It uses real HTTPS, the normal binaries and a virtual WebAuthn authenticator.
No host trust store or live tailnet is changed.

For the full test, also build `oshioki-pam` in release mode and run
`scripts/test-tailscale-direct --pam`. An Ubuntu container configures
direct HTTPS, enrolls the browser and installs the PAM module. It checks
that `sudo id -u` needs a password before installation and after revocation,
and returns zero with a verified browser assertion in between.
