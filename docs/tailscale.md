# Browser approvals on Tailscale

| Goal | Setup | Runs on server |
| --- | --- | --- |
| Single Mac or Linux host | [Managed phone server](phone-enrollment.md) | Tailscale Serve, `oshioki-server`, loopback NATS |
| Codex / Claude Code only | [Managed server only](harness-approvals.md) | Same local services, no sudo changes |
| Multiple hosts, one Linux server | [Direct HTTPS](#direct-https) | `oshioki-server` + `tailscaled` (no NATS) |

Native Mac agents and Windows elevation (`osudo` and Desktop UAC) use NATS
rather than direct HTTPS.

## Direct HTTPS

Requesters send encrypted requests directly to the Linux server's Tailscale IP
over HTTPS. The server authenticates callers with Tailscale WhoIs and explicit
tailnet grants; hosts still verify the browser's passkey signature locally.

### 1. Add tailnet grants

Use a Linux server with kernel `tailscale0`, MagicDNS, and
[Tailscale HTTPS certificates](https://tailscale.com/docs/how-to/set-up-https-certificates)
(no reverse proxy or Tailscale Serve on this port). Add grants to your
[tailnet policy](https://tailscale.com/docs/reference/syntax/grants):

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

### 2. Start the Linux server

Install the [Debian package](install.md). Get the node's IP (`tailscale ip -4`)
and DNS name (`tailscale status --json` → `Self.DNSName`, without trailing dot),
then write `/etc/oshioki/server.env` (`0600`, root-owned) with a fresh database:

```dotenv
OSHIOKI_TRANSPORT=tailscale
OSHIOKI_STATE_PATH=/var/lib/oshioki/tailscale.sqlite3
OSHIOKI_LISTEN=100.64.0.7:18444
OSHIOKI_ORIGIN=https://node.example.ts.net:18444
OSHIOKI_RP_ID=node.example.ts.net
```

Allow `oshioki` to read Tailscale HTTPS certificates by setting
`TS_PERMIT_CERT_UID=oshioki` in `/etc/default/tailscaled` and restarting
`tailscaled`, then start the server:

```sh
sudo systemctl enable --now oshioki-server
```

Keep backups of the SQLite file and its sibling `vapid-private.pem` together.

### 3. Connect a requester

On a sudo host (use `oshioki-phone-setup` and `oshioki` on Homebrew):

```sh
origin=https://node.example.ts.net:18444
/usr/sbin/oshioki-phone-setup --direct --server-url "$origin" --check
/usr/sbin/oshioki-phone-setup --direct --server-url "$origin"
sudo /usr/share/oshioki/oshioki enroll
```

Finish [browser enrollment](phone-enrollment.md#2-enroll) and
[activate sudo](install.md#activate-a-manually-configured-sudo-host).

For **Codex or Claude Code tool approvals only** (no sudo changes):

```sh
origin=https://node.example.ts.net:18444
/usr/share/oshioki/oshioki approvals setup --profile work --tailscale --server-url "$origin"
```

Then [install the permission hooks](harness-approvals.md).

### Verify

- Check endpoint health: `oshioki-phone-setup --check --server-url "$origin"`
- Check requester grant: `curl --fail "$origin/api/v1/tailscale/sudo/check"` (or `tools/check`)
- Server logs: `journalctl -u oshioki-server`

### Test without a tailnet

Build release `oshioki` and `oshioki-server`, install Playwright Chromium
(`npm --prefix server/web ci`), and run `scripts/test-tailscale-direct` (add
`--pam` with release `oshioki-pam` for full container PAM verification).
