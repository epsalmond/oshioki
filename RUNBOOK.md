# Diagnose and recover Oshioki

## Inspect the installation

On Debian/Ubuntu before sudo activation, use `/usr/share/oshioki/oshioki` and
`/usr/share/oshioki/install-oshioki-hook` (Homebrew: `oshioki` and
`install-oshioki-hook`; source: `scripts/install-oshioki-hook`).

```sh
sudo oshioki status
sudo oshioki test
sudo install-oshioki-hook --prelaunch-status       # plugin mode
sudo install-oshioki-hook --contextual-pam-status  # PAM mode
```

## No approval arrives

| Symptom | Check or fix |
| --- | --- |
| Local Mac shows no prompt | Check GUI login session, `com.oshioki.agent` LaunchAgent, and `~/.config/oshioki/agent.log`. |
| `Permissions Violation for Subscription` | Give the Mac agent its own `oshioki-agent` NATS credentials, not `oshioki-hook`. |
| Socket-only Mac ignores remote requests | Configure NATS credentials on the agent and restart it. |
| TLS connection refused | Use `tls://` outside loopback with a trusted hostname-matched certificate. |
| Phone cannot enroll or receive push | Check the [phone troubleshooting table](docs/phone-enrollment.md#keep-it-working). |
| Browser delivery receipt times out | Confirm the device is active in both `sudo oshioki status` and the server DB. |
| `User interaction is not allowed` | Run Mac setup from a logged-in GUI Terminal with an unlocked login keychain. |
| Old `local/local` NATS credentials | Re-run `oshioki-laptop-setup --local --reconfigure`. |

## Logs

```sh
# Linux hook audit logs
journalctl -t oshioki

# macOS hook audit logs
sudo log show --info --last 1h --predicate 'eventMessage BEGINSWITH "oshioki["'
```

Set `OSHIOKI_LOG=info` or `OSHIOKI_LOG=audit=info` in `/etc/oshioki/config.env`
for verbose hook stderr (caller `RUST_LOG` is ignored by sudo).

- Mac agent: `~/.config/oshioki/agent.log` (source installer: `~/Library/Logs/oshioki-agent.log`)
- Managed phone server: `journalctl -u oshioki-phone-server.service -u oshioki-phone-server-nats.service` on Linux (`/var/lib/oshioki/phone-server`), `/Library/Logs/Oshioki/phone-server` on macOS
- Windows service: `%ProgramData%\Oshioki\service.log`

## Re-pairing

Use only when an identity is lost or invalidated (e.g. after adding/removing a
Touch ID fingerprint). Replacing an identity changes its fingerprint on every
paired host.

Keep a root recovery shell open on affected hosts and stop the agent:

- **Server-paired Mac:** run `sudo oshioki enroll` on the first host, then
  `oshioki-agent pair - --label my-mac --force` on the Mac. Use ordinary `pair`
  (without `--force`) for all remaining hosts, then revoke the old fingerprint.
- **Socket-only Mac:** run `oshioki-agent init --force`, then
  `oshioki-laptop-setup --local`.

## Device management

| Command | Purpose |
| --- | --- |
| `sudo oshioki enroll` | Start enrollment (`--resume <id>` to resume). |
| `sudo oshioki pin <fingerprint>` | Fetch and pin a device record from the server. |
| `sudo oshioki pin-record <path>` | Pin an offline public device record. |
| `sudo oshioki revoke <fingerprint>` | Disable locally and revoke on the server. |
| `sudo oshioki watch` | Open browser pages for incoming requests. |

On macOS in plugin mode, disable the plugin before revoking the last device:

```sh
sudo install-oshioki-hook --disable-prelaunch
sudo oshioki revoke <fingerprint>
```

If a paired device was lost or stolen, disconnect the Mac from the network
before letting the approval time out to password fallback (otherwise someone
holding the device could sign a denial and block fallback). On Macs enforcing
smart cards (no password fallback), run both commands from a retained or
recovery root shell without `sudo`. See
[device revocation](docs/configuration.md#device-revocation) for ownership and
retry behavior.

## Restore ordinary sudo

From your retained root shell (omit `sudo` if already root):

```sh
# Approval plugin:
sudo install-oshioki-hook --disable-prelaunch

# Contextual PAM:
sudo install-oshioki-hook --disable-contextual-pam

sudo -V && sudo -k && sudo true
```

Identity and enrollments stay intact. On Debian/Ubuntu, move
`/etc/oshioki/install.env` to a private root backup before rolling back to very
old packages if you want to keep an inactive host on password sudo.

## Authentication subject upgrade

`oshioki-server` automatically repairs the `OSHIOKI` JetStream stream and
`oshioki-server-v1` consumer when adding new lanes (`oshioki.auth.>`,
`oshioki.tool.request`, `oshioki.uac.>`). If startup repair fails, pause
requests and update manually:

```sh
nats stream update OSHIOKI --subjects 'oshioki.request.>,oshioki.auth.>,oshioki.tool.request,oshioki.uac.>'
nats consumer rm OSHIOKI oshioki-server-v1
systemctl restart oshioki-server
```

External NATS per-role ACLs for Windows Desktop UAC (`oshioki.uac.>`):
`oshioki-hook` Publish; `oshioki-agent` and `oshioki-server` Subscribe;
`oshioki-tools` excluded. Reverse proxies must forward `/u/:id`,
`/api/v1/uac/*`, and `/api/v1/browser/pending?v=2`.

## Maintain the apt repository

Configure Actions secret `APT_SIGNING_PRIVATE_KEY` (signing subkey only) and
variable `APT_SIGNING_KEY_FINGERPRINT` (primary fingerprint). Trigger the
`release` workflow from `main` with `publish_apt_repository` enabled to rebuild
the apt index without cutting a new release. See [releases](docs/releases.md)
for key rotation and recovery.
