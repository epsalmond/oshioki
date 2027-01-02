# Approve sudo from a phone or desktop browser

Run setup and enrollment on the host whose `sudo` the browser will approve.
Any browser supporting WebAuthn with user verification works (Face ID,
Touch ID, PIN, or security key). Enroll only on a server you trust—see
[browser approval trust](../SECURITY.md#who-you-trust-for-browser-approvals).

## 1. Make the server reachable

[Install Oshioki](install.md) and pick a deployment:

| Setup | Needs |
| --- | --- |
| **Managed local server (Tailscale)** | `oshioki-server`, `nats-server`, Python 3, Tailscale on host and phone |
| **[Direct Tailscale HTTPS](tailscale.md#direct-https)** | Separate Linux approval server with a `sudo` grant; jump to step 2 after connecting |
| **Existing HTTPS + NATS server** | Reachable HTTPS origin and host-role NATS credentials |

Set the helper path (`PHONE_SETUP=oshioki-phone-setup` on Homebrew,
`PHONE_SETUP=/usr/sbin/oshioki-phone-setup` on Debian/Ubuntu, or
`./scripts/oshioki-phone-setup` from source).

**Managed Tailscale Serve** (install `nats-server` first; on macOS, `brew install nats-server`):

```sh
"$PHONE_SETUP" --check
"$PHONE_SETUP"
```

This runs a root-managed local server and JetStream broker under the `oshioki`
(`_oshioki` on macOS) service account and exposes HTTPS over Tailscale Serve on
port `18444` (override with `--https-port`). Use `--status` to inspect health
or `--uninstall` (`--purge` to also delete state) to remove it.

**Existing HTTPS + NATS server** (put `NATS_URL`, `NATS_USER`, `NATS_PASS` in a
`0600` file):

```sh
"$PHONE_SETUP" --server-url https://sudo.example.com --nats-config /path/to/hook-nats.env
```

> **Tailscale Serve trust note:** On Linux, do not set the guarded account as
> Tailscale's `--operator`. On macOS, the Tailscale GUI lets the logged-in user
> control Serve, so run the approval server on a separate host (or use native
> Mac Touch ID) when guarding macOS `sudo`.

### Rotate an existing host's NATS credentials

Keep a second root shell open while rotating:

1. Back up `/etc/oshioki/{config.env,install.env}` (and for managed brokers,
   `/etc/oshioki-phone-server/{credentials.json,nats.conf}` on Linux or
   `/Library/Application Support/Oshioki/phone-server/etc/` on macOS).
2. For a **managed broker**, update both `hook_pass` in `credentials.json`
   (`0600`) and the `oshioki-hook` password in `nats.conf` (`0640`), then
   restart NATS (`sudo systemctl restart oshioki-phone-server-nats.service` or
   `sudo launchctl kickstart -k system/com.oshioki.phone-server.nats`). For an
   **external broker**, create the new hook user and keep the old account
   active until the replacement is verified.
3. Update `NATS_USER` / `NATS_PASS` in `/etc/oshioki/config.env` and
   `/etc/oshioki/install.env` (keeping `0600` root ownership).
4. Verify with `sudo oshioki test` and `sudo -k && sudo true` before retiring
   the old account.

## 2. Enroll

Run on the host (use `/usr/share/oshioki/oshioki` on Debian before activation;
the URL expires in 5 minutes):

```sh
sudo oshioki enroll
```

On iPhone or iPad, add the web app to your Home Screen first so Web Push works:

1. Open `https://<your-origin>/setup` in Safari → **Add to Home Screen**
   (**Open as Web App** enabled).
2. Launch Oshioki from the Home Screen, paste the complete `/enroll/...#secret`
   URL, and create a passkey.
3. Verify the device kind shows `webauthn` on the host, then type the
   12-character fingerprint from the phone into the host terminal.
4. Tap **Enable notifications** if you want Web Push. (Without push, open
   `/setup` and tap **Refresh** to see pending requests.)

To approve multiple hosts from one browser app, point them at the same HTTPS
origin and backend, then tap **Add an enrollment** for each host.

## 3. Activate and verify

```sh
sudo oshioki status
sudo oshioki test
```

Approve and deny a test request, then
[activate sudo on the host](install.md#activate-a-manually-configured-sudo-host)
and run `sudo -k && sudo true`.

## Keep it working

Managed phone server paths and services:

| Platform | Config | State | System services |
| --- | --- | --- | --- |
| Linux | `/etc/oshioki-phone-server` | `/var/lib/oshioki/phone-server` | `oshioki-phone-server-nats.service`, `oshioki-phone-server.socket`, `oshioki-phone-server.service` |
| macOS | `/Library/Application Support/Oshioki/phone-server/etc` | `/Library/Application Support/Oshioki/phone-server/state` | `com.oshioki.phone-server.nats`, `com.oshioki.phone-server.server` |

- Keep the origin hostname stable—passkeys are bound to `OSHIOKI_RP_ID`.
- Revoking a lost phone on its enrolling host disables only that enrollment;
  other enrollments on the same browser keep working ([device revocation](configuration.md#device-revocation)).
- If browser storage is cleared and push registration can't reclaim the old
  endpoint, use **Replace notification subscription** in `/setup`.

| Problem | Next step |
| --- | --- |
| URL expired | Re-run `sudo oshioki enroll`. |
| Phone cannot connect | Check tailnet connectivity and HTTPS certificate on the origin. |
| Enrolled but no push | Re-tap **Enable notifications** in the Home Screen app; `/healthz` alone doesn't prove delivery. |
| Notification ownership unavailable | Use **Replace notification subscription** in `/setup`. |
| Server confirmation timed out | Check `sudo oshioki status` before retrying; re-enroll once the server is healthy. |

For local development only, `oshioki enroll --allow-localhost` allows a
localhost origin.
