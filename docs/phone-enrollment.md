# Approve sudo from a phone or desktop browser

Run setup and enrollment on the host whose sudo the phone will approve.
The browser opens an HTTPS link. Use a browser that supports WebAuthn
with user verification. Your device can offer Face ID, a fingerprint, a
PIN or a security key with user verification. Oshioki cannot require one
particular biometric. Enroll only on a server whose operator and web
code you trust. See [browser trust](architecture.md#browser-approval-trust).

## 1. Make the server reachable

[Install Oshioki](install.md). Choose one setup:

| Setup | Prerequisites |
| --- | --- |
| Tailscale (managed local server) | Python 3, `oshioki-server`, `nats-server`, Tailscale running on the host, and the phone on the same tailnet |
| [Direct Tailscale HTTPS](tailscale.md#direct-https) | A separate Linux server and an explicit `sudo` grant for this requester. Follow the direct setup guide, then continue at step 2. |
| Existing HTTPS server | An Oshioki origin trusted and reachable by host and phone, plus this host's NATS credentials |

Run the helper as your normal user. On Debian or Ubuntu, `/usr/sbin` may
be missing from your `PATH`. Set the helper path in the shell you will use
for setup.

```sh
PHONE_SETUP=/usr/sbin/oshioki-phone-setup
```

For Homebrew, use `PHONE_SETUP=oshioki-phone-setup`. From the root of a
source checkout, use `PHONE_SETUP="$PWD/scripts/oshioki-phone-setup"`.

Setup and activation check `/usr/bin/python3` before changing files or services.
On macOS, the Python interpreter that runs as root is only as trustworthy
as the selected developer tools. Use `xcode-select -p` to check the selected
directory and install or select trusted Command Line Tools if needed.
The [setup check](install.md#what-setup-verifies) covers the script and the
exact configuration prepared for this run. The broker password stays out
of the command line.

For managed Tailscale Serve, install NATS if needed (on macOS, `brew install nats-server`).
Check the prerequisites and review the proposed configuration.

```sh
"$PHONE_SETUP" --check
```

If the check succeeds, run setup in the same shell.

```sh
"$PHONE_SETUP"
```

Setup starts a root-managed local server and JetStream broker on loopback under
a dedicated unprivileged service account (`oshioki` on Linux, `_oshioki` on
macOS) and publishes HTTPS through Tailscale Serve on port 18444 by default.
Serve takes that port for **all tailnet traffic to this host**, not only its
`*.ts.net` name. Setup refuses an unrelated Serve configuration or an existing
TCP listener on the chosen port, verifies listener ownership by UID before
trusting the broker, server, or Tailscale Serve, and stops if it cannot inspect
listeners. On Linux it configures systemd system units; on macOS it configures
system LaunchDaemons.

Run `"$PHONE_SETUP" --status` (or `sudo "$PHONE_SETUP" --status` for full
listener UID verification) to inspect managed paths, service status, binary
paths, migration state, and health. Run `"$PHONE_SETUP" --uninstall` to stop
and remove the managed system services and verified Tailscale Serve route while
preserving SQLite/NATS state and `/etc/oshioki`; add `--purge` to also remove
managed phone-server config, copied binaries, logs, and state.

Choose another free port with `--https-port <port>` if needed. You can request
`--https-port 443`, but Serve will intercept port 443 for every tailnet client;
setup refuses if another process already listens there. Use `--server-url`
with your existing HTTPS proxy when that proxy should keep serving the phone.

To check an existing endpoint without changing files or using broker
credentials, run `"$PHONE_SETUP" --check --server-url https://sudo.example.com`.
It checks HTTPS, the origin and the relying-party ID. For an existing
broker-backed server, put `NATS_URL`, `NATS_USER`, and `NATS_PASS` in a
mode-600 file and run the following command.

```sh
"$PHONE_SETUP" --server-url https://sudo.example.com --nats-config /path/to/hook-nats.env
```

That option configures the host without starting services. The server's
`OSHIOKI_ORIGIN` must match the HTTPS URL and `OSHIOKI_RP_ID` its hostname.
See [server requirements](requirements.md) if you operate that deployment.

### Managed Tailscale Serve trust boundary

Managed local setup isolates the Oshioki server, NATS broker, configuration,
and state from the guarded user account, while relying on Tailscale Serve for
HTTPS ingress. Note two platform limits on who can modify Tailscale Serve:

- **Linux:** Do not set the guarded account as Tailscale's `--operator`
  (`sudo tailscale set --operator=""`), because a Tailscale operator can
  re-point Tailscale Serve without `sudo`. Setup checks Tailscale preferences
  on Linux and prints a warning if the invoking account is configured as the
  Tailscale operator.
- **macOS:** The Tailscale GUI app (App Store or Standalone) grants the
  logged-in user direct control over Tailscale Serve, and Homebrew or app
  bundle paths do not provide a strictly root-owned `tailscale` CLI. On first
  setup, check the `--origin` URL in the `sudo` approval prompt. When guarding
  macOS `sudo` with browser approval, run the approval server on a separate
  host (or use native Mac Touch ID / Secure Enclave approvals).

### Rotate an existing host’s NATS credentials

Phone setup preserves the broker and credentials of a paired host. It
refuses to replace either, even when only the password changed. Keep an
independent administrator session open and keep the old hook account working
until you have verified its replacement.

For an external broker:

1. Give the new account the existing hook permissions on the same broker.
   Keep the server, agent and tool accounts separate. Check the new
   credentials with `"$PHONE_SETUP" --check --server-url https://sudo.example.com --nats-config /path/to/hook-nats.env`, using your actual origin.
2. Back up the host’s [configuration files](configuration.md) securely.
   As root, update `NATS_USER` and `NATS_PASS` in `/etc/oshioki/config.env`
   and in `/etc/oshioki/install.env` if present. Preserve the other settings,
   ownership and permissions. Avoid putting passwords in commands or logs.
   Leave the device registry, owner key, broker URL and browser origin intact.
3. Test a new approval and a denial from a second terminal. If either fails,
   restore both configurations and test again. Retire the old account only
   after every host that used it has switched successfully.

For the root-managed local phone broker (for example after migrating from
`0.8.0`):

1. Back up `/etc/oshioki/{config.env,install.env}` and the managed broker
   config (`/etc/oshioki-phone-server/{credentials.json,nats.conf}` on Linux,
   or `/Library/Application Support/Oshioki/phone-server/etc/{credentials.json,nats.conf}`
   on macOS) privately as root.
2. Generate a fresh URL-safe password (for example
   `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`), update
   `hook_pass` in `credentials.json` (`0600`) and the `oshioki-hook` password
   in `nats.conf` (`0640`), then restart the managed NATS service
   (`sudo systemctl restart oshioki-phone-server-nats.service` on Linux, or
   `sudo launchctl kickstart -k system/com.oshioki.phone-server.nats` on macOS).
3. Update `NATS_PASS` in `/etc/oshioki/config.env` and `/etc/oshioki/install.env`
   (if present) to the same new password while preserving `0600` root ownership
   and all other settings.
4. Verify with `sudo oshioki test` and a real `sudo -k && sudo true` from a
   second terminal before closing your backup administrator session.

## 2. Enroll

On a fresh Debian or Ubuntu package install, run
`sudo /usr/share/oshioki/oshioki enroll`. Once the hook is on `PATH`, or
with Homebrew, run the following command.

```sh
sudo oshioki enroll
```

Keep that command running. The printed URL expires after five minutes.

On iPhone or iPad, use a [Home Screen web app](https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/) for Web Push.

1. In Safari, open `/setup` on your Oshioki HTTPS origin (for example,
   `https://sudo.example.com/setup`). Choose **Add to Home Screen** and leave
   **Open as Web App** enabled.
2. Launch Oshioki from the Home Screen. Paste the **complete** enrollment URL,
   including its `#secret` fragment, and tap **Continue**.
3. On **Enroll this browser**, tap **Continue** again. Follow the prompts to
   create and use a passkey. If you cancel, tap **Continue** to retry while
   the URL is still valid.
4. Check that the host shows `webauthn` and that you trust the phone and
   browser. Type the three groups of four characters from the phone on the
   host. Keep the case. Spaces are optional. You have three attempts until
   the last 15 seconds of the invitation. If the kind is wrong or the phone
   shows no fingerprint, press Enter to cancel. Update an older server
   before getting a new invitation.
5. After activation, tap **Enable notifications** if you want Web Push.

Other supported browsers can open the enrollment URL directly. Enroll each
browser profile separately. An enrollment completed in a Safari tab may not
be available to the Home Screen app; use a fresh URL in the app if necessary.
If notifications are unavailable, open `/setup` in the enrolled browser
and tap **Refresh** under **Requests**. The list shows pending requests,
their type and expiry. Open a request to decrypt it on your device. Check
the command or input and the requesting host before you approve. If you
cancel the passkey prompt, you can try again until the request expires.

To approve requests from several hosts in one installed app, configure those
hosts to use the **same HTTPS origin and Oshioki backend**. Use either
one broker or one direct server. Choose **Add an enrollment** and repeat
enrollment from each host inside that same installed app. Every enrollment keeps its own bearer, passkey,
and decryption key; notifications use one browser subscription for all saved
enrollments. Adding an enrollment to an app with notifications enabled registers
it automatically without another permission prompt. Enable notifications retries
registration for all saved enrollments and reports any partial failures.

Independent backends or HTTPS origins remain separate browser installations.
This feature does not synchronize enrollment credentials or browser notification
state between origins, browser profiles, or phones.

Refresh or reopen the app to load the current browser code before using several
enrollments. An older open app can still replace its subscription when switching
enrollments. If the server does not advertise multi-enrollment support, update it
first; the current app preserves existing notification settings until then.

## 3. Activate and verify

On the host, confirm the device and send a test:

```sh
sudo oshioki status
sudo oshioki test
```

Use the full hook path above if it is not installed yet. Confirm that the phone
opens the request and completes approval. With push enabled, check the
notification and tap it to open the request. Also try a denial and check
that the host rejects it.

Then [activate sudo on the host](install.md#activate-a-manually-configured-sudo-host)
and approve a real `sudo true`. Setup configures reachability; enrollment and
activation are separate steps.

## Keep it working

The phone must reach the same HTTPS origin when a notification is tapped.
Both Tailscale setups require an active tailnet connection. Keep the hostname
stable: passkeys are scoped to the RP ID. Do not substitute `localhost`;
on the phone it refers to the phone itself.

[Revoking an enrollment](configuration.md#device-revocation) on its owning
host with the original owner file disables only that identity's notification
membership and request access. Other saved enrollments keep the shared browser
subscription and continue to receive and approve their own requests. A generic
notification already in flight may still arrive after revocation; it does not
grant access to the revoked identity's request.

The current app automatically migrates an existing single-enrollment notification
subscription using its recorded original enrollment, even when a different
enrollment is displayed. It preserves the endpoint and the other saved keys.
Notification setup requires browser Web Locks support to coordinate tabs; an
unsupported browser preserves existing registrations and shows the prerequisite.

The app stores a random notification capability in origin-local IndexedDB. It
only proves control of the push endpoint and cannot fetch or approve requests.
If that storage is lost, or the original enrollment can no longer claim an old
subscription, the app preserves the existing endpoint and offers **Replace
notification subscription**. That explicit action unsubscribes the inaccessible
endpoint, creates a fresh one, and registers the enrollments still saved in the
app. Re-enroll first if the enrollment credentials themselves were also lost.
Clearing browser storage is not a way to transfer endpoint ownership.

Managed system configuration, state, and service files live under:

| Platform | Config (`0750`) | Runtime state (`0700`) | Root-owned binaries | System services |
| --- | --- | --- | --- | --- |
| Linux | `/etc/oshioki-phone-server` | `/var/lib/oshioki/phone-server` | Validated system path or `/opt/oshioki/phone-server/bin` | `oshioki-phone-server-nats.service`, `oshioki-phone-server.socket`, `oshioki-phone-server.service` |
| macOS | `/Library/Application Support/Oshioki/phone-server/etc` | `/Library/Application Support/Oshioki/phone-server/state` | `/Library/Application Support/Oshioki/phone-server/bin` | `com.oshioki.phone-server.nats`, `com.oshioki.phone-server.server` (`/Library/LaunchDaemons`, `Sockets` held by `launchd`, logs in `/Library/Logs/Oshioki/phone-server`) |

The invoking user retains only `~/.local/share/oshioki/phone-server/requester.env`
(`0600`) for unprivileged tool approvals. The default ports are NATS 14222,
HTTP 18443, and Tailscale HTTPS 18444, configurable with `--nats-port`,
`--server-port`, and `--https-port`. On Linux, `oshioki-phone-server.socket`
holds `127.0.0.1:<server-port>` in PID 1 across restarts and package upgrades;
on macOS, `launchd` holds the same socket via the LaunchDaemon `Sockets`
dictionary. Re-run setup after a package update if binaries were copied or to
migrate an earlier `0.8.0` user-level setup.
Existing phone setup state keeps its recorded browser origin; setup refuses an
origin change because passkeys and browser enrollment data are scoped to that
origin.

When re-running setup on a host with a `0.8.0` user-level installation under
`~/.local/share/oshioki/phone-server`, setup leaves the legacy user services
running during the `sudo` approval prompt so phone-only accounts can approve
the migration. After `sudo` succeeds, root stops the legacy user services,
copies and integrity-checks `state.sqlite3` (including WAL and
`state.pre-v*.sqlite3` snapshots), `vapid-private.pem`, and the JetStream store
into the system state directory, rotates the internal `server_pass`, preserves
`hook_pass` so paired sudo hooks and rollback stay intact, and starts the new
system services and socket. The unprivileged post-step then archives the legacy
user units (`*.migrated-<timestamp>`) and writes a `MIGRATED-TO-SYSTEM` marker,
leaving the legacy directory intact as a rollback backup. Because `hook_pass`
was readable by the invoking user under `0.8.0`, rotate it after migration
following
[Rotate an existing host’s NATS credentials](#rotate-an-existing-hosts-nats-credentials).

On Linux, check or restart the managed system units with:

```sh
sudo systemctl status oshioki-phone-server-nats.service oshioki-phone-server.socket oshioki-phone-server.service
sudo systemctl restart oshioki-phone-server.service
```

On macOS, inspect the LaunchDaemons in the `system` domain:

```sh
sudo launchctl print system/com.oshioki.phone-server.nats
sudo launchctl print system/com.oshioki.phone-server.server
```

Because these run as system services, approvals keep working across user login
and logout without user-session lingering. Use an always-on server if approvals
must work while a laptop sleeps.

| Problem | Next step |
| --- | --- |
| URL expired | Run enrollment again; its lifetime cannot be extended. |
| Host preflight fails | Restore server health, HTTPS trust, and matching origin/RP ID first. |
| Host succeeds but phone cannot connect | Check the phone's network and tailnet access. |
| Enrolled but no notifications | Check permission and registration for all saved enrollments in the installed app; `/healthz` alone does not prove delivery. |
| Some enrollments need attention | Retry Enable notifications; confirm each enrollment is still active. Successful registrations remain saved. |
| Notification ownership unavailable | Use the app's explicit Replace notification subscription action after checking that the desired enrollments are saved. |
| Server needs an update | Update the shared backend and refresh the app before enabling multi-enrollment notifications. |
| Server confirmation timed out | Check the host’s status before retrying. With NATS the device may already be pinned. Direct Tailscale keeps the original list until confirmation. Once the server is healthy, enroll a fresh credential if needed. |

Local browser development can use `oshioki enroll --allow-localhost`; that
does not make the URL reachable from a phone.
