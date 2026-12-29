# Diagnose and recover Oshioki

For first-time setup, use [installation](docs/install.md),
[local sudo](docs/local-sudo.md), [remote sudo](docs/remote-sudo.md), or
[phone enrollment](docs/phone-enrollment.md).
For an upgrade, use [update and restore](docs/update.md).

## Inspect the installation

Host commands read root-owned state under `/etc/oshioki`. Before activation
on Debian or Ubuntu, use `/usr/share/oshioki/oshioki` in place of `oshioki`,
for example `sudo /usr/share/oshioki/oshioki status`.

```sh
sudo oshioki status
sudo oshioki test
```

`status` reports authentication mode and enrolled devices. `test` sends a
synthetic command-approval request; it does not exercise the PAM stack.

The installer is `install-oshioki-hook` on Homebrew,
`/usr/share/oshioki/install-oshioki-hook` on Debian, and
`scripts/install-oshioki-hook` in a checkout. The installer runs under
`/bin/bash -p` with `PATH` pinned to standard system directories; on macOS
or from a checkout, prefer a trusted, root-owned copy for direct `sudo`
maintenance (see [what setup verifies](docs/install.md#what-setup-verifies)):

```sh
sudo install-oshioki-hook --prelaunch-status
sudo install-oshioki-hook --contextual-pam-status
```

Use the check for the installed mode. PAM status must report every check as
OK, including the installed module's checksum. A PAM entry without its module
is a broken installation. Missing checksums are a failure, not a skipped check.

## No approval arrives

| Symptom | Check or recovery |
| --- | --- |
| Local Mac shows no prompt | Verify the graphical session, agent service, socket path, and log; see [Mac approvals](docs/mac-approvals.md). |
| `Permissions Violation for Subscription` | Give the agent its own NATS role, not the hook's credentials. |
| Socket-only configuration cannot reach remote requests | Configure the agent's NATS environment and restart it. |
| TLS connection refused | Use `tls://` outside loopback with a trusted, hostname-matched certificate. |
| Phone cannot enroll or receive push | Use the [phone troubleshooting table](docs/phone-enrollment.md#keep-it-working). |
| Browser delivery receipt times out | Check that the device is active in both the host registry and server records. |
| `User interaction is not allowed` | Run Mac setup in a logged-in graphical session with its login keychain unlocked. |
| Old `local/local` NATS placeholder credentials | Re-run `oshioki-laptop-setup --local --reconfigure`. |

The hook can try a configured Unix socket before NATS. A socket-only host omits
`NATS_URL`. A socket answer that fails signature/protocol validation is not a
reason to retry through another transport; see [transports](docs/transports.md).

## Logs

The hook writes progress and errors to stderr and audit events to `authpriv`:

```sh
# Linux
journalctl -t oshioki

# macOS
sudo log show --info --last 1h --predicate 'eventMessage BEGINSWITH "oshioki["'
```

For hook terminal diagnostics, set `OSHIOKI_LOG=info` or
`OSHIOKI_LOG=audit=info` in `/etc/oshioki/config.env`.
The sudo path ignores caller-controlled `RUST_LOG`.

Laptop setup logs the agent to `~/.config/oshioki/agent.log`; the source
Mac installer uses `~/Library/Logs/oshioki-agent.log`. Phone server logs and
state are under `~/.local/share/oshioki/phone-server`.

## Re-pairing

Use this only for a lost or invalid identity, such as a Touch ID fingerprint
change. Re-pairing changes the device fingerprint on **every** host it serves.

Keep a root recovery shell on affected hosts and stop the agent before replacing
its identity. For a server-paired Mac, start a fresh `sudo oshioki enroll` on the
host, then on the Mac:

```sh
oshioki-agent pair - --label my-mac --force
```

Paste the invitation at the prompt. Check the kind and type the first 12
characters of the Mac fingerprint on the host. Cancelling spends the
invitation. Use ordinary `pair` (without `--force`) for each remaining host.
Restart the agent, verify the new device, and revoke the old fingerprint on
each host.

For a socket-only Mac, use `oshioki-agent init --force`, then re-run
`oshioki-laptop-setup --local` to pin the replacement.
Do not delete `agent.json` as an upgrade step.

## Device management

| Host command | Purpose |
| --- | --- |
| `sudo oshioki enroll` | Start enrollment. |
| `sudo oshioki enroll --resume <id>` | Resume before fingerprint confirmation starts. |
| `sudo oshioki pin <fingerprint>` | Fetch a public device record from the server and pin it. |
| `sudo oshioki pin-record <path>` | Pin an offline public record. |
| `sudo oshioki revoke <fingerprint>` | Disable locally, then request server revocation. |
| `sudo oshioki watch` | Open browser pages for incoming requests. |

On macOS, before revoking the last hardware device with the managed
passwordless rule, disable the approval plugin and its rule together.
The same order applies when removing the last device from a plugin
installation that already asks for passwords.

```sh
sudo install-oshioki-hook --disable-prelaunch
sudo oshioki revoke <fingerprint>
```

The first command restores ordinary sudo and keeps the hook and registry
available. The second can leave the registry empty without affecting sudo.
If the device was lost or stolen, let the approval request expire, then
enter your password. Someone holding the device can still deny the request,
which also ends the password fallback, so disconnect the Mac from the network
first. Macs that enforce smart cards or have a customized `login` service
have no password fallback. There, use a retained or recovery root shell and
omit `sudo` on both commands.
On Linux you can revoke directly. Interactive sudo falls back to a
password when no eligible device remains.

To complete [revocation](docs/configuration.md#device-revocation), configure
hook-role NATS credentials and a reachable server. On a socket-only host
the command can exit with an error after disabling the device locally.
Check `sudo oshioki status` for `active=false`. The fingerprint cannot be
pinned again while revocation is pending. Retry the same command when the
server is reachable.

## Restore ordinary sudo

Use the root shell retained before installation if normal sudo is unavailable.
Run only the command for the mode being removed, using your installer path:

```sh
# Contextual PAM:
sudo install-oshioki-hook --disable-contextual-pam

# Approval plugin:
sudo install-oshioki-hook --disable-prelaunch

sudo -V
sudo -k
sudo true
```

In an existing root shell, omit `sudo`. Verify normal password authentication
before closing that shell. The PAM removal checks that no service still names
the module before unlinking it. Plugin removal also removes its coupled
sudoers rule. These operations retain identity and enrollment state.

When re-running `--prelaunch` directly from a root shell (where `SUDO_USER` is
unset) on a host with an existing managed `/etc/sudoers.d/oshioki` rule, the
installer refuses to drop or reassign the rule unless you either set
`OSHIOKI_SUDO_USER=<user>` to keep it or pass `--allow-sudo-user-change` with
`--prelaunch` (without `--refresh-only`) to intentionally reassign or remove it.

On Debian and Ubuntu, keep the root shell open through any package changes.
To keep an inactive host on ordinary sudo through a rollback or reinstall,
move `/etc/oshioki/install.env`, if present, to a new private root-only backup
outside `/etc/oshioki` before changing packages. This also suspends automatic
hook refresh and any pending PAM opt-in. Older packages can otherwise
reactivate sudo integration from retained enrollment. Check root's `sudo -V`,
`visudo -c`, the absence of the managed sudoers rule and the PAM entries,
then test a fresh password login with `sudo -k` and `sudo true` from a second
terminal as the ordinary user. Restore the file only when ready to resume
setup. Check for a newly generated file before restoring an old copy.
Review [package update behavior](docs/update.md#debian-or-ubuntu).

## Authentication subject upgrade

The server repairs an existing `OSHIOKI` stream and durable consumer when
adding newer lane subjects (`oshioki.auth.>`, `oshioki.tool.request`,
`oshioki.uac.>`) to an older deployment. It cannot start without the stream
or permission to repair it.

If startup repair fails, pause requests and inspect the stream and durable:

```sh
nats stream info OSHIOKI
nats consumer info OSHIOKI oshioki-server-v1
```

The stream must cover `oshioki.request.>`, `oshioki.auth.>`,
`oshioki.tool.request`, and `oshioki.uac.>`; a broader `oshioki.>` already
covers all of them. Preserve unrelated subjects. For a stream that previously
held only command and authentication requests, the repair is:

```sh
nats stream update OSHIOKI --subjects 'oshioki.request.>,oshioki.auth.>,oshioki.tool.request,oshioki.uac.>'
nats consumer rm OSHIOKI oshioki-server-v1
systemctl restart oshioki-server
```

On external NATS brokers with per-role ACLs, widen permissions for
`oshioki.uac.>` before upgrading agents or Windows hosts:

| NATS role | `oshioki.uac.>` permission |
| --- | --- |
| `oshioki-hook` | Publish |
| `oshioki-agent` | Subscribe |
| `oshioki-server` | Subscribe |
| `oshioki-tools` | None (excluded) |

When troubleshooting Windows Desktop UAC over HTTPS/reverse proxies, verify
that `/u/:id` and `/api/v1/uac/*` (plus `/api/v1/browser/pending?v=2`) reach
`oshioki-server` cleanly.

Use the deployment's administrative NATS credentials. Deleting the durable
can lose in-flight deliveries; perform it with requests paused. Verify all
consumer filters after restart. See the [compatibility contract](docs/compatibility.md).

## Maintain the apt repository

Set the repository's Actions secret `APT_SIGNING_PRIVATE_KEY` to the
ASCII-armored export of the repository signing subkey, with no usable primary
private key. Set Actions variable `APT_SIGNING_KEY_FINGERPRINT` to the full
primary fingerprint. Keep protected backups and renew the keys before expiry.

The `github-pages` environment allows deployments from the default branch for
rebuilds and from `v*` tags for releases. From v0.4.1, the release job also
uses this APT signer to bind package and checksum hashes to a verified SSH
source tag in `RELEASE-PROVENANCE.json.asc`. The repository builder verifies
that signature and source identity before signing an index. It retains
verified versions from v0.4.1 onward and excludes earlier unsigned-provenance
packages, drafts and prereleases. See [release and recovery](docs/releases.md)
for the SSH signer fingerprint, tag creation, rotation and emergency steps.

To rebuild verified releases, run the `release` workflow from the default
branch with `publish_apt_repository` enabled. This does not create a release;
the deployment summary reports the signing fingerprint. For a signing-subkey
rotation, update the Actions secret and republish the public keyring. Replacing
the primary key requires publishing its new fingerprint and coordinating a
client keyring rollover.
