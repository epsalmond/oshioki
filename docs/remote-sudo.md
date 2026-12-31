# Approve remote sudo from a Mac

Run sudo on the **host** (server or VM); review and approve it on the **Mac**.
The Mac can use the same identity for local and remote sudo.

You need an Oshioki HTTPS server and a TLS NATS broker reachable by both
machines. The deployment supplies separate hook and agent credentials;
see [server requirements](requirements.md). For a phone instead, use
[phone enrollment](phone-enrollment.md).

## 1. Configure the host

[Install Oshioki](install.md). Create its root-owned configuration:

```sh
sudo install -d -m 0750 /etc/oshioki
sudo install -m 0600 /dev/null /etc/oshioki/install.env
sudoedit /etc/oshioki/install.env
```

For a new host, enter:

```text
OSHIOKI_ORIGIN=https://sudo.example.com
OSHIOKI_RP_ID=sudo.example.com
NATS_URL=tls://nats.example.com:4222
NATS_USER=oshioki-hook
NATS_PASS=<host-role-password>
```

For an existing host, edit its existing file rather than recreating it.
Use the installer path for your package; on Debian:

```sh
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --dry-run --config-file /etc/oshioki/install.env
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --config-file /etc/oshioki/install.env
sudo oshioki enroll
```

Leave enrollment running. With an empty device registry, the installer prepares
the hook but leaves command approval disabled.

## 2. Pair the Mac

Install Oshioki on the Mac. Put its device-role credentials in a mode-600
`~/.config/oshioki/agent.env` file:

```text
NATS_URL=tls://nats.example.com:4222
NATS_USER=oshioki-agent
NATS_PASS=<device-role-password>
```

Load them in a terminal in your logged-in graphical session, then run the
pairing command printed by the host:

```sh
set -a
. ~/.config/oshioki/agent.env
set +a
oshioki-agent pair - --label my-mac
```

Paste the complete enrollment URL at the Mac prompt and use Touch ID.
Check that both screens show `secure-enclave`. The host relies on you to
verify the device and its signing backend. Type the three groups of four
characters shown by the Mac on the host. Keep the case. Spaces are optional.
You have three attempts until the last 15 seconds of the invitation.
If the kind is wrong or no fingerprint appears on the Mac, press Enter to
cancel. Update the agent if necessary and start over. After pairing finishes,
start the agent on the Mac.

```sh
oshioki-agent run
```

Pairing requires Touch ID. An older agent can show its fingerprint and signer
with `oshioki-agent show` in another terminal. Upgrade it before pairing if it
can't read the link from standard input.

Use the same label when adding a host to an
existing identity. If the labels differ, the enrolling hook shows the
server’s label. Run enrollment again and use that value with `--label`.
A competing enrollment can reserve the credential or API token hash for
up to five minutes. Leave the agent running for the test. If a revoked
identity cannot be reactivated by the [enrolling host](configuration.md#device-revocation),
follow the [identity replacement steps](../RUNBOOK.md#re-pairing). The `--force`
option replaces the identity for every paired host, so leave it out when only
adding a host.

For persistent operation, [Mac approvals](mac-approvals.md#start-at-login)
explains the two LaunchAgent installers. Do not start a second agent alongside
one already serving the same identity/socket.

## 3. Activate and verify on the host

After enrollment completes:

```sh
sudo oshioki status
sudo oshioki test
```

Approve the synthetic request on the Mac, then
[activate the host's sudo integration](install.md#activate-a-manually-configured-sudo-host)
and complete a real `sudo true`. Repeat host configuration and enrollment for
each additional server.

The Mac must be awake, reachable, and have a graphical login session.
If delivery fails, check the agent's credentials and subscriptions first:
using the hook's NATS role on the Mac causes subscription permission errors.

## Without the broker

The Mac can also take requests [directly over Tailscale](direct-mac.md), so
sudo on the host keeps working while the broker is down.

## Local and remote together

A Mac already configured with `oshioki-laptop-setup --local` can keep using
its Unix socket for local sudo while the agent listens to remote NATS requests.
Supply `OSHIOKI_AGENT_NATS_URL`, `OSHIOKI_AGENT_NATS_USER`, and
`OSHIOKI_AGENT_NATS_PASS` in the setup environment and re-run
`oshioki-laptop-setup --local --reconfigure`. Keep secrets in a private file,
not shell command arguments. These are the agent's credentials, separate from
the hook's NATS settings.

See [configuration](configuration.md) for those roles and
[the runbook](../RUNBOOK.md#re-pairing) for recovery.
