# Approve remote sudo from a Mac

Run `sudo` on a Linux server or VM; approve it with Touch ID on your Mac. The
Mac reuses the same Secure Enclave identity for local and remote hosts.

You need an Oshioki HTTPS server and a TLS NATS broker with separate
`oshioki-hook` and `oshioki-agent` credentials ([server requirements](requirements.md)).

## 1. Configure the host

[Install Oshioki](install.md) on the server, then create `/etc/oshioki/install.env`
(root-owned, mode `0600`):

```sh
sudo install -d -m 0750 /etc/oshioki
sudo install -m 0600 /dev/null /etc/oshioki/install.env
sudoedit /etc/oshioki/install.env
```

```dotenv
OSHIOKI_ORIGIN=https://sudo.example.com
OSHIOKI_RP_ID=sudo.example.com
NATS_URL=tls://nats.example.com:4222
NATS_USER=oshioki-hook
NATS_PASS=<host-role-password>
```

Prepare the hook and start enrollment (leave it running):

```sh
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --config-file /etc/oshioki/install.env
sudo /usr/share/oshioki/oshioki enroll
```

## 2. Pair the Mac

Put the Mac's device-role credentials in `~/.config/oshioki/agent.env` (`0600`):

```dotenv
NATS_URL=tls://nats.example.com:4222
NATS_USER=oshioki-agent
NATS_PASS=<device-role-password>
```

In a graphical Terminal session on the Mac, load them and pair (reuse the same
`--label` when adding additional hosts to an existing identity):

```sh
set -a; . ~/.config/oshioki/agent.env; set +a
oshioki-agent pair - --label my-mac
```

Paste the enrollment URL at the prompt, confirm with Touch ID, then type the
12-character fingerprint from the Mac into the server terminal. Start the agent
(or enable [Mac autostart](mac-approvals.md#start-at-login)):

```sh
oshioki-agent run
```

## 3. Activate and verify on the host

```sh
sudo /usr/share/oshioki/oshioki status
sudo /usr/share/oshioki/oshioki test
```

Once the test approval succeeds on your Mac, keep a second root shell open,
[activate sudo](install.md#activate-a-manually-configured-sudo-host), and run a
cold `sudo -k && sudo true` before closing the recovery shell.

## Local and remote together

A Mac already set up with `oshioki-laptop-setup --local` can approve both local
and remote sudo. Export `OSHIOKI_AGENT_NATS_URL`, `OSHIOKI_AGENT_NATS_USER`,
and `OSHIOKI_AGENT_NATS_PASS` in your shell and rerun:

```sh
oshioki-laptop-setup --local --reconfigure
```

See [re-pairing](../RUNBOOK.md#re-pairing) if you ever need to replace a lost
identity.
