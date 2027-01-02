# Google Cloud CLI login

An opt-in wrapper routes the exact `gcloud auth login` command through
Oshioki's browser relay (other `gcloud` commands and `gcloud auth login` with
flags pass straight through). Touch ID authorizes the configured Google
account; Google's own browser sign-in still runs as usual.

## Install and opt in

Install [Oshioki](install.md) and `gcloud` on the machine running gcloud, and
Oshioki on the approving Mac. After creating `local.json` or `requester.json`
below, install the wrapper (use `--mode local` on a Mac or `--mode requester`
on a remote host):

```sh
real_gcloud="$(command -v gcloud)"
oshioki-google-login-setup install \
  --mode requester \
  --config "$HOME/.config/oshioki/browser-relay/requester.json" \
  --gcloud "$real_gcloud"
```

The wrapper defaults to `~/.local/bin` (override with `--bin-dir` if needed;
place it ahead of the real `gcloud` on `PATH` and run `hash -r` / `rehash`).
Remove with `oshioki-google-login-setup uninstall`.

## Local login

Requires macOS with Touch ID and a graphical login session (no server, NATS,
or SSH). Create a dedicated approval identity separate from your sudo identity:

```sh
mkdir -p ~/.config/oshioki/browser-relay && chmod 700 ~/.config/oshioki/browser-relay
oshioki-agent init --signer enclave --state ~/.config/oshioki/browser-relay
oshioki-agent device-record --state ~/.config/oshioki/browser-relay --label browser-relay
```

Copy `credential_public_key` into `~/.config/oshioki/browser-relay/local.json`
(`0600`, absolute paths only):

```json
{
  "google_account": "you@example.com",
  "approval_identity": "/Users/you/.config/oshioki/browser-relay/agent.json",
  "approval_public_key": "IDENTITY_CREDENTIAL_PUBLIC_KEY",
  "local_label": "this Mac"
}
```

Test it:

```sh
oshioki-browser-relay local-login --config ~/.config/oshioki/browser-relay/local.json
```

## Remote login

The remote host runs `gcloud`; the Mac shows Touch ID and opens Google's login
in your browser, forwarding the localhost callback over SSH (`BatchMode=yes`,
pinned host key, `-W localhost:<port>` permitted). Codes and tokens never
enter NATS.

You need a core NATS broker (no JetStream or Oshioki server) with a shared
lowercase UUID `lane` and scoped NATS users:

| Role | Publish | Subscribe |
| --- | --- | --- |
| Requester | `oshioki.browser.v1.<lane>` | `oshioki.browser.v1.<lane>.reply.*` |
| Mac | `oshioki.browser.v1.<lane>.reply.*` | `oshioki.browser.v1.<lane>` |

Generate relay signing keys on both machines and exchange public keys:

```sh
mkdir -p ~/.config/oshioki/browser-relay && chmod 700 ~/.config/oshioki/browser-relay
oshioki-browser-relay keygen ~/.config/oshioki/browser-relay/signing.key
```

Write mode-`0600` configs (same `lane` and `google_account` on both sides).

Requester (`~/.config/oshioki/browser-relay/requester.json`):

```json
{
  "nats_url": "tls://requester-user:PASSWORD@nats.example.com:4222",
  "lane": "REPLACE_WITH_SHARED_LOWERCASE_UUID",
  "private_key": "/home/you/.config/oshioki/browser-relay/signing.key",
  "peer_public_key": "MAC_RELAY_PUBLIC_KEY",
  "google_account": "you@example.com",
  "approval_public_key": "MAC_IDENTITY_CREDENTIAL_PUBLIC_KEY"
}
```

Mac (`~/.config/oshioki/browser-relay/approver.json`):

```json
{
  "nats_url": "tls://approver-user:PASSWORD@nats.example.com:4222",
  "lane": "REPLACE_WITH_SHARED_LOWERCASE_UUID",
  "private_key": "/Users/you/.config/oshioki/browser-relay/signing.key",
  "peer_public_key": "REQUESTER_RELAY_PUBLIC_KEY",
  "google_account": "you@example.com",
  "approval_identity": "/Users/you/.config/oshioki/browser-relay/agent.json",
  "ssh_destination": "requester-ssh-alias"
}
```

Start the receiver on the Mac:

```sh
oshioki-browser-relay serve --config ~/.config/oshioki/browser-relay/approver.json
```

Then run `gcloud auth login` on the requester. If you add or remove a Touch ID
fingerprint, replace this identity and update `approval_public_key`.

### Optional services

Install the Mac receiver as a LaunchAgent instead of running `serve` in a
terminal:

```sh
oshioki-browser-service install receiver \
  --config "$HOME/.config/oshioki/browser-relay/approver.json" \
  --relay "$(command -v oshioki-browser-relay)" \
  --start
```

Logs: `~/Library/Logs/Oshioki/browser-relay/receiver.err.log`. Remove with
`oshioki-browser-service uninstall receiver`.

### Loopback NATS over SSH

If you don't run a shared TLS broker, bind `nats-server` to `127.0.0.1:4222`
on the requester with per-lane `nats.conf` (`0600`) and point both configs at
`nats://USER:PASSWORD@127.0.0.1:4222`:

```sh
# On Linux requester:
oshioki-browser-service install broker \
  --config "$HOME/.config/oshioki/browser-relay/nats.conf" \
  --nats-server "$(command -v nats-server)" --start

# On Mac:
oshioki-browser-service install tunnel \
  --ssh-destination requester --local-port 4222 --remote-port 4222 --start
oshioki-browser-service install receiver \
  --config "$HOME/.config/oshioki/browser-relay/approver.json" \
  --relay "$(command -v oshioki-browser-relay)" --start
```

Remove with `oshioki-browser-service uninstall broker` / `tunnel` / `receiver`.
Keep both peers on the same Oshioki release and restart `serve` after upgrades.
