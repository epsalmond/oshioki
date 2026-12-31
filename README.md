# Oshioki

<p align="center"><img src="assets/oshioki.svg" alt="Oshioki logo" width="160"></p>

Oshioki (お仕置き) means punishment.

Approve a `sudo` command from a phone, a desktop browser or a Mac.
Oshioki encrypts the command and environment for your enrolled devices.
The requesting host verifies your signature before it runs the command.

<p align="center">
  <img src="docs/images/browser-requests.png" width="29%" alt="Phone inbox with three pending requests and notification status">
  <img src="docs/images/browser-sudo.png" width="59%" alt="Browser approval for restarting Caddy, with the caller, target account, working folder and environment disclosure">
</p>

## Approve in a browser

[Enroll a browser](docs/phone-enrollment.md), open a notification or
choose a request from the inbox, then review the details and use your
passkey. On a compatible iPhone you can use Face ID. Your device chooses
the verification method. Web Push is optional. If you miss a notification,
open `/setup` and tap **Refresh** before the request expires.

- **One host on Tailscale** — [Start a private approval server](docs/phone-enrollment.md#1-make-the-server-reachable)
  with Tailscale Serve and a local broker.
- **Several hosts on a tailnet** — [Connect directly over HTTPS](docs/tailscale.md)
  to a separate Linux server. Assign each requester a sudo or tool grant.
- **Codex or Claude Code** — [Approve one tool invocation](docs/harness-approvals.md)
  from your browser without changing sudo.

Native Mac approvals use Touch ID and work locally through a Unix socket
or remotely over NATS with JetStream. Windows `osudo` requests for SYSTEM
commands require a paired Mac.

## Install

macOS (Apple Silicon):

```sh
brew install epsalmond/oshioki/oshioki
oshioki-laptop-setup --local
```

On Debian or Ubuntu (amd64), follow the [signed apt repository
guide](docs/apt-repository.md) to install the prerequisites, verify the
archive key, and install Oshioki.

For a one-time install without configuring the repository, download the amd64
`.deb` from the [latest release](https://github.com/epsalmond/oshioki/releases)
and run `sudo apt install ./oshioki_X.Y.Z_amd64.deb`.

On Windows 11 x64, use the [MSI and Mac pairing guide](docs/windows.md).
To check for a newer release, run `osudo --check-update` on Windows or
`/usr/share/oshioki/oshioki check-update` on Debian or Ubuntu. The check
contacts GitHub only on request.

The Mac setup creates a Touch ID identity and starts the agent; no server is
needed. On Linux, install the package, then choose an approval device below.
See [installation](docs/install.md) for source builds and host activation.

## Choose your task

| I want to… | Guide |
| --- | --- |
| Approve sudo on this Mac | [Local sudo](docs/local-sudo.md) |
| Approve a server or VM's sudo from my Mac | [Remote sudo](docs/remote-sudo.md) |
| Approve a Windows command from my Mac | [Windows](docs/windows.md) |
| Approve sudo from a phone or desktop browser | [Browser enrollment](docs/phone-enrollment.md) |
| Connect my machines over Tailscale | [Tailscale setup](docs/tailscale.md) |
| Keep remote sudo working when the broker is down | [Direct Mac](docs/direct-mac.md) |
| Approve Codex or Claude Code permission prompts from a browser | [Harness approvals](docs/harness-approvals.md) |
| Add agent context, session jump links, or a safety filter to sudo approvals | [Agent context & safety filters](docs/agent-context.md) |
| Approve a Google CLI login with Touch ID, locally or remotely | [Browser ceremonies](docs/browser-ceremony-relay.md) |
| Update an existing installation | [Update and restore](docs/update.md) |
| Build, change, or test Oshioki | [Contributing](CONTRIBUTING.md) |
| Propose a change to how Oshioki looks or reads | [Design prototypes](docs/design-prototypes.md) |
| Diagnose an approval or recover sudo | [Runbook](RUNBOOK.md) |

Contextual PAM follows sudo's own non-interactive policy. If you choose that
lane, `sudo -n` exits before PAM by default when authentication is required.
Classic sudo 1.9.10 and newer can opt the agent account into Oshioki-backed
non-interactive authentication with `Defaults:<agent-user> noninteractive_auth`.
See [non-interactive sudo](docs/local-sudo.md#non-interactive-sudo) for the
scoped configuration, validation, and failure behavior.

An opt-in setup helper can route the exact `gcloud auth login` command through
the browser relay; other gcloud commands and login forms with flags pass
through unchanged. Vercel login is not supported yet. See the
[Google Cloud CLI login guide](docs/browser-ceremony-relay.md).

## Reference

[Configuration](docs/configuration.md) ·
[Native identity and pairing](docs/native-agent.md) ·
[Mac approval behavior](docs/mac-approvals.md) ·
[Server requirements](docs/requirements.md) ·
[Architecture](docs/architecture.md) ·
[Transport contract](docs/transports.md) ·
[Compatibility contract](docs/compatibility.md)

[Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) ·
Licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
