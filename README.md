# Oshioki

<p align="center"><img src="assets/oshioki.svg" alt="Oshioki logo" width="160"></p>

Oshioki (お仕置き) means punishment.

Adds Touch ID, WebAuthn, or native device approval to `sudo`.
Windows users can request a SYSTEM command with `osudo` and approve it
with Touch ID on a Mac.

WebAuthn runs in a WebAuthn-compatible browser. Native approvals use
`oshioki-agent`.

The command and environment are encrypted. Approvals are signed.
A local Unix socket is available for native approvals. 
NATS with JetStream connects your servers, VMs, etc to your
phone or laptop.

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
| Approve sudo from my phone | [Phone enrollment](docs/phone-enrollment.md) |
| Approve Codex or Claude Code permission prompts from a browser | [Harness approvals](docs/harness-approvals.md) |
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
