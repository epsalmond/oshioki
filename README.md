# Oshioki

Oshioki (お仕置き) means punishment.

<p align="left"><img src="assets/oshioki.svg" alt="Oshioki logo" width="120"></p>

Approve sudo, UAC, and agent requests remotely with Touch ID or Passkeys.

Requests are encrypted, approvals are signed.

Transport over Tailscale or NATS.

<p align="center">
  <img src="docs/images/mac-approval-prompt.png" width="46%" alt="Mac Touch ID approval prompt showing a command, unverified agent claim, safety filter banner, session opener button, and Touch ID sensor">
  <img src="docs/images/windows-uac-browser.png" width="46%" alt="Browser passkey approval for a Windows Desktop UAC prompt showing verified publisher, target executable, dedicated local administrator account, and Zone 0 origin">
</p>

## Mac Touch ID & Ledger

Approve local or remote `sudo`, `sudoedit`, Windows `osudo`, and Windows
Desktop UAC prompts from a native macOS window with Touch ID. Approval prompts
can include an agent's unverified explanation (`OSHIOKI_REASON`), opt-in
session jump links (`Open in Rex ↗`), and approver-side safety filter checks
(`annotate` or `auto_deny`).

Click the Oshioki menu bar icon (or run `oshioki-agent ui`) to unlock the
Touch-ID-gated **Ledger** for recorded approvals, denials, filter auto-denials,
and connected hosts.

<p align="center">
  <img src="docs/images/mac-ledger.png" width="88%" alt="Mac Oshioki Ledger Activity view showing approved requests, signed denials, and a safety filter auto-denied shell command">
</p>

## Phone & browser passkeys

[Enroll a browser](docs/phone-enrollment.md), tap a notification or open the
inbox at `/setup`, review the request, and approve with your passkey (such as
Face ID on iPhone).

<p align="center">
  <img src="docs/images/browser-requests.png" width="29%" alt="Browser inbox showing pending sudo, authentication, tool permission, and Windows UAC requests">
  <img src="docs/images/browser-sudo.png" width="59%" alt="Browser sudo approval showing command, unverified agent claim, caller chain, working folder, and environment disclosure">
</p>

- **Single host on Tailscale** — [Managed Tailscale Serve](docs/phone-enrollment.md#1-make-the-server-reachable) with a local broker.
- **Multiple hosts on a tailnet** — [Direct HTTPS over Tailscale](docs/tailscale.md) to a Linux approval server.
- **Codex or Claude Code** — [Approve individual tool calls](docs/harness-approvals.md) from a browser without changing sudo.
- **Windows 11 x64** — [Desktop UAC](docs/windows.md) with Mac Touch ID or browser passkeys (local password fallback under **More choices**), and `osudo` for noninteractive `SYSTEM` commands with a paired Mac.

## Install

**macOS (Apple Silicon):**

```sh
brew install epsalmond/oshioki/oshioki
oshioki-laptop-setup --local
```

**Debian / Ubuntu (amd64):**

```sh
# Add the signed apt repository so apt update/upgrade keeps Oshioki current
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://epsalmond.github.io/oshioki/oshioki-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/oshioki-archive-keyring.gpg >/dev/null
echo 'deb [arch=amd64 signed-by=/etc/apt/keyrings/oshioki-archive-keyring.gpg] https://epsalmond.github.io/oshioki stable main' \
  | sudo tee /etc/apt/sources.list.d/oshioki.list >/dev/null
sudo apt update && sudo apt install -y oshioki
```

To use a paired Mac's Touch ID for `sudo` on that Linux host (keep a second
root shell open until `sudo -k && sudo true` succeeds; create
`/etc/oshioki/install.env` per [remote sudo](docs/remote-sudo.md)):

```sh
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --config-file /etc/oshioki/install.env
sudo /usr/share/oshioki/oshioki enroll   # then run `oshioki-agent pair - --label my-mac` on the Mac
sudo /usr/share/oshioki/oshioki test
sudo /usr/share/oshioki/install-oshioki-hook --prelaunch --config-file /etc/oshioki/install.env
sudo -k && sudo true
```

Archive key fingerprint: `AA93668ABF0040387C7EB51C1632F50E2226409D`
([strict fingerprint verification](docs/apt-repository.md), or download a
one-time `.deb` from [releases](https://github.com/epsalmond/oshioki/releases)).

**Windows 11 x64 (Administrator PowerShell 7):**

```powershell
irm https://raw.githubusercontent.com/epsalmond/oshioki/main/windows/install-msi.ps1 | iex
```

Downloads the latest MSI, verifies its signed provenance (`gpgv.exe` from Git
for Windows or GnuPG), and installs `osudo`, `OshiokiElevation`, and Desktop
UAC. Keep an independent local administrator account for recovery, then pair a
Mac or phone via the [Windows guide](docs/windows.md#configure-and-pair).

**Coding agent skill (optional):** teach Codex / Claude Code to attach
`OSHIOKI_REASON` and handle safety-filter feedback:

```sh
oshioki skill setup   # on Debian/Ubuntu: /usr/share/oshioki/oshioki skill setup
```

Check for newer releases on demand with `osudo --check-update` (Windows) or
`/usr/share/oshioki/oshioki check-update` (Debian/Ubuntu). See
[installation](docs/install.md) for source builds.

## Guides

| Task | Guide |
| --- | --- |
| Approve sudo on this Mac | [Local sudo](docs/local-sudo.md) |
| Approve a server or VM's sudo from a Mac | [Remote sudo](docs/remote-sudo.md) |
| Approve Windows `osudo` or Desktop UAC from a Mac or phone | [Windows](docs/windows.md) |
| Approve sudo from a phone or desktop browser | [Browser enrollment](docs/phone-enrollment.md) |
| Connect hosts over Tailscale | [Tailscale setup](docs/tailscale.md) |
| Approve Codex or Claude Code permission prompts | [Harness approvals](docs/harness-approvals.md) |
| Add agent context, session openers, or a safety filter | [Agent context & safety filters](docs/agent-context.md) |
| Approve `gcloud auth login` with Touch ID | [Browser ceremonies](docs/browser-ceremony-relay.md) |
| Update or restore an installation | [Update and restore](docs/update.md) |
| Build, test, or contribute | [Contributing](CONTRIBUTING.md) |
| Propose a visual or wording change | [Design prototypes](docs/design-prototypes.md) |
| Diagnose an approval or recover sudo | [Runbook](RUNBOOK.md) |

## Reference

[Configuration](docs/configuration.md) ·
[Native identity and pairing](docs/native-agent.md) ·
[Mac approvals](docs/mac-approvals.md) ·
[Server requirements](docs/requirements.md) ·
[Architecture](docs/architecture.md) ·
[Transport contract](docs/transports.md) ·
[Compatibility contract](docs/compatibility.md)

[Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) ·
Licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
