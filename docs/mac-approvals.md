# Mac approvals

On macOS 12+, the agent opens a centered Oshioki approval window with embedded
Touch ID. It displays the target account, full command (or `sudoedit` target
files and write-back warning), working folder, caller chain, expandable
**Environment**, countdown, and any hidden-character warnings.

It also surfaces optional [agent context, session openers, and safety filters](agent-context.md)
(unverified claim card, `Open in <Terminal> ↗`, and filter banner) and
[Windows Desktop UAC](windows.md) prompts (observed executable, publisher,
Mark-of-the-Web zone, and unsigned/Internet warnings).

<p align="center">
  <img src="images/mac-approval-prompt.png" width="46%" alt="Mac Touch ID approval prompt showing command, unverified agent claim, safety filter strip, session opener button, and Touch ID sensor">
  <img src="images/mac-sudoedit.png" width="46%" alt="Mac Touch ID sudoedit prompt showing target file, write-back warning, and editor running as caller">
</p>

## Start at login

- **Packaged / Homebrew:** `oshioki-laptop-setup` manages
  `~/Library/LaunchAgents/com.oshioki.agent.plist` and logs to
  `~/.config/oshioki/agent.log`.
- **Approval-only Mac from source:** pair first, load device-role NATS
  credentials, and run `scripts/mac/install-agent` (manages
  `dev.oshioki.agent`, logs to `~/Library/Logs/oshioki-agent.log`,
  `--uninstall` to remove). Run only one agent per identity.

Check status:

```sh
launchctl print gui/$(id -u)/com.oshioki.agent
oshioki-agent show
tail -f ~/.config/oshioki/agent.log
```

## Prompts and recovery

- **One prompt at a time:** Touch ID arms after 1 visible second and once the
  end of the command is in view. Keyboard input cannot approve a request.
- **Deny vs. Esc:** On sudo and `osudo`, clicking **Deny** or pressing **Esc**
  dismisses the panel without signing (allowing password fallback where
  configured). On Windows Desktop UAC, clicking **Deny** sends an
  authenticated denial immediately (5-second cooldown), while **Esc** dismisses
  only the Mac sheet so another enrolled device can still answer.
- **Overlay / focus guard:** Touch ID pauses if the panel is covered, hidden,
  or moves displays. If a persistent screen-dimming overlay keeps it paused,
  quit the overlay or set `OSHIOKI_APPROVAL_UI=sheet` in the agent environment
  to use the macOS system Touch ID sheet instead. On the system sheet, compare
  the 12-character `#` code with the requesting terminal when text is shortened.
- **Fingerprint changes:** Adding or removing a Touch ID fingerprint
  invalidates the Secure Enclave key; follow [re-pairing](../RUNBOOK.md#re-pairing).
- **Keychain access:** Setup and identity creation must run in a logged-in GUI
  Terminal with an unlocked login keychain.

For the macOS same-user trust boundary and bundle signing details, see
[SECURITY.md](../SECURITY.md#who-you-trust-on-the-approval-mac) and
[contributing](../CONTRIBUTING.md).

## Approval history

Click the Oshioki icon in the menu bar (or run `oshioki-agent ui`) to unlock
this Mac's recorded **Ledger** across sudo, `sudoedit`, Windows UAC, signed
denials, and safety filter auto-denials. Recording starts off; enable it in
Settings. See [open Oshioki](native-agent.md#open-oshioki).

<p align="center">
  <img src="images/mac-ledger.png" width="88%" alt="Mac Oshioki Ledger Activity view showing approved requests, signed denials, and a safety filter auto-denied shell command">
</p>

## Manual demo

Run from a source checkout on a Mac with Touch ID (uses a throwaway in-memory
Secure Enclave key):

```sh
cargo run -p oshioki-agent --example approval_window -- agent-caution
```

Available samples: `short` (default), `windows`, `long`, `escaped`, `sudo`,
`sudoedit`, `sudoedit-long`, `agent-caution`, `agent-ok`, `agent-checking`,
`uac-signed`, `uac-unsigned-internet`, `uac-com`.

Render all samples offscreen (no window or Touch ID required):

```sh
cargo run -p oshioki-agent --example approval_window -- --render target/approval-window
```
