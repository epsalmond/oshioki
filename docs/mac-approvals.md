# Mac approvals

On macOS 12 and later, the agent opens a centered Oshioki approval window
with Touch ID built in. Review the target account, the complete command,
the requester, the working folder, the caller chain, and the requester’s
label. The working folder is where sudo intends to run the command. If
sudo changes folders, the command pane also shows the caller’s folder.
If the change is optional and the folder is unavailable, sudo runs the
command in the caller’s folder. Check this pane for different user or group
IDs, preserved groups, a changed root folder or a security profile.
The command wraps, scrolls, and can be selected. Expand **Environment**
to see every entry in execution order. The countdown shows how long the
request has left. A warning identifies control or hidden characters that
the window prints as escapes.

Contextual PAM approvals authenticate a sudo session. The invocation is
context supplied by the requesting host. The signature guarantees the
authentication request, while sudo determines what ultimately runs. See
[the mode comparison](local-sudo.md#sudo-authentication-through-pam).

## Start at login

For a Mac whose own sudo is configured, use `oshioki-laptop-setup` in the
[local](local-sudo.md) or [remote](remote-sudo.md) setup. It manages:

- `~/Library/LaunchAgents/com.oshioki.agent.plist`
- `~/.config/oshioki/agent.log`

It verifies the packaged agent and uses Homebrew's stable `opt` path, so an
upgrade followed by cleanup does not break the next login.

For an approval-only Mac using a source checkout, pair it first and load its
device-role NATS environment, then:

```sh
scripts/mac/install-agent
```

This separate installer manages `dev.oshioki.agent` and logs to
`~/Library/Logs/oshioki-agent.log`. It requires NATS and builds the app bundle
if needed. `--dry-run` previews a redacted plist; `--uninstall` removes this
LaunchAgent. Re-run it after rebuilding. Use only one installer/agent for an
identity at a time.

Check the service you installed:

```sh
launchctl print gui/$(id -u)/com.oshioki.agent
oshioki-agent show
tail -f ~/.config/oshioki/agent.log
```

For the source installer, substitute `dev.oshioki.agent` and its log path.

## Prompts and recovery

Only one request is shown at a time. The panel takes keyboard focus on
arrival so Escape works immediately. **Deny** works by click, and its Esc
cue appears while the panel has keyboard focus. Denial dismisses the panel
and leaves the request unanswered. The panel releases focus when it closes.
You can switch apps during review without the panel taking focus back.

Touch ID becomes ready after one visible second and after the end of the
command has been in view. No click is required. Touch the sensor once to
authorize the Secure Enclave signature for that request. Keyboard input
cannot approve it.

Touch ID pauses if the panel becomes invisible, is covered by another
window, moves to another display, or needs to move or resize to fit the
screen. The one-second delay and scroll check restart when the panel is
visible again. If a persistent screen-dimming or full-display overlay keeps
the panel paused, pause or quit the overlay, or set
`OSHIOKI_APPROVAL_UI=sheet` in the agent's environment. If the new display is
too small to show the request, the panel closes without signing. Retry on a
larger display.

A locked screen waits until unlock. The deadline dismisses the panel and
leaves the request unanswered. PAM can then fall back to a password, and
command approval fails closed.

On macOS 11 or when embedded authentication cannot be presented, the agent
uses the system Touch ID sheet. Set
`OSHIOKI_APPROVAL_UI=sheet` in the agent's environment to force the sheet.
The sheet summarizes the caller, host and command. It names non-root
targets by UID and marks changes such as `gid 0`, `chroot` or `groups changed`
before the quoted working folder. The requesting terminal shows the same
markers. For sudo authentication the sheet shows the account,
invoker when different, service, terminal and submitted invocation.

An ellipsis means text was shortened or details were left out.
Compare the 12 digits and letters after
`#` with the code printed by the requesting hook. This code identifies
the exact request, including details that do not fit on the sheet. It does
not tell you what those details are. If you cannot confirm the request,
cancel and review it in the full window or use your password.

Set `OSHIOKI_SESSION` in the invoking shell to add a caller label.

Adding or removing a Touch ID fingerprint invalidates the existing enclave
key. Retrying cannot repair that key: follow
[re-pairing](../RUNBOOK.md#re-pairing), then update every host that pinned it.

Identity creation and loading need the user's unlocked login keychain.
`User interaction is not allowed` usually means setup is running outside
that graphical session. Run setup in a Terminal window on the Mac.

On all current macOS builds (not only unsigned or ad-hoc signed builds),
"what you see is what you sign" and Touch-ID-gated Ledger reading hold
against remote requesters, NATS peers, the Oshioki server, and other local
accounts—not against other processes running as the same macOS user.
Same-user code can read the enclave key blob in `agent.json`, swap
`history-key.json` and edit `settings.json` (`recording`,
`capture_commands`) to read *future* receipts (already-sealed receipts
remain unreadable without Touch ID), or replace the user-owned `LaunchAgent`
or `agent.sock`. Developer ID signing with hardened runtime and entitlements
(`scripts/mac/bundle-agent --sign`) blocks `DYLD_INSERT_LIBRARIES` library
injection and restricts the Data Protection box-secret item, but does not
yet isolate the `agent.json` enclave blob or Ledger `history-key.json` /
`settings.json` (which would require moving those keys into a keychain
access group). A genuine Touch ID touch is still required to sign any
approval. See
[native identities and pairing](native-agent.md#same-user-boundary-on-macos)
and [SECURITY.md](../SECURITY.md).

For bundle signing and release checks, see [contributing](../CONTRIBUTING.md).

## Approval history

Select the Oshioki icon in the menu bar to unlock this Mac’s recorded
history. New command records show the effective user when the real and
effective users differ. While an approval is showing, Oshioki covers that history and gives
the approval window the keyboard. If the request arrived during an
unlock, **Review request** opens the regular approval window after the
unlock ends. The approval also opens on its own after a short wait. Use
the approval window to review and sign the request.

[Open Oshioki and manage recording](native-agent.md#open-oshioki).

## Manual demo

Run this on a Mac with Touch ID from the source checkout. The demo uses a
throwaway Secure Enclave key in memory and verifies each approved sample
against its exact request bytes. It reports whether signing succeeded with
further authentication UI disabled.

```sh
cargo run -p oshioki-agent --example approval_window
```

The demo defaults to `short`. Pass one sample name to open a different
request. The other samples are `windows`, `long`, `escaped`, and `sudo`.

```sh
cargo run -p oshioki-agent --example approval_window -- long
```

Render all samples and the first-second state in light and dark mode with
the command below. The previews use the live layout and a stand-in glyph for
Apple’s authentication view. Rendering requires neither a window nor Touch ID.

```sh
cargo run -p oshioki-agent --example approval_window -- --render target/approval-window
```
