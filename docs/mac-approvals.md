# Mac approvals

On macOS 12 and later, the agent shows a single approval window with
Touch ID built in. Review the complete command, working folder, caller chain,
and any label supplied by the caller. The command wraps, scrolls, and can be
selected. Expand **Environment** to review the full list in execution order.
The window shows how long the request has left.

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

Only one request is shown at a time. Touch ID becomes ready after the
window has been visible for one second. If the command scrolls, first scroll
to its end. Touch ID authorizes the Secure Enclave signature for that request.
**Deny**, Escape while the window has keyboard focus, and closing the window
leave the request unanswered. The panel follows you across Spaces. If it
becomes invisible during review, Touch ID pauses and the one-second delay
starts again when the panel returns. A locked screen waits until unlock. The request
deadline dismisses the prompt and leaves it unanswered. PAM can then fall back
to a password, and command approval fails closed.

On macOS 11 or when embedded authentication cannot be presented, the agent
logs the reason and uses the system Touch ID sheet. Set
`OSHIOKI_APPROVAL_UI=sheet` in the agent's environment to force the sheet.
The sheet summarizes the user, host, and command, truncating long commands.
The command approval signature still covers the complete request.

Set `OSHIOKI_SESSION` in the invoking shell to add a caller label.

Adding or removing a Touch ID fingerprint invalidates the existing enclave
key. Retrying cannot repair that key: follow
[re-pairing](../RUNBOOK.md#re-pairing), then update every host that pinned it.

Identity creation and loading need the user's unlocked login keychain.
`User interaction is not allowed` usually means setup is running outside
that graphical session. Run setup in a Terminal window on the Mac.

For bundle signing and release checks, see [contributing](../CONTRIBUTING.md).

## Manual demo

Run this on a Mac with Touch ID from the source checkout. The demo uses a
throwaway Secure Enclave key in memory and verifies each approved sample
against its exact request bytes. It reports whether signing succeeded with
further authentication UI disabled.

```sh
cargo run -p oshioki-agent --example approval_window
```

Pass sample names to run only those cases, in the order listed. The names
are `short`, `windows`, `long`, `escaped`, and `sudo`. For example:

```sh
cargo run -p oshioki-agent --example approval_window -- short long
```

To render all sample windows in light and dark mode without opening a window
or accessing Touch ID, run:

```sh
cargo run -p oshioki-agent --example approval_window -- --render target/approval-window
```
