# Native identities and pairing

For a complete setup, start with [local sudo](local-sudo.md) or
[remote sudo](remote-sudo.md). This page covers identity management.

## Commands

For a [source build](install.md#from-source), run these commands from the
checkout root using `target/release/oshioki-agent` in place of `oshioki-agent`.
For example, run `target/release/oshioki-agent init`.

| Command | Purpose |
| --- | --- |
| `oshioki-agent init` | Create an identity if none exists. |
| `oshioki-agent pair - --label <label>` | Pair with a host waiting in `sudo oshioki enroll`. |
| `oshioki-agent run` | Listen on the local socket and, when configured, NATS. |
| `oshioki-agent ui` | Open Oshioki in a local terminal on the Mac running the agent. |
| `oshioki-agent show` | Show the fingerprint and signing backend. |
| `oshioki-agent device-record --label <label>` | Export the public device record for offline pinning. |

The default state directory is `~/.config/oshioki`; override it with
`--state` or `OSHIOKI_AGENT_STATE`. Its `agent.json` is private (0600).

Paste the complete link at the agent prompt. Running `pair` without the dash
also prompts on a terminal. In scripts, send one line to `pair -` on stdin.
Keep the link out of shell arguments, environment variables and logs.
The positional URL form is deprecated and prints a warning.

Check the reported kind on the host. Type the three groups of four characters
shown by the trusted agent. Spaces are optional and case matters. If no
fingerprint appears, press Enter to cancel and update the agent. The host
shows the full fingerprint after confirmation.

For unattended enrollment, obtain
the full fingerprint independently with `oshioki-agent init` or
`oshioki-agent show` on the device, then use
`sudo oshioki enroll --expect-fingerprint <fingerprint>` on the host.
To check the kind too, supply `secure-enclave:<fingerprint>` or
`software:<fingerprint>`. Laptop setup checks both values from the local
agent automatically. If setup stops before activation, rerun it to retry
with the same identity. `--expect-fingerprint -` reads the full fingerprint
from stdin after submission.

## Identity lifetime

One identity can pair with many hosts. Ordinary `init` and `pair` preserve it.
`--force` replaces it, changes its fingerprint, and requires every paired host
to enroll or pin the new record and revoke the old one.

macOS defaults to a Secure Enclave signing key; other platforms use a software
P-256 key. `--signer software` explicitly selects the software backend on a
Mac. Software identities cannot replace sudo password authentication or approve
browser relay ceremonies.

On macOS the X25519 decryption secret lives in the login keychain; elsewhere
it is in the identity file. Legacy Mac files migrate without changing their
fingerprint and retain `agent.json.prev` for [restore](update.md#restore).

## Pair without a server

On the approval device:

```sh
oshioki-agent init
oshioki-agent device-record --label my-device > /tmp/oshioki-device.json
```

Copy the public record to the host. On the approval device, read
`oshioki-agent show` and send its fingerprint to the host over a trusted
channel independent of the record file. Check that the reported kind matches
the signing backend you trust. Compare the fingerprint with the one
printed by `pin-record` before typing the full value to confirm:

```sh
sudo oshioki pin-record /tmp/oshioki-device.json
sudo oshioki status
```

The record contains public material only. Offline pinning removes the server
dependency from pairing; it does not create a network transport between two
machines. Same-host approval can use the Unix socket. Remote approval needs
NATS or a [direct connection over Tailscale](direct-mac.md). Later server pairing preserves this fingerprint.

## Run the agent

Mac hardware approvals need a graphical login session but no terminal.
Use [Mac autostart](mac-approvals.md#start-at-login) for persistent operation.

A software agent needs a terminal for every decision. Linux laptop setup
prints a command with absolute paths. With the default state directory,
you can also start the agent from the checkout root.

```sh
set -a
. ~/.config/oshioki/agent.env
set +a
target/release/oshioki-agent run
```

Keep that terminal open. No Linux user service is installed because it would
have no terminal to answer. Release builds have no automatic approval option;
`run --auto` exists only with the test-only `unattended` build feature.

NATS credentials are environment settings, separate from identity state.
Use the device role, with both `NATS_USER` and `NATS_PASS` set together.
See [configuration](configuration.md).


## Open Oshioki

On a Mac with a Secure Enclave identity, select the Oshioki icon in the
menu bar. To open the terminal viewer on that Mac, run `oshioki-agent ui`
with the same installation and state directory as the running agent.
Oshioki allows one viewer at a time. Close the Mac window or quit the
terminal viewer before switching between them. The menu bar item requires
the agent's Mac approval window mode.

Oshioki asks for Touch ID once on opening. On macOS 12 and later, the sensor
appears in the window itself. From `oshioki-agent ui`, it appears in a small
panel, which holds the keyboard until the touch ends. A history touch
opens this Mac’s history and approves nothing. Use **Cancel** or Esc to stop
the touch. Ctrl-C also stops it in the panel. If the sensor becomes hidden, or
you leave the window or the panel, the touch is cancelled. When Touch ID
is unavailable, Oshioki refuses the unlock. Older macOS and agents running without
AppKit, including `OSHIOKI_APPROVAL_UI=sheet`, use the system Touch ID sheet.

After a relock or cancelled touch, use **Unlock with Touch ID** in the window
or Return in the terminal. Oshioki locks when you close it, switch away, lock
the screen, switch users, put the Mac or its display to sleep, turn recording
off, or leave it idle for 60 seconds. A live approval also covers the history.

If a request interrupts an unlock, Oshioki cancels the unlock and shows how
many requests are waiting. Choose **Review request** in the window or press
Ctrl-R in the terminal to open the approval window once cancellation ends.
The approval opens on its own ten seconds after the unlock call ends.
If you leave Oshioki, it waits at least three seconds after that call ends
so you have time to lift your finger, even if the call reported no touch.
The same three seconds apply to a request that arrives just after Oshioki
ended a sensor evaluation, even one you cancelled.
Review can open the approval as soon as cancellation ends. If the unlock
call never ends, the approval can open after five seconds of cancellation.
**Skip on this Mac** in the window or Ctrl-S in the terminal ends the
requests shown without an answer from this Mac. A local `sudo` may be
refused at once. Each request keeps its original deadline.

Recording starts off. Oshioki keeps the receipts this Mac can gather after you
enable it. The Mac window shows up to 1,000 recent receipts, with a 4 MiB
receipt-data budget. It always shows the newest receipt when history exists,
even if that receipt exceeds the budget. Search in the window covers the
receipts shown. Run `oshioki-agent ui` to see more. Connections uses the full
history snapshot and shows up to 32 hosts in the window, with up to 16 devices
per host. It shows a notice when it leaves out hosts or devices. Use
`sudo oshioki status` on the host to confirm its enrolled devices and labels.

The terminal viewer needs focus reports so it can lock when you switch away.
Apple Terminal and verified tmux sessions can report focus without answering
the focus-mode query. Oshioki refuses SSH, mosh, screen, redirects, and
terminals it cannot verify.
Rex works when the Rex app is in front on the Mac and the pane reports focus.
Any connected Rex client, including a remote client, can see the unlocked
history and its scrollback. Unlocking requires a Touch ID touch on the Mac
running the agent.
Programs running as your user can also control Rex, so touch the sensor only
when you have just opened Oshioki yourself.
If Oshioki refuses Rex after a Rex update, restart Rex and try again.

To allow tmux, unlock Oshioki outside tmux and enable it in Settings. It then
requires one local Apple Terminal or Rex client attached to the active pane,
focus events, and no `pipe-pane` logging. The running terminal must be verified
by the agent. With any other client, open Oshioki outside tmux. A second client
or an attachment change can expose up to about a second of pane text before the
next check. Tmux scrollback and capture
plugins can retain pane text. Restoring an older settings file can restore
its permission for tmux.

The Mac window disables restoration and capture where macOS honors the
window’s sharing setting. A process running as your user can forge or
delete local receipts. The history is
a convenience record. Code injected into the viewer or terminal app can read
the content those processes receive. A process started directly by a GUI app
can also host a private terminal if the process has no controlling terminal
of its own. Unlocking there still requires the app to be in front and a real
Touch ID touch.

## Same-user boundary on macOS

On all current macOS builds (not only unsigned or ad-hoc signed builds),
"what you see is what you sign" and Touch-ID-gated Ledger reading hold
against remote requesters, NATS peers, the Oshioki server, and other local
accounts, **not** against other processes running as the same macOS user.

On all current builds, another process running as your macOS user can read
the Secure Enclave key blob in `agent.json` (which persists the ephemeral
enclave key outside a keychain access group), swap `history-key.json` and
edit `settings.json` (`recording`, `capture_commands`) to read *future*
receipts (already-sealed receipts remain unreadable without Touch ID), or
replace the user-owned `LaunchAgent` or `agent.sock`. Signing any approval
still requires a genuine Touch ID touch.

Signing `Oshioki.app` with a Developer ID certificate, hardened runtime, and
entitlements (`scripts/mac/bundle-agent --sign`) hardens the binary today by
blocking `DYLD_INSERT_LIBRARIES` library injection and restricting the Data
Protection box-secret item. It does **not** yet isolate the `agent.json`
enclave blob or Ledger `history-key.json` / `settings.json`; isolating those
keys from same-user processes would require moving them into a keychain
access group.
