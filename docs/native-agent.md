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
| `oshioki-agent pair '<enrollment-url>' --label <label>` | Pair with a host waiting in `sudo oshioki enroll`. |
| `oshioki-agent run` | Listen on the local socket and, when configured, NATS. |
| `oshioki-agent ui` | Open Ledger in a local terminal on the Mac running the agent. |
| `oshioki-agent show` | Show the fingerprint and signing backend. |
| `oshioki-agent device-record --label <label>` | Export the public device record for offline pinning. |

The default state directory is `~/.config/oshioki`; override it with
`--state` or `OSHIOKI_AGENT_STATE`. Its `agent.json` is private (0600).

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
channel independent of the record file. Compare it with the fingerprint
printed by `pin-record` before typing the full value to confirm:

```sh
sudo oshioki pin-record /tmp/oshioki-device.json
sudo oshioki status
```

The record contains public material only. Offline pinning removes the server
dependency from pairing; it does not create a network transport between two
machines. Same-host approval can use the Unix socket. Remote approval still
needs NATS. Later server pairing preserves this fingerprint.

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


## Open Ledger

On a Mac with a Secure Enclave identity, run `oshioki-agent ui` in a focused
local terminal. Use the same Oshioki installation and state directory as the
running agent. Ledger needs a terminal that answers the focus-mode query and
reports focus changes. It asks for Touch ID once on opening and locks on focus
loss, screen lock, sleep, user switch, a live approval, or after 60 seconds
without input. After a relock or a cancelled touch, press Return to unlock.

If an approval interrupts an unlock, Ledger covers the history while it
cancels the touch. Press Ctrl-R to review the approval once cancellation ends.
If you leave Ledger open, the approval opens on its own after ten seconds.
If you close or suspend Ledger, the approval opens once cancellation and
any recent-touch grace have ended. Ctrl-S skips the requests shown on the
cover. Each skipped request ends without an answer from this Mac, and a
local `sudo` may be refused at once. Each approval keeps its original deadline.

Recording starts off. Ledger keeps the receipts this Mac can gather after you
enable it. The Connections view shows devices as reported by the requesting
host. Use `sudo oshioki status` on the host to confirm its enrolled devices and
labels.

Ledger refuses SSH, mosh, screen, redirects, and terminals it cannot verify.
To allow tmux, unlock Ledger outside tmux and enable it in Settings. It then
requires one local client attached to the active pane, focus events, and no
`pipe-pane` logging. A second client or an attachment change can expose up to
about a second of pane text before the next check. Tmux scrollback and capture
plugins can retain pane text. Restoring an older settings file can restore
its permission for tmux.

A process running as your user can forge or delete local receipts. Ledger is
a convenience record. Code injected into the viewer or terminal app can read
the content those processes receive. A process started directly by a GUI app
can also host a private terminal if the process has no controlling terminal
of its own. Unlocking there still requires the app to be in front and a real
Touch ID touch.
