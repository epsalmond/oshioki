# Native identities and pairing

For end-to-end setup, start with [local sudo](local-sudo.md) or
[remote sudo](remote-sudo.md).

## Commands

| Command | Purpose |
| --- | --- |
| `oshioki-agent init` | Create an identity if none exists. |
| `oshioki-agent pair - --label <label>` | Pair with a host running `sudo oshioki enroll`. |
| `oshioki-agent run` | Listen on the local Unix socket and (if configured) NATS. |
| `oshioki-agent ui` | Open the Ledger in a local terminal on the Mac. |
| `oshioki-agent preferences` | Open safety filter & session opener settings (macOS). |
| `oshioki-agent filter ...` | Configure and test [safety filters](agent-context.md#3-approver-side-safety-filters). |
| `oshioki-agent openers ...` | Configure [session openers](agent-context.md#2-session-openers-opt-in). |
| `oshioki-agent show` | Print the fingerprint and signing backend. |
| `oshioki-agent device-record --label <label>` | Export the public record for offline pinning. |

Default state directory: `~/.config/oshioki` (override with `--state` or
`OSHIOKI_AGENT_STATE`). Paste enrollment URLs at the prompt or pipe to
`pair -` on stdin so secrets stay out of shell arguments.

For unattended enrollment, pass `--expect-fingerprint <fp>` (or
`secure-enclave:<fp>` / `software:<fp>`) to `sudo oshioki enroll`.

## Identity lifetime

One identity pairs with many hosts. Re-running `init` or `pair` preserves it;
`--force` replaces it and requires re-pairing on every host.

macOS defaults to a Secure Enclave key (with the X25519 decryption secret in
the login keychain); other platforms use a software P-256 key (`--signer
software`). Software keys cannot replace sudo passwords or approve browser
ceremonies.

## Pair without a server

Export the public record on the Mac:

```sh
oshioki-agent init
oshioki-agent device-record --label my-mac > /tmp/oshioki-device.json
oshioki-agent show   # note the fingerprint
```

Pin it on the host and confirm the fingerprint independently:

```sh
sudo oshioki pin-record /tmp/oshioki-device.json
sudo oshioki status
```

Offline pinning removes the HTTP enrollment server; remote approvals still
need NATS (same-host approvals use the Unix socket).

## Run the agent

On macOS, use [Mac autostart](mac-approvals.md#start-at-login) (requires a
graphical login session). On Linux source builds, load device-role NATS
credentials and keep `oshioki-agent run` open in a terminal:

```sh
set -a; . ~/.config/oshioki/agent.env; set +a
target/release/oshioki-agent run
```

## Open Oshioki

Click the Oshioki menu bar icon on a Mac with a Secure Enclave identity, or
run `oshioki-agent ui` in a local terminal (Apple Terminal or Rex; tmux can be
opted in from Settings once unlocked outside tmux). Only one viewer can be
open at a time.

- Unlocking requires Touch ID and approves nothing.
- Oshioki locks automatically when you close it, switch apps, lock the screen,
  sleep, disable recording, or stay idle for 60 seconds. Live approvals take
  precedence over history.
- Recording starts off. Once enabled, the Mac window shows up to 1,000 recent
  receipts (4 MiB budget); use `oshioki-agent ui` for older history.

## Same-user boundary on macOS

On macOS, "what you see is what you sign" and Touch-ID-gated Ledger reading
hold against remote requesters, NATS peers, the Oshioki server, and other
local accounts, not against other processes running as the same macOS user.
Signing any approval still requires a genuine Touch ID touch. See
[SECURITY.md](../SECURITY.md#who-you-trust-on-the-approval-mac).
