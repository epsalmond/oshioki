# Browser approvals for Codex and Claude Code

Approve individual Codex or Claude Code permission prompts from an enrolled
browser. Decisions apply to that single tool call; if you're offline or cancel,
the native terminal prompt stays in control.

## 1. Set up a user profile

Run as the user running Codex or Claude Code—**do not use `sudo`**. Set
`OSHIOKI=/usr/share/oshioki/oshioki` on Debian/Ubuntu, `OSHIOKI=oshioki` on
Homebrew, or `OSHIOKI="$PWD/target/release/oshioki"` from source.

Pick one transport:

**Local Tailscale Serve (no sudo changes):**

```sh
/usr/sbin/oshioki-phone-setup --server-only --check
/usr/sbin/oshioki-phone-setup --server-only
"$OSHIOKI" approvals setup --profile work \
  --server-url https://node.example.ts.net:18444 \
  --nats-config ~/.local/share/oshioki/phone-server/requester.env
```

*(Use `oshioki-phone-setup` on Homebrew.)*

**Direct HTTPS to a separate Tailscale server** (requires a `tools` grant; see [Tailscale setup](tailscale.md)):

```sh
"$OSHIOKI" approvals setup --profile work --tailscale \
  --server-url https://node.example.ts.net:18444
```

**Existing NATS broker** (supply a `0600` file with tool-scoped `NATS_URL`, `NATS_USER`, `NATS_PASS`):

```sh
"$OSHIOKI" approvals setup --profile work \
  --server-url https://sudo.example.com \
  --nats-config ~/.config/oshioki/requester.env
```

Open the printed enrollment URL in your browser app (or tap **Add an
enrollment** in `/setup`), create a passkey, and type the 12-character
fingerprint back into the terminal.

For external NATS brokers, grant the tool profile only:
- Publish: `oshioki.enrollment.intent`, `oshioki.enrollment.activation.>`, `oshioki.tool.request`
- Subscribe: `oshioki.enrollment.submission.>`, `oshioki.tool.delivery.>`, `oshioki.tool.ack.>`, `oshioki.tool.verdict.>`

## 2. Install or remove the hooks

```sh
"$OSHIOKI" approvals install codex claude
```

During interactive runs, this also offers to install the Oshioki agent skill
into `~/.agents/skills/oshioki/SKILL.md` (`--install-skill` / `--no-skill`, or
run `"$OSHIOKI" skill setup` directly—see [agent context](agent-context.md)).

In Codex, open `/hooks` and trust the new hook definition, then restart both
agents. Remove Oshioki's entries with:

```sh
"$OSHIOKI" approvals uninstall codex claude
```

## Approval scope

The hook forwards the native `PermissionRequest` event (tool input and working
directory) as a signed one-shot request and verifies the passkey signature
before returning a decision. It never edits inputs or creates persistent rules;
timeouts, cancellations, or errors leave the native prompt open. See
[browser approval trust](../SECURITY.md#who-you-trust-for-browser-approvals).
