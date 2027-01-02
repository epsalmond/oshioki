# Agent context, session openers, and safety filters

Coding agents can explain why they need `sudo`, you can jump from the Mac
approval prompt straight to the agent's terminal, and an approver-side safety
filter can annotate or auto-deny risky requests before Touch ID.

**Core invariant:** a safety filter never auto-approves. It only annotates
(`ok` / `warn`) or, when configured for a host, denies (`auto_deny`).

<p align="center">
  <img src="images/mac-approval-prompt.png" width="54%" alt="Mac Touch ID approval prompt showing an unverified agent claim from OSHIOKI_REASON, safety filter strip, and Open in Rex button">
</p>

## 1. Agent skill and `OSHIOKI_REASON`

Install the agent skill stub on hosts where coding agents run `sudo` (also
offered during `oshioki-laptop-setup` and `oshioki approvals install`):

```sh
oshioki skill setup    # Debian/Ubuntu: /usr/share/oshioki/oshioki skill setup
```

This writes a lightweight stub to `~/.agents/skills/oshioki/SKILL.md` that
points agents at `oshioki __internal skill` so instructions stay matched to
your installed version—teaching them to set `OSHIOKI_REASON`, pass session
locators, and react cleanly to safety-filter denials. Manage it with
`oshioki skill status` and `oshioki skill remove`.

Agents attach a one-line explanation via `OSHIOKI_REASON` (up to 512 chars):

```sh
OSHIOKI_REASON="Reload caddy after validating Caddyfile syntax" \
  sudo systemctl reload caddy
```

Every approval surface renders `OSHIOKI_REASON` separately under an
**"Unverified claim"** label—treat it as untrusted text and verify the actual
command.

## 2. Session openers (opt-in)

Session openers add an **"Open in \<Terminal\> ↗"** button to the macOS
approval window. Because the requesting host supplies the pane/block ID,
openers are disabled by default and remote hosts require an explicit
`opener_host` allow-list entry in your Touch-ID-signed config.

The plugin and PAM module automatically capture session locators from the
invoking shell:

| Variable | Kind | Format |
| --- | --- | --- |
| `REX_BLOCK` | `rex` | `block:<hex-or-hyphen>` |
| `WEZTERM_PANE` | `wezterm` | digits |
| `KITTY_WINDOW_ID` | `kitty` | digits |
| `TMUX_PANE` | `tmux` | `%<digits>` |
| `ITERM_SESSION_ID` | `iterm2` | non-control string containing `:` |
| `OSHIOKI_SESSION_ORIGIN` | `<kind>` | `<kind>:<target>` (explicit override) |

Enable on your Mac (signs config with Touch ID):

```sh
oshioki-agent openers enable --enabled=true
# Required for each remote NATS host you want to jump into:
oshioki-agent filter host prod-web --opener-host prod-web
```

Register a custom opener executable (`execve`, no shell; receives one JSON
object on stdin with a 5s timeout):

```sh
oshioki-agent openers add wezterm --label WezTerm /usr/local/bin/open-wezterm-pane
```

```json
{ "version": 1, "kind": "wezterm", "target": "42", "host": "devbox", "mapped_host": "devbox", "user": "alice", "session": "Investigate logs" }
```

## 3. Approver-side safety filters

Safety filters run on your Mac using API keys from your login Keychain.
Configure a global default and optional per-host overrides:

- **`off`** — disabled.
- **`annotate`** — opens Touch ID immediately and updates the banner in place
  (late warnings re-arm the 1-second review gate).
- **`auto_deny`** — runs before Touch ID; a `deny` verdict rejects `sudo`,
  logs an **Auto-denied** Ledger receipt, and posts a macOS notification.
  Filter errors/timeouts always fail open to the human Touch ID prompt.

### TypeSafe AI Jev (`jev`, recommended)

Jev returns numeric probabilities (`risk`, `matches_reason`,
`prompt_injection`), and Oshioki formats all banner/feedback text itself so
prompt injections can't control UI prose.

```sh
oshioki-agent filter setup --provider jev --policy annotate
oshioki-agent filter set-key --account oshioki-filter-jev
oshioki-agent filter host prod-db --policy auto-deny
oshioki-agent filter test
```

Default denial thresholds: `block_deny = 0.75`, `injection_deny = 0.70`,
`reason_mismatch_deny = 0.20`.

### Tool-less Claude CLI (`claude-cli`)

```sh
oshioki-agent filter setup --provider claude-cli --model haiku --policy annotate
oshioki-agent filter test
```

Runs `claude` with `--tools ""`, strict MCP/safe-mode flags, an empty temp
cwd, and a scrubbed environment. Non-deterministic adapters (`claude-cli`,
custom `command`/`http`) have model prose discarded on `ok`, labeled
unverified on `warn`, and replaced with a fixed refusal on `auto_deny`.
*(Codex CLI is omitted as a preset until it supports a zero-tool mode.)*

### Custom command or HTTPS adapter

- `--provider command --command /path/to/filter --arg`
- `--provider http --endpoint https://...` (optional Bearer token via
  `keychain:<account>` or `env:<VAR>`)

Filters receive request metadata with environment **names** only (never values)
and return `{"verdict": "ok"|"warn"|"deny", "summary": "...", "feedback": null, "signals": []}`.
Avoid putting secrets in command arguments or `OSHIOKI_REASON` when using an
external filter provider.

## 4. Tamper-evident configuration on macOS

`~/.config/oshioki/safety-filter.json` and `~/.config/oshioki/openers.json`
are signed with your Secure Enclave key (`agent-settings.sig`) plus a
monotonic generation counter in the login Keychain (`dev.oshioki.agent.settings-gen`).
If either file is modified outside Oshioki, the agent disables openers and
shows a warning banner until you re-save with Touch ID.
