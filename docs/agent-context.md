# Agent context, session openers, and safety filters

Oshioki lets coding agents explain why they need `sudo`, lets approvers jump
straight to the originating terminal or harness session, and can run an
approver-side safety filter before or alongside the Touch ID prompt.

**Core invariant:** a safety filter can never approve a command. It only
annotates (`ok` / `warn`) or, when explicitly configured for a host, denies
(`auto_deny`) before prompting the human.

---

## 1. Agent skill and `OSHIOKI_REASON`

Install the lightweight agent skill stub on any host where coding agents run
`sudo`:

```sh
oshioki skill setup
```

During interactive `oshioki-laptop-setup` or `oshioki approvals install` runs,
the installer offers to install the stub automatically (pass `--install-skill`
or `--no-skill` to control it non-interactively).

The stub lives at `~/.agents/skills/oshioki/SKILL.md` and tells agents to run
`oshioki __internal skill` (or `/usr/local/sbin/oshioki __internal skill` when
`oshioki` is outside non-root `PATH`) so the instructions always match the
installed Oshioki version. Manage it with:

```sh
oshioki skill status
oshioki skill remove
```

### Passing context with `sudo`

Agents set `OSHIOKI_REASON` to a concise single-line explanation (at most 512
characters; newlines and tabs are folded to spaces; other control characters
and overlong strings are dropped):

```sh
OSHIOKI_REASON="Reload caddy after validating Caddyfile syntax" \
  sudo systemctl reload caddy
```

In every approval surface (macOS approval window, browser approval page, and
terminal prompt), `OSHIOKI_REASON` is rendered separately from the signed
command under an **"Unverified claim"** label (`"The agent says it wants to do
this"`). Treat it as untrusted text from the requesting process—always verify
the actual executable, arguments, working folder, and environment before
approving.

---

## 2. Session openers (opt-in)

Session openers add a clickable **"Open in \<Terminal\> (unverified) ↗"** pill
in the macOS approval window so you can inspect the agent's live terminal
before approving. The pill visibly marks the locator as unverified.

### Automatic origin capture on the requesting host

The sudo plugin and PAM module capture an optional origin locator from the
invoking environment without affecting authentication:

| Environment variable | Origin `kind` | Accepted format |
| --- | --- | --- |
| `OSHIOKI_SESSION_ORIGIN` | `<kind>` | `<kind>:<target>` (lowercase `kind`, non-control `target`, never starting with `-`; `kind=rex` strictly requires `block:<hex-or-hyphen>`) |
| `REX_BLOCK` | `rex` | `block:<hex-or-hyphen>` |
| `WEZTERM_PANE` | `wezterm` | ASCII digits |
| `KITTY_WINDOW_ID` | `kitty` | ASCII digits |
| `TMUX_PANE` | `tmux` | `%<digits>` |
| `ITERM_SESSION_ID` | `iterm2` | non-control string containing `:` |

### Enabling openers on the approver Mac

Session openers are **disabled by default** (opt-in). To enable them:

1. Open **Settings…** from the Ledger window or run `oshioki-agent preferences`,
   check **Enable session opener pill**, and click **Save** (Touch ID signs the
   configuration). Or run:

   ```sh
   oshioki-agent openers enable --enabled=true
   ```

2. **Remote hosts require an explicit allow-list entry.** To prevent an
   unverified remote request from redirecting `rex -S` to an arbitrary server
   or `host:port`, Oshioki only displays or invokes a session opener for a
   remote host when you explicitly set `opener_host` for that host in your
   signed configuration:

   ```sh
   oshioki-agent filter host prod-web --opener-host prod-web
   ```

   Colons (`:`) and leading hyphens (`-`) are rejected in `opener_host`.
   Only requests arriving over the approver's own local Unix socket count as
   local; every remote NATS request requires an explicit `opener_host` entry
   even if it declares the same hostname as the Mac.

### Adding a custom opener for another terminal or harness

Register any local executable by `kind` (Oshioki uses `execve` directly, never
a shell, and never opens arbitrary URI schemes from remote requests):

```sh
oshioki-agent openers add wezterm \
  --label WezTerm \
  /usr/local/bin/open-wezterm-pane
```

Oshioki passes a single JSON object on `stdin` with a 5-second timeout:

```json
{
  "version": 1,
  "kind": "wezterm",
  "target": "42",
  "host": "devbox",
  "mapped_host": "devbox",
  "user": "alice",
  "session": "Investigate logs"
}
```

---

## 3. Approver-side safety filters

Safety filters run on the approver device (your Mac) using credentials stored
in your login Keychain. Nothing on the requesting host can read your filter
API key or bypass the approver's policy.

### Policies

Configure a global default policy and optional per-host overrides:

- **`off`** — filter does not run.
- **`annotate`** — the approval window opens immediately while the filter runs
  in the background and updates the strip in place. If a late `warn` or
  `recommends deny` verdict arrives after Touch ID is armed, Oshioki
  invalidates the armed biometric context and requires a fresh 1-second review.
- **`auto_deny`** — runs the filter before showing the Touch ID window. A
  `deny` verdict returns an ECDH-authenticated `FilterDenyV1` rejection to the
  requesting `sudo` command, records an **Auto-denied** receipt in the Ledger,
  and posts a coalesced macOS notification that opens the Ledger when clicked.
  Older hooks that do not advertise `supports_filter_deny` automatically
  downgrade to `annotate` so they never hang.
- **Fail-open to human:** if the filter times out, errors, or returns malformed
  output, Oshioki falls through to the human Touch ID prompt with an amber
  warning strip. It never auto-approves.

### Recommended provider: TypeSafe AI Jev (`jev`)

Jev (`POST https://api.typesafe.ai/v1/systemone`) returns bounded numeric
probabilities (`risk`, `matches_reason`, `prompt_injection`) rather than
free-form prose. Oshioki formats all summary and denial-feedback text itself
from those probabilities, so a prompt-injected agent cannot write arbitrary
text into approval chrome or denial stderr.

```sh
oshioki-agent filter setup --provider jev --policy annotate
oshioki-agent filter set-key --account oshioki-filter-jev
oshioki-agent filter host prod-db --policy auto-deny
oshioki-agent filter test
```

Default denial thresholds (`0.05..=1.0` for `block_deny` and `injection_deny`,
`0.0..=0.95` for `reason_mismatch_deny`):

- `block_deny`: `0.75`
- `injection_deny`: `0.70`
- `reason_mismatch_deny`: `0.20`

### Opt-in provider: Tool-less Claude CLI (`claude-cli`)

You can point the filter at a local Claude Code CLI:

```sh
oshioki-agent filter setup --provider claude-cli --model haiku --policy annotate
oshioki-agent filter test
```

Oshioki invokes `claude` with `--tools "" --strict-mcp-config --safe-mode
--disable-slash-commands --no-session-persistence --output-format json
--json-schema ...`, an empty temporary working directory, and a scrubbed
environment (no `NATS_*` or `OSHIOKI_*` variables).

**Important caveats for LLM adapters (`claude-cli`, custom `command`, custom
`http`):**

- Because an LLM reads untrusted `argv` and `OSHIOKI_REASON`, a prompt
  injection could influence its verdict or prose.
- Oshioki mitigates this in three ways:
  1. On an `ok` verdict, model-authored text is **always discarded** and
     replaced with `"No issues flagged; review the command before approving."`
     and custom adapter `signals` are dropped for all non-deterministic
     adapters.
  2. On `warn` / `deny` annotations, non-deterministic text is explicitly
     prefixed with `"Filter output (unverified): "`.
  3. On `auto_deny`, non-deterministic adapters never send free text back to
     the requester over `FilterDenyV1`—the requester receives a fixed
     Oshioki-generated refusal string, while the adapter's full text stays in
     your local encrypted Ledger.

### Why Codex CLI is not included as a built-in preset

`codex exec` currently retains local read-only shell access even under
`--sandbox read-only`. Evaluating an untrusted remote `OSHIOKI_REASON` with a
filter that has local filesystem/shell tools risks exposing files on the
approver's Mac. Oshioki therefore does not ship a Codex CLI preset until Codex
supports a zero-tool mode.

### Custom command and HTTPS adapters

- **Custom command (`--provider command --command /path/to/filter --arg`)**:
  reads canonical request JSON on `stdin` and writes canonical verdict JSON to
  `stdout` (capped at 64 KiB, 500–30000 ms timeout, empty sandbox working
  directory, scrubbed environment).
- **Custom HTTP (`--provider http --endpoint https://...`)**: sends the same
  canonical request JSON via `POST` (`https://` required outside `127.0.0.1` /
  `::1`, redirects disabled, 64 KiB response cap, optional Bearer token via
  `keychain:<account>` or `env:<VAR>`).

Canonical input sent to custom adapters (environment **names** only—values are
withheld):

```json
{
  "version": 1,
  "request_id": "...",
  "host": "web-01",
  "user": "alice",
  "uid": 1000,
  "runas_uid": 0,
  "command": "/usr/bin/systemctl",
  "argv": ["/usr/bin/systemctl", "reload", "caddy"],
  "cwd": "/etc/caddy",
  "env_names": ["PATH", "HOME"],
  "caller_chain": ["sudo (1000)", "agent (999)"],
  "session": "TLS renewal",
  "agent_reason": "Reload caddy after validating Caddyfile syntax"
}
```

Canonical verdict returned by custom adapters (`"ok"`, `"warn"`, or `"deny"`):

```json
{
  "verdict": "warn",
  "summary": "Restarts a system service; verify the unit name.",
  "feedback": null,
  "signals": [{ "label": "scope", "value": "systemd" }]
}
```

### Cost and third-party data disclosure

When a safety filter is enabled for a host, **every** incoming sudo request
from that host triggers a filter call on the approver (and incurs any API cost
billed by your configured provider). The filter receives `host`, `user`, `uid`,
`runas_uid`, `command`, `argv`, `cwd`, `env_names` (never values),
`caller_chain`, `session`, and `agent_reason`. Never put secrets in command
arguments or `OSHIOKI_REASON`.

---

## 4. Tamper-evident configuration on macOS

Configuration lives in `~/.config/oshioki/safety-filter.json` and
`~/.config/oshioki/openers.json` (both mode `0600`), accompanied by
`~/.config/oshioki/agent-settings.sig`.

When you click **Save** in **Settings…** (`oshioki-agent preferences`) or save
changes via `oshioki-agent filter ...` / `oshioki-agent openers ...`, Oshioki
signs the candidate file contents and a monotonic generation counter under
`oshioki/agent-config/v1\0` with your device's Secure Enclave key (one Touch ID
prompt) **before** writing any files, and tracks the generation floor in memory
and in your login Keychain. On every incoming sudo request, the agent reads the
config files once, verifies the signature and generation floor over those exact
bytes with no Touch ID prompt, and parses directly from the verified bytes.

If another local process modifies, rolls back, or deletes the config files
outside Oshioki:

- The agent refuses to trust the modified/deleted safety filter (no green
  `"low risk"` strip, no `auto_deny`) and shows an amber warning banner:
  **"Settings were modified outside Oshioki; re-save in Preferences."**
- Session openers are disabled until you re-enter your desired settings in
  Preferences (which intentionally refuses to pre-fill tampered files) and
  re-save with Touch ID. The CLI also refuses to edit and re-sign untrusted
  files on disk.
- **Threat-model boundary:** while the `oshioki-agent` daemon stays running,
  its in-memory generation high-water mark detects deletion of all three files
  and rollback to an older signed snapshot. Across restarts (and in standalone
  CLI or Preferences invocations, which read the floor from the login keychain),
  a same-user adversary with full control of your login keychain and process
  lifecycle could delete the keychain floor item
  (`dev.oshioki.agent.settings-gen`), either remove all three files (reverting
  to unconfigured / fail-open to human Touch ID) or replay an older
  configuration you previously signed (including an earlier policy or opener
  setting), and restart the agent. They still cannot forge new unsigned
  settings, point the filter at an unsigned script to fabricate a green
  `"low risk"` banner, or auto-approve a command. If the keychain floor item
  is ever corrupted or exhausted, remove `dev.oshioki.agent.settings-gen` in
  Keychain Access and re-save your settings in Preferences.
