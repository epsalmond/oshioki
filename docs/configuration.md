# Configuration reference

For setup commands, use [local sudo](local-sudo.md),
[remote sudo](remote-sudo.md), or [phone enrollment](phone-enrollment.md).

## Where settings live

| File | Owner and purpose |
| --- | --- |
| `/etc/oshioki/install.env` | Root-owned, mode 0600; installer inputs |
| `/etc/oshioki/config.env` | Root-owned hook runtime settings; the sudo lanes never read the caller's environment |
| `/etc/oshioki/hook.json` | Hook origin, RP ID, and server URL |
| `/etc/oshioki/devices.json` | Pinned device registry |
| `/etc/oshioki/owner.json` | Private host secret for server enrollment and revocation, root-owned 0600 |
| `/etc/oshioki/direct.json` | Address and private key for the [direct Mac](direct-mac.md) route, root-owned 0600. Written by `oshioki direct setup` |
| `~/.config/oshioki/agent.json` | User-owned, mode 0600; native identity |
| `~/.config/oshioki/safety-filter.json` | User-owned, mode 0600; approver safety filter & per-host policies/opener aliases ([guide](agent-context.md)) |
| `~/.config/oshioki/openers.json` | User-owned, mode 0600; opt-in session openers ([guide](agent-context.md)) |
| `~/.config/oshioki/agent-settings.sig` | User-owned, mode 0600; device signature over `safety-filter.json` and `openers.json` |
| `~/.config/oshioki/direct.json` | User-owned, mode 0600; [direct listener](direct-mac.md) settings and the hosts it allows. Written by `oshioki-agent direct` |
| `~/.config/oshioki/agent.env` | Agent environment for terminal startup |
| `${XDG_CONFIG_HOME:-~/.config}/oshioki/approvals/<profile>/` | User-owned, mode 0700; browser approval profile and pinned browser devices |
| Mac LaunchAgent plist | Agent environment for autostart; private because it can contain credentials |
| `/etc/oshioki/server.env` | Environment for the Debian system server |

The installer rejects symlinked, non-root-owned, or non-0600 configuration and
unknown keys. Setup helpers preserve existing identities and device records.

## Device revocation

**Revoke a lost device on every host where it was pinned.** Run
`sudo oshioki revoke <fingerprint>` on each one. Local disable commits before
any network operation. Native approvals use local pins and can still work
on other hosts even after the server disables the device.

On a Mac using the approval plugin, follow the
[recovery steps](../RUNBOOK.md#device-management) before revoking the last
device that can approve. Until then the command refuses, and changes neither
the local registry nor the server.

The hook removes its inactive record after the server acknowledges the request.
Without an acknowledgement, retry the command to finish. The inactive record
blocks pinning or enrolling that fingerprint until cleanup. You can retry even
if the record is absent. The hook checks server status over HTTPS when possible.
After cleanup, the command exits with status 0 only when the server reports
no active record. It exits with status 1 if the record is still active or
the hook cannot verify its status. The local device remains disabled in
both cases. A proxy error page cannot confirm revocation.

The first host to enroll a new identity with an updated hook and server owns
its server record. Only that host can change its label, reactivate it or
disable server access and push. Other hosts can pair with the same active
record using the same label. They can still disable their own pins.
Keep `owner.json` in protected backups and never clone it to another host.
If the file is lost, restore it and retry revocation. A newly generated file
cannot manage the old server record. If the enrolling host or its original
file is gone, local revocation on every remaining host still protects
those hosts even while server access and notifications remain active.

Existing devices remain usable. An older, unowned record can still be
revoked by any hook on the broker, but the updated server refuses changes
and reactivation. To gain ownership, enroll a fresh browser credential or
[replace the native identity](../RUNBOOK.md#re-pairing) and pair it again on each host.
Repeating enrollment with an unchanged identity preserves its existing owner.

Each local revoke increments `revocation_epoch` in `devices.json`. This
invalidates **all outstanding command and authentication requests**, including
requests addressed to other devices. Newly captured requests can proceed. A
command authorized before the local disable commit may still execute afterward;
revocation does not cancel an authorization that already passed its final gate.

The registry directory must belong to the hook's effective user with no group
or other access (normally root, mode 0700); the registry and stable
`.devices.lock` / `.devices-lifecycle.lock` files must also be private regular
files (normally mode 0600). Symlinks are refused. Do not delete or replace lock
files while hooks are running. Hook installation, Debian reconfiguration, and
phone configuration tighten an existing owner-controlled directory (including
legacy mode 0750) to 0700 without rewriting the registry or replacing locks.
They refuse symlinked, foreign-owned, or group/world-writable directories; fix
those paths explicitly before setup. Concurrent management operations return a
busy error and can be retried. Enrollment and revocation serialize their bounded
remote work separately from short registry transactions.

Legacy registries without an epoch load as epoch zero. Wire records and signed
request bytes are unchanged. Every new hook mutation preserves the epoch and
signature-counter high-water marks. Older hooks ignore the epoch and do not
participate in locking: running mixed versions or rolling back restores the
revocation race. The lifecycle lock orders live cooperating local operations;
it cannot fence delayed remote messages from an earlier timeout or crash.

## NATS settings

These apply separately to the hook, server, and native agent:

| Variable | Meaning |
| --- | --- |
| `NATS_URL` | Broker URL; use `tls://` outside loopback. TLS checks hostname and system trust roots. |
| `NATS_USER`, `NATS_PASS` | Set both together. Give each role its own credentials. |
| `OSHIOKI_ALLOW_PLAINTEXT_NATS` | Development-only override: `1`, `true`, or `yes`. |
| `OSHIOKI_TRANSPORT` | Defaults to `nats`. Set `tailscale` on a fresh Linux server and its browser requesters for [direct HTTPS](tailscale.md#direct-https). |

In the default mode, a hook without `NATS_URL` must have a local socket or a
[direct Mac](direct-mac.md).
An agent without it serves only the socket. Direct HTTPS uses the server
origin in `hook.json` and the requester's private `owner.json`. Leave NATS
settings out of a direct profile. Native remote agents use NATS, a direct
Mac connection, or both.

Laptop setup takes the **agent's** role from `OSHIOKI_AGENT_NATS_URL`,
`OSHIOKI_AGENT_NATS_USER`, and `OSHIOKI_AGENT_NATS_PASS`. In server mode those
go in `install.env`; local setup reads them from its environment. It never
copies hook credentials to the agent. Re-runs preserve an existing LaunchAgent
environment unless `--reconfigure` is supplied.

## Hook and installer

| Setting | Meaning |
| --- | --- |
| `OSHIOKI_CONFIG_DIR` | Hook state directory for operator verbs, default `/etc/oshioki`; a user-owned directory keeps the caller's curl config for development. Ignored by the sudo `check` and `authenticate` verbs. |
| `OSHIOKI_ORIGIN`, `OSHIOKI_RP_ID` | Installer inputs for the browser origin and relying-party hostname. |
| `OSHIOKI_AGENT_SOCKET` | Socket path in hook `config.env`, tried before the remote transport. |
| `OSHIOKI_LOG` | Hook terminal logging, e.g. `info` or `audit=info`; set in `config.env`. |
| `OSHIOKI_CONTEXTUAL_PAM=1` | Explicit opt-in for Debian package migration; laptop setup also accepts it in the environment or `--contextual-pam`. |
| `OSHIOKI_SUDO_USER` | User for the plugin's sudoers rule; otherwise the installer uses `SUDO_USER`. |
| `HOOK_BIN`, `PLUGIN_BIN`, `PAM_MODULE_BIN`, `OSHIOKI_CHECKSUMS` | Optional artifact overrides; packaged installers discover their own files. |
| `OSHIOKI_OPENER` | Test-only executable override for `watch`; receives one URL argument. |

PAM opt-in waits until a hardware-backed device is active. Once migrated, host
state keeps subsequent package updates on PAM even if the opt-in key is removed.

## Native agent

| Variable | Meaning |
| --- | --- |
| `OSHIOKI_AGENT_STATE` | Identity directory, default `~/.config/oshioki`; `--state` also selects it. |
| `OSHIOKI_AGENT_SOCKET` | Default `agent.sock` inside the identity directory. A live socket prevents a second agent. |
| `OSHIOKI_APPROVAL_UI` | On macOS, set to `sheet` to use the system Touch ID sheet for both native approval lanes. The embedded window is the default on macOS 12 and later when available. |
| `RUST_LOG` | Agent diagnostics. The privileged sudo hook does not honor caller-controlled `RUST_LOG`. |

## Server

`oshioki-server` reads settings from the process environment and optionally
from a private `KEY=VALUE` file passed with `--env-file <PATH>` or
`OSHIOKI_ENV_FILE=<PATH>` (`--env-file` takes precedence). Explicit process
environment variables override values from the file. The file path must be
absolute, regular (not a symlink), at most 64 KiB, owned by root or the
server's effective user, mode `0600` or `0640` (not group-writable or
world-accessible) inside a non-world-writable parent directory, and contain
only recognized server, NATS, or `RUST_LOG` keys.

These are binary defaults, not Compose test values:

| Variable | Default / meaning |
| --- | --- |
| `OSHIOKI_ENV_FILE` | Optional absolute path to a private `KEY=VALUE` server configuration file; overridden by `--env-file <PATH>`. |
| `OSHIOKI_LAUNCHD_SOCKET` | macOS only: optional `launchd` `Sockets` dictionary name to adopt via `launch_activate_socket`; overridden by `--launchd-socket <NAME>`. On Linux, `oshioki-server` automatically adopts a verified systemd `LISTEN_FDS=1` socket when `LISTEN_PID` matches. |
| `OSHIOKI_LISTEN` | Defaults to `127.0.0.1:8443` behind an HTTPS proxy. Direct mode requires the Linux node's Tailscale IP and the HTTPS origin's port. Must match the bound address of any systemd/launchd activated socket. |
| `OSHIOKI_ORIGIN` | Public HTTPS origin; must match the hook and browser. |
| `OSHIOKI_RP_ID` | WebAuthn relying-party hostname. Keep stable after enrollment. |
| `OSHIOKI_STATE_PATH` | Writable SQLite database path; use persistent storage. |
| `OSHIOKI_VAPID_KEY_PATH` | Defaults beside the database to `vapid-private.pem`; created privately on first start. Preserve across updates. |
| `OSHIOKI_VAPID_SUBJECT` | Defaults to the origin; optional `https:` or `mailto:` contact URI. |
| `OSHIOKI_NTFY_URL` | Optional independent notification broker. |
| `OSHIOKI_DARWIN_DIST` | Optional directory of immutable Mac distribution artifacts. |

`/healthz` reports server and Web Push readiness; it cannot prove delivery to a
phone. See [server requirements](requirements.md) for infrastructure.

## Session labels and agent context

Set a label in the shell invoking sudo:

```sh
export OSHIOKI_SESSION=maintenance
# Or, inside tmux:
export OSHIOKI_SESSION=$(tmux display-message -p '#S:#W')
```

For agent-supplied explanations (`OSHIOKI_REASON`), session jump links
(`OSHIOKI_SESSION_ORIGIN`, `REX_BLOCK`, `WEZTERM_PANE`, `KITTY_WINDOW_ID`,
`TMUX_PANE`, `ITERM_SESSION_ID`), and approver-side safety filters, see the
[agent context and safety filters guide](agent-context.md).

The plugin captures it before sudo's environment reset. Labels are limited to
64 printable characters after trimming; invalid values are ignored.
Over SSH, set the variable on the remote host or configure SSH's
`SendEnv`/`AcceptEnv` pair. Oshioki does not discover agent-session names itself.

## Development and browser relay

`scripts/dev` manages `OSHIOKI_UID`, `OSHIOKI_HOST_UID`,
`OSHIOKI_STATE_ROOT`, and `OSHIOKI_HTTP_PORT`. Test-only overrides belong to
the test harness. See [contributing](../CONTRIBUTING.md).

The browser relay uses its own private JSON configuration and signing keys;
see [browser ceremonies](browser-ceremony-relay.md).
