# Browser approvals for Codex and Claude Code

Oshioki can answer one pending Codex or Claude Code permission request from an
enrolled browser. Each signed decision applies to that invocation only. A
phone approval does not add a native permission rule or change the tool input.
If the phone is unavailable, the request expires, or its result cannot be
verified, Oshioki returns no decision and the native agent keeps its usual
permission flow.

## Set up a user profile

Run setup as the account that runs Codex or Claude Code. Do not use `sudo`.

Choose the executable in each shell you use for setup, install, or uninstall.
On Debian or Ubuntu, the package installs it outside `PATH`. Use the packaged
binary directly without activating sudo approval.

```sh
OSHIOKI=/usr/share/oshioki/oshioki
```

For Homebrew, use `OSHIOKI=oshioki`. For a release build from source, run
`OSHIOKI="$PWD/target/release/oshioki"` from the checkout root.

Choose one of these connections.

### On this machine with Tailscale Serve

For a private server on the same Mac or Linux machine as your agent,
install the [managed phone server prerequisites](phone-enrollment.md#1-make-the-server-reachable).
Run the following as your normal user. On Homebrew use `oshioki-phone-setup`
in place of `/usr/sbin/oshioki-phone-setup`.

```sh
/usr/sbin/oshioki-phone-setup --server-only --check
/usr/sbin/oshioki-phone-setup --server-only
```

This starts the server and a loopback broker without changing sudo.
Use the printed HTTPS origin **without** `/setup` and the printed
`requester.env` path. Keep this file private on the same machine.

```sh
"$OSHIOKI" approvals setup --profile work \
  --server-url https://node.example.ts.net:18444 \
  --nats-config ~/.local/share/oshioki/phone-server/requester.env
```

On Linux, `ss` can hide the process that owns the Serve port. When the
saved settings and the entire route still match, repeating `--server-only`
can check the running loopback and HTTPS endpoints without modifying the
server. That check does not test the tool login. The profile setup above
tests the credentials. Setup still refuses to take over an occupied port.

### Directly to a separate Tailscale server

Ask the operator for the [direct server origin and `tools` grant](tailscale.md).
Use a fresh profile. This connection needs no NATS credentials.

```sh
"$OSHIOKI" approvals setup --profile work --tailscale \
  --server-url https://node.example.ts.net:18444
```

### With an existing NATS server

Ask the server operator for a private NATS requester config containing only
`NATS_URL`, `NATS_USER`, and `NATS_PASS`. It must be owned by your account and
mode `0600`.

```sh
"$OSHIOKI" approvals setup \
  --profile work \
  --server-url https://sudo.example.com \
  --nats-config ~/.config/oshioki/requester.env
```

### Finish enrollment

Setup creates a fresh profile below
`${XDG_CONFIG_HOME:-~/.config}/oshioki/approvals/work`, stores its enrollment
and device records in owner-only files, and prints a browser enrollment URL.
Open `/setup` in the browser app. Choose **Add an enrollment** if you
already have one, paste the complete URL and finish
the passkey prompt. Check the reported kind and type the first 12 characters
of the fingerprint shown in the browser at the setup terminal.
See [phone enrollment](phone-enrollment.md) for browser and
passkey requirements.
The profile remains separate from `/etc/oshioki`; setup does not copy the host's
sudo credentials or pinned devices. Running setup again with the same server
and transport settings selects the profile and reuses its enrolled browser. Use a
new profile name to connect a different server or credential.

### Broker permissions

For NATS deployments, grant the profile only the subjects used by enrollment
and this requester.

| Direction from the profile | Subjects |
| --- | --- |
| Publish | `oshioki.enrollment.intent`, `oshioki.enrollment.activation.>`, `oshioki.tool.request` |
| Subscribe | `oshioki.enrollment.submission.>`, `oshioki.tool.delivery.>`, `oshioki.tool.ack.>`, `oshioki.tool.verdict.>` |

The server role must receive `oshioki.tool.request` and publish the matching
`oshioki.tool.delivery.<id>`, `oshioki.tool.ack.<id>`, and
`oshioki.tool.verdict.<id>` replies. Keep those permissions on separate
requester and server accounts; do not copy the broader sudo-hook credentials
into a user profile.

## Install or remove the hooks

Use the executable you selected above even if setup prints a command
starting with `oshioki`. The installer records its own path in both hooks.

```sh
"$OSHIOKI" approvals install codex claude
```

The installer adds an Oshioki-owned `PermissionRequest` command hook to each
user settings file and preserves other hooks, permission settings, and sandbox
settings. It sets the native hook timeout to 120 seconds. Codex requires its
normal hook review: open `/hooks` and trust the new definition. Oshioki does
not bypass that review. Restart each agent to load its settings.

Remove the Oshioki-owned entries with:

```sh
"$OSHIOKI" approvals uninstall codex claude
```

Uninstall leaves unrelated entries in both settings files intact.

## What the phone decides

The hook sends the complete native permission event, including the tool input
and working directory, to the enrolled browser through a separate tool approval
request. The browser signs an approve or deny response for that one request.
Oshioki verifies the signature against the user's pinned browser registry before
returning the native decision. It does not edit the input, remember the result,
or add persistent permission rules.
Browser approval requires [trust in the server operator and any TLS
terminator](../SECURITY.md#who-you-trust-for-browser-approvals) that can change
the review page.

Only Codex and Claude Code `PermissionRequest` events are handled. Malformed,
duplicate-key, unsupported, oversized, expired, cancelled, or unverifiable
requests produce no Oshioki decision. The hook prints native JSON on stdout
only after a signature verifies; otherwise stdout stays empty so the native
permission flow remains in control.
