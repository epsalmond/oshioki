# Approve local sudo

On a Mac, Oshioki approves `sudo` with Touch ID over a local Unix socket—no
server or network needed.

## Set up

[Install Oshioki](install.md), keep a second root shell open until `sudo true`
works, and run as your normal user:

```sh
oshioki-laptop-setup --local
```

This creates a Secure Enclave identity, pins it on the Mac, configures the
local socket, and starts the agent at login. Re-running it preserves your
existing identity. (Linux source builds run `scripts/oshioki-laptop-setup --local`
and require an open agent terminal plus the normal sudo password.)

If sudo ever stops working, recover from your open root shell with
[restore ordinary sudo](../RUNBOOK.md#restore-ordinary-sudo).

## Use and verify

```sh
sudo oshioki status
sudo -k
sudo true
```

Approve the Touch ID prompt. If Oshioki is unavailable, macOS falls back to
your password in a foreground terminal (unless smart cards are enforced or
`sudo -n` is used); Linux runs PAM in parallel.

To attach a label from your shell:

```sh
export OSHIOKI_SESSION=maintenance
```

See [Mac approvals](mac-approvals.md) for window behavior and
[the runbook](../RUNBOOK.md) for troubleshooting.

## Sudo authentication through PAM

Oshioki supports two sudo modes:

| Mode | What you approve | Passwords & timestamps |
| --- | --- | --- |
| **Approval plugin** (default) | Exact command, arguments, and environment | Checks every command; uses a managed `NOPASSWD` rule once `sudo -V` confirms the plugin is loaded. |
| **Contextual PAM** (opt-in) | A sudo authentication with advisory command context | Uses sudo's normal password fallback and warm timestamp caching. |

To switch a configured Mac to contextual PAM (keep a second root shell open):

```sh
oshioki-laptop-setup --local --contextual-pam
sudo install-oshioki-hook --contextual-pam-status
sudo -k
sudo true
```

On Linux, run `sudo /usr/share/oshioki/install-oshioki-hook --contextual-pam`
after pairing a Mac or browser. See [the PAM contract](../pam/README.md) for
supported PAM layouts and failure controls.

### Non-interactive sudo

In contextual PAM mode, `sudo -n` normally exits before calling PAM when
authentication is required. On classic sudo 1.9.10+, you can opt an agent
account into Oshioki-backed non-interactive authentication:

```sh
sudo visudo -f /etc/sudoers.d/oshioki-noninteractive-auth
```

Add (replacing `alice` with the agent account):

```sudoers
Defaults:alice noninteractive_auth
```

Verify with `sudo visudo -c`, then test from that account:

```sh
sudo -k
sudo -n true
```

This triggers an Oshioki prompt instead of failing immediately. Note that any
non-TTY process running as that account can trigger a cold `sudo -n` prompt, so
review unexpected requests carefully.
