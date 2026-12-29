# Approve local sudo

On a Mac, Oshioki can approve sudo through Touch ID without a server or network.

## Set up

[Install Oshioki](install.md). Keep a second root shell open until you
verify a cold `sudo true` as your ordinary user. If sudo stops working,
[restore ordinary sudo](../RUNBOOK.md#restore-ordinary-sudo) from that shell.

Run setup as your logged-in user:

```sh
oshioki-laptop-setup --local
```

Setup creates a Secure Enclave identity, pins its public record on this host,
configures a local socket, and starts the agent at login. Re-running it preserves
the identity. If you already have a software identity, Mac setup stops
before asking for sudo. The LaunchAgent has no terminal for software
approvals. You can still run `oshioki-agent run` in a terminal.

One administrator approval covers the local install. Setup verifies a private
copy of the scripts, manifest, hook, plugin, device record, configuration and
any requested PAM module before writing system files. It removes the copy
on exit. If you selected PAM, you review that migration before the agent
restarts. See [what setup verifies](install.md#what-setup-verifies).

If you decline the PAM migration or its preview fails, setup still starts
the Mac agent and exits with an error. The preceding sudo configuration
remains in effect. If applying or verifying the migration fails, keep the
second root shell open. Check both `install-oshioki-hook --prelaunch-status`
and `install-oshioki-hook --contextual-pam-status` there before closing it.

Linux source users run `scripts/oshioki-laptop-setup --local`;
their software agent needs an open terminal and the normal sudo password.

## Use and verify

Run your usual sudo command. On the default approval-plugin setup, review the
summary on the Touch ID sheet and approve. The command runs after approval.
If the approval service is unavailable or the hook fails locally, the Mac
can ask for your password in the foreground terminal through Apple's
`login` service. This fallback never offers Touch ID or Apple Watch.
Macs that enforce smart cards still have no password fallback, as in v0.6.0.
Keep a recovery shell available if your Mac requires a smart card or has
a customized `login` service. An explicit denial or interrupt ends the
request. The plugin skips fallback with `sudo -n` or without a foreground
terminal.

On Linux, the plugin displays the PAM module's prompt, which may ask for a
PIN. Press Enter to skip it and keep waiting for approval, without using up
a password attempt. A module that needs no prompt, such as a fingerprint
reader or an SSH agent, can also finish first. If your sudo policy lets it
authenticate without any action from you, commands can run before you review
them, just as they would without Oshioki.
If the sudo stack includes Oshioki or cannot be resolved, the plugin warns
before using the `login` service. Check both policies if you require a second
factor for sudo. The `login` policy may require only a password.

For an explicit check:

```sh
sudo oshioki status
sudo -k
sudo true
```

On Linux, enter your sudo password and review the request in the agent
terminal. Answer `y` to approve. The plugin can ask for a separate approval
for `sudo true` during setup even when sudo remembers your password. The
cold check above exercises a new authentication.

To label requests from a shell:

```sh
export OSHIOKI_SESSION=maintenance
```

See [Mac approvals](mac-approvals.md) for what the prompt shows and
[the runbook](../RUNBOOK.md) if no prompt appears.

## Sudo authentication through PAM

Oshioki has two sudo modes:

| Mode | What you approve | Password and timestamp behavior |
| --- | --- | --- |
| Approval plugin (default, installed by `--prelaunch`) | The exact command and effective environment | Checks each command. Hardware-backed devices use the installer's `NOPASSWD` rule after `sudo -V` proves the plugin is loaded. Linux runs PAM in parallel. macOS offers a password if approval is unavailable. |
| Contextual PAM (opt-in) | A sudo authentication, with advisory command context | Uses sudo's normal password fallback and timestamp policy; a warm timestamp can skip a new approval. |

PAM command context is not a signed promise of the final executable,
arguments, or environment. Choose the plugin when you need that binding.

To migrate an already configured Mac, first keep a second root shell open
and confirm you have a working password/console recovery path:

```sh
oshioki-laptop-setup --local --contextual-pam
sudo install-oshioki-hook --contextual-pam-status
sudo -k
sudo true
```

The installer runs under `/bin/bash -p` with `PATH` pinned to standard system
directories; for direct `sudo install-oshioki-hook` maintenance on macOS,
use a trusted, root-owned copy (see [what setup verifies](install.md#what-setup-verifies)).
The installer accepts only recognized stock sudo PAM layouts and requires
a working hardware-backed device. A custom layout is a refusal to investigate,
not a reason to edit PAM by hand. On Linux, use the packaged installer with
`--contextual-pam` after pairing a Mac or browser device.

Cancellation or unavailable device authentication leaves the password path
available. On macOS, PAM's `sufficient` control also allows password fallback
after a hard device failure; Linux's installed control rejects hard failures.
See the [PAM contract](../pam/README.md) for those distinctions and support limits.

Restore ordinary sudo with the relevant
[disable command](../RUNBOOK.md#restore-ordinary-sudo).

### Non-interactive sudo

Sudo normally refuses `sudo -n` before starting PAM when a cold authentication
is required. In that default configuration Oshioki cannot receive an approval
request. Classic sudo 1.9.10 and newer provide `noninteractive_auth` for
authentication methods such as Oshioki that do not read from the PAM
conversation. Confirm the implementation and version first with `sudo -V`.

Enable it for the account that runs agents with a scoped sudoers entry,
replacing `alice` with that account:

```sudoers
Defaults:alice noninteractive_auth
```

Create or edit `/etc/sudoers.d/oshioki-noninteractive-auth` with
`sudo visudo -f /etc/sudoers.d/oshioki-noninteractive-auth`. `visudo` validates
the setting before installing the root-owned file. Keep its mode at `0440` and
use a name with no dots that does not end in `~`; sudo ignores other names in
that directory. Run `sudo visudo -c` and confirm its output lists the new file.
If it does not, the main sudoers policy does not include `/etc/sudoers.d`.

From a login shell for the same account named in `Defaults:`, run a cold
acceptance check:

```sh
sudo -k
sudo -n true
```

The cold check must produce an Oshioki approval and exit successfully after it
is approved. The setting does not grant sudo access or bypass authentication.
If Oshioki is unavailable or authentication does not complete, `sudo -n` fails
because its password fallback cannot prompt. Warm sudo timestamps retain their
normal behavior and can skip PAM entirely.

This setting also lets any non-TTY process running as that account send an
Oshioki request for a cold `sudo -n` command. Check the command and context in
each request, and do not approve unexpected or repeated requests.
