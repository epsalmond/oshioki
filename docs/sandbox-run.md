# Run an approved host command from a sandbox

## Threat model

The sandbox controls its argv, writable files, socket traffic, and connection
lifetime. A stolen result ID, a replayed verdict, and a pathname changed during
approval must confer no authority. The host administrator, host kernel, and the
approver's enrolled browser are trusted. The broker's host configuration,
registry, result directory, and approval transport are outside the sandbox.

One broker serves one administrator-provisioned sandbox. It checks the Unix
socket peer's kernel UID, GID and PID, checks its pidfd, and compares its mount and PID namespaces
to descriptors opened at startup from the sandbox's host PID. Each sandbox
needs its own host UID and GID, including across broker restarts. The result
store is also dedicated to that sandbox. A second sandbox, even with a known
request ID, cannot read the store. A process inside the authorized sandbox can
act for its sandbox UID, including sharing output it has already read.

A short-lived helper running as the target account resolves the working
directory without symlinks and retains its open descriptor. It copies the
named ELF executable or directly invoked shebang script into a sealed
executable file before approval, then passes those descriptors to the broker. The approval
shows the executable digest and warns when the source could be writable. The
runner uses only the sealed bytes and the pinned directory. It also resolves
the working directory as the target user and refuses to run if that check
finds a different directory or fails. File replacements and in-place writes
to the source after the snapshot cannot change the approved bytes. For a
directly invoked script, the kernel passes the displayed host interpreter
the sealed file descriptor as the script name. The approval shows the full
original argv and the interpreter.

The working directory's contents and arbitrary argument files remain live.
For example, `make` can read a changed Makefile, and `bash script.sh` reads the
named file at runtime. Shared libraries, the ELF loader, plugins, subprocesses,
and other runtime inputs are outside the snapshot. Review scripts and binaries
as arbitrary code with the target account's authority. Run the broker only
with a dedicated, unprivileged target account whose files, credentials and
network access are appropriate for that authority. UID 0 is refused.

## Approval and request lifetime

The broker uses the existing encrypted command request and the host's existing
WebAuthn decision verification, including pinned-device and revocation checks.
It delivers to browser credentials so the full request can be reviewed before
signing. The compact native Touch ID sheet can abbreviate a sudo request. It
is outside this lane. The browser receives a fresh request ID and nonce for
each invocation, displays the full argv, target, directory, caller and
execution environment, and signs the exact request bytes. There is no
standing approval, password fallback, or approval reuse. The server still
stores opaque ciphertext. Open issues #149, #151, #152 and #153 concern
approval display, credential lifecycle, transport failure or credential
exposure. Keep the agent's socket separate from every approval transport and
use authenticated TLS when NATS crosses a trust boundary.

The client keeps the socket open while waiting and while it receives output.
Disconnect closes the approval wait or kills the running job's PID namespace.
Already delivered prompts can remain visible until their signed expiry, but a
late approval from a disconnected request cannot launch a job. External side
effects already performed by a command cannot be undone by killing it.

## Operator prerequisites

Use Linux 6.5 or newer with host procfs, PID namespaces, `SO_PEERPIDFD`,
`openat2`, executable sealed
memfds, and util-linux `/usr/bin/unshare` with `--kill-child`. Start the broker
from a root-owned supervisor outside the sandbox, in the host namespaces.
Use a dedicated sandbox UID and GID and a separate dedicated target UID and
GID. Neither account should hold approval or broker credentials. The sandbox
must use distinct mount and PID namespaces with a host-visible init PID.
The client must see the broker as UID 0 through the socket credentials. A
user namespace that makes the host root UID unmapped will fail this check. Use
an existing, browser-enrolled Oshioki host with access to its configured NATS
transport. Keep `/etc/oshioki`, the result directory and the approval sockets and
transports inaccessible to the sandbox. Deny sandbox network routes to the
approval infrastructure. Keep a supervisor cgroup for the broker and set
process and memory limits for the dedicated runtime account.

Create a root-owned, non-writable runtime directory for the host socket and a
separate root-only directory for retained results. Start `oshioki run-service`
with the sandbox's host PID, UID, GID, name, authorized `--run-as` account,
`--socket` path and `--results` directory. Bind only the socket into the sandbox
at `/run/oshioki/run.sock`. The socket grants access to the approval broker,
so any other mechanism that forwards an already authenticated connection must
remain outside the sandbox. Restart the broker when recreating the sandbox.

Run `oshioki run --cwd /absolute/host/directory -- COMMAND ARG...`. Bare
program names resolve under `/usr/bin`. Use paths without symlink components.
Request names and argv must use printable ASCII. Empty arguments are allowed.
Add `--as USER` to assert the account configured by the administrator. The
command starts with only `PATH=/usr/bin:/bin`, no input and no terminal. The
client prints the request ID to stderr before the request goes to a device.
Use `oshioki run-result ID` from the same sandbox to read retained JSON. The
artifact includes the request, timestamps, disposition, and base64 output.
Each stream retains its first 256 KiB, with truncation recorded. The broker
keeps at most 64 results for up to 24 hours. The broker returns the program's
exit code on completion and uses 120 for denied, 121 for expired, 122 for
unavailable and 130 for cancellation. The result's disposition disambiguates
those values from identical program exit codes.
