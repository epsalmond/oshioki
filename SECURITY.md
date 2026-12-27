# Security policy

Oshioki sits in the sudo approval path and handles keys and approvals.
Please treat it accordingly.

## Supported versions

Pre-1.0: only the current `main` branch receives security fixes. Once 1.0
ships, the two most recent minor releases will be supported.

From v0.4.1 forward, new commits and annotated release tags are signed, and
published package hashes are bound to their verified source. The public
signer fingerprint, rotation and emergency recovery procedures are in the
[release guide](docs/releases.md). This is prospective: older history is
not rewritten. After a security fix, recovery must use a fixed release or
newer; do not roll back to a version known to be vulnerable.

## Reporting a vulnerability

Do **not** open a public issue or PR for a suspected vulnerability.

Use GitHub's private vulnerability reporting on this repository
(Security tab → Report a vulnerability). Include:

- What you think is affected (crate, endpoint, device kind).
- Steps to reproduce or a proof of concept.
- What an attacker gains and what they need (local user? enrolled device?
  network position?).

You will get an acknowledgement within 72 hours and a remediation plan once
the report is confirmed. Please give us a reasonable window to fix before any
public disclosure, and do not exfiltrate or retain other users' data while
investigating.

## Enrollment trust

The host verifies key possession and the enrollment transcript. Device kind is
reported by the pairing client. Neither native pairing nor browser passkeys
provide hardware attestation. A signature alone cannot establish where a key
is stored, whether it can be copied, or which local check unlocked it.

The operator decides whether to trust the device and its pairing software.
Keep the invitation private. Check the reported kind and type the fingerprint
from the trusted device to confirm. Automation must obtain its expected
fingerprint independently of the server. Browser enrollment also requires
trust in the code served by the configured HTTPS origin.

## Who you trust for browser approvals

Browser approvers trust the Oshioki server operator and every TLS terminator
that can change the page, including a reverse proxy. Sealing protects stored
requests. The page itself can read the browser's decryption key, bearer token
and plaintext, and it controls what you see when you use your passkey.
WebAuthn requires user verification and binds the signature to the request
bytes. It cannot verify that the page showed you those bytes faithfully.

For sensitive hosts, enroll only native Mac Secure Enclave approvers and
revoke existing browser enrollments. The native app displays and signs
requests locally without loading review code from the server.

If a device token is stolen, revoke that device on the host and enroll it
again to get a new token. Removing a push subscription leaves the token valid.

## Windows elevation

Treat the caller, its process environment, working folder and pipe messages
as untrusted. The service accepts only local connections, verifies the
Windows token SID against its configured callers, and sends a sealed request
to active, locally pinned Secure Enclave devices. It rechecks the pin,
expiry and revocation epoch before starting a command. A broker receipt,
a browser decision or an unsigned response cannot authorize elevation.
Loss of connectivity or Touch ID leaves no password fallback.

Approval grants SYSTEM rights to the program and its children. The Mac signs
the resolved executable path, arguments, working directory and selected
environment. A script's contents, indirect inputs and network downloads are
outside that signature. Only approve commands whose effects and inputs you
trust. The protected directory search and encoded PowerShell refusal help
review commands. They cannot make a shell or arbitrary installer safe.
Disconnects close the job. Effects that have already happened can persist.

Windows administrators and SYSTEM control the installation, pipe policy
and private state. Protect backups of `%ProgramData%\Oshioki` the same way.
Check the [signed release provenance](docs/windows.md#get-and-verify-the-installer)
before installation. The MSI lacks an Authenticode publisher signature.
See [Windows recovery and revocation](docs/windows.md#revoke-and-recover).

## Scope notes for reviewers

- Plaintext sudo commands must never enter SQLite, logs, notifications, or
  metrics. ntfy messages may carry host, user, request ID, and `/r/<id>` URL
  only.
- The server alone must never be able to produce an approval the hook accepts.
  The hook must verify a pinned device's signature over the request, even
  when the server also delivers the browser's review page.
- The sudo lanes (`oshioki check`, `oshioki authenticate`) never consult the
  caller's environment or working directory for configuration, transport, or
  helper execution: they restart in `/` with only a fixed `PATH`, read configuration
  from `/etc/oshioki`, and run curl with `-q`. Command approval also checks
  whether `/etc/sudoers.d/oshioki` exists.
- Release agent builds must offer no prompt bypass: `run --auto` exists only
  under the `unattended` cargo feature.
- Keep `unsafe` inside the macOS `enclave` crate, the sudo plugin and PAM
  boundaries, and `windows/src/win.rs` for Win32 handles, ACLs, pipe
  authentication and process jobs. Review every ownership, threading and
  impersonation invariant. Keep Windows policy and parsing in safe Rust.
