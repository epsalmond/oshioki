# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.3] - 2027-01-02

### Added

- Add `windows/install-msi.ps1` for one-liner (`irm ... | iex`) and local
  verified Windows MSI installation, and document Homebrew, APT, and PowerShell
  install paths directly in `README.md` (#238).
- Add dark-theme screenshots of the macOS approval prompt, Ledger, sudoedit,
  and Windows UAC views to `README.md` and the user guides (#238).
- Add an explicit dual `MIT OR Apache-2.0` inbound contribution license note to
  `CONTRIBUTING.md` (#239).

### Changed

- Streamline `README.md` and user guides across macOS, Linux, Windows, browser,
  and Tailscale workflows, keeping protocol and implementation detail in
  `docs/architecture.md`, scripts, and source (#238).
- Remove redundant ready-state subtitles from the macOS and browser approval
  prompts, unify the browser Windows UAC button label to "Use passkey to
  approve", and simplify the session opener pill label to "Open in Rex ↗"
  (moving the unverified pane-ID note into Session openers configuration)
  (#238, #239).

### Fixed

- Replace the separate AppKit Safety Filter & Session Openers popup with a
  native Swift view inline under **Settings → Safety filter & openers** inside
  the Oshioki window (shared by `oshioki-agent preferences`). Opening it no
  longer locks Oshioki, app switches and Touch ID saves lock private Ledger
  history in the background while keeping unsaved edits open (including across
  menu-bar reopens), `Cmd+A/C/V/X/Z` and non-trapping `Tab` work in editor
  fields, provider switches isolate credentials and endpoints, Keychain key
  presence is checked without prompting, Save reloads auto-created Keychain
  references, and `Test sample` / `Save` results display in full-width wrapped
  status banners matching `FilterVerdict` labels (#237, #239).

## [0.10.2] - 2026-12-29

### Security

- Bound browser decision payloads (`credential_id` capped at 1024 bytes,
  denial signatures at 256 bytes, serialized decisions at 64 KiB) across the
  command, authentication, tool, and Windows UAC lanes; validate NATS
  enrollment submissions before queuing; classify permanent broker publish
  errors (`MaxPayloadExceeded`, `InvalidSubject`) into an additive
  `outbox_abandoned` table so one unpublishable row cannot stall the server
  outbox; and verify WebAuthn assertion signatures, `seen_assertions` replay
  protection (retained for device lifetime on zero-counter passkeys), and
  monotonic nonzero `sign_count` before resolving requests.
- Verify WebAuthn attestation COSE keys, `credential_id`, `sign_count`, and
  `proof_signature` in `submission_binds_device` at enrollment activation, and
  add a per-enrollment single-use `activation_secret` / `activation_secret_hash`
  for NATS enrollments (preserving compatibility with older hooks and rolling
  server upgrades).
- Check the entire Mac approval panel asynchronously via
  `CGWindowListCopyWindowInfo` before arming Touch ID and on biometric reply,
  staying in `SealPaused` when covered from the start (without falling back to
  the unchecked system Touch ID sheet), restricting the cursor-level exemption
  to WindowServer cursor-sized windows, exempting own-process helper surfaces,
  and jittering the coverage timer.
- Document the macOS same-user trust boundary accurately across all current
  builds in `SECURITY.md`, `docs/native-agent.md`, `docs/mac-approvals.md`,
  and `agent/src/ledger/mod.rs`, and print a calm note during
  `oshioki-laptop-setup` for unsigned or ad-hoc signed Mac builds.
- Pass `oshioki-laptop-setup` NATS probe credentials over stdin via builtin
  `printf` into `python3 -I -c` (never in process arguments or environment) and
  invoke the installer with `/bin/bash -p`.
- Switch `scripts/install-oshioki-hook` to `#!/bin/bash -p`, hardcode
  `PATH="/usr/bin:/bin:/usr/sbin:/sbin"`, and unset `BASH_ENV`, `ENV`, and
  `CDPATH`.
- Require `sudo -n -l -U` exit `0` and an unrestricted root `ALL` grant
  (rejecting narrow, non-root, negated, and `NOEXEC` grants) before
  `--contextual-pam` removes the managed sudoers rule; refuse direct
  `--prelaunch` drops or user reassignments unless `--allow-sudo-user-change`
  is passed; and warn cleanly on `--disable-prelaunch` and Debian `prerm` when
  removing the sole unrestricted root grant.
- Add elevated `-Install` staging in `windows/verify-msi.ps1` using .NET
  known-folder APIs and a persistent administrator-only
  `%ProgramData%\OshiokiStaging` root, bundle `verify-msi.ps1` inside the
  Windows MSI under `%ProgramFiles%\Oshioki\`, and update `docs/windows.md`
  and `docs/update.md` for protected first-install and upgrade verification.
- Move both Windows service named pipes (`oshioki-elevation` and `oshioki-uac`)
  into `\\.\pipe\ProtectedPrefix\Administrators\`, add bounded transient
  startup retry for both pipes, and consolidate automatic service failure
  recovery (`5s`/`10s`/`30s`, non-crash failures enabled) strictly after
  reporting `ServiceState::Running`.
- Remove shared CI cache restores from release package builds (`build-deb`,
  `build-mac`, and release/versioned Windows builds), separate third-party test
  tools out of builder jobs, bind `release` downloads to per-builder SHA-256
  job outputs in isolated directories, and require `--expect-sha256` in
  `scripts/release-provenance sign`.

### Fixed

- Retry `launchctl bootstrap` briefly after `launchctl bootout` in
  `oshioki-laptop-setup`, `scripts/mac/install-agent`, and
  `oshioki-browser-service` so macOS upgrades no longer abort with
  `Bootstrap failed: 5: Input/output error` when `launchd` is still finishing
  asynchronous service teardown (#228).

## [0.10.1] - 2026-12-29

Version 0.10.0 was never published. Its macOS release build failed because
`relay/src/main.rs` did not match `Outcome::ExplicitlyDenied` in its macOS-only
Touch ID prompt handler. This release fixes that match and ships the same
features.

### Added

- Approve Windows Desktop UAC prompts from a Mac (Touch ID) or a phone/browser
  (WebAuthn passkey) via a new Rust `cdylib` Credential Provider
  (`oshioki_uac_cp.dll`, `CPUS_CREDUI` + `CREDUIWIN_ENUMERATE_ADMINS` +
  `consent.exe` only) paired with `OshiokiElevation` (`setup.ps1 -EnableUac`,
  zero-click auto-push & auto-submit, ephemeral disabled-at-rest managed local
  admin account, and `Microsoft-Antimalware-UacScan` ETW + Authenticode /
  SHA-256 / `Zone.Identifier` / `.msi` / caller-chain / COM CLSID enrichment),
  while keeping `osudo` (`SYSTEM`, Mac Secure Enclave only) unchanged.
- Add the dedicated v6 Windows UAC protocol lane (`uac_v1`, `oshioki.uac.<host>`,
  two-domain per-request ECDH-MAC fast-fail Deny, frozen `uac-*-v6.json`
  goldens), SQLite schema v6 Class-2 migration (`state.pre-v5.sqlite3` snapshot,
  `uac_requests`/`uac_sealed_bodies`, and `push_outbox` `'uac'` support),
  browser `/u/:id` + `/api/v1/uac/*` + `/api/v1/browser/pending?v=2`, and
  Mac approval window + Ledger UAC views.

## [0.9.1] - 2026-12-29

Version 0.9.0 was never published. Its macOS release build failed a bundle
integrity check because `scripts/mac/bundle-agent` ad-hoc signed `Oshioki.app`
before `scripts/build-darwin-artifact` verified the copied agent binary. This
release fixes that script and ships the same features.

### Added

- Attach an optional agent explanation (`OSHIOKI_REASON`) to sudo requests and
  display it separately from the signed command under an **"Unverified claim"**
  card in the Mac approval window, browser approval page, and terminal prompt.
- Install a version-matched agent skill stub into `~/.agents/skills/oshioki/SKILL.md`
  with `oshioki skill setup` (offered interactively during
  `oshioki-laptop-setup` and `oshioki approvals install`, with
  `--install-skill` / `--no-skill`), backed by `oshioki __internal skill`.
- Jump from a Mac approval window to the originating terminal or harness with
  opt-in session openers (`oshioki-agent openers ...`, built-in Rex preset with
  strict `block:<hex>` targets and explicit per-host remote allow-listing, plus
  custom JSON-on-stdin `execve` openers).
- Run an approver-side safety filter (`oshioki-agent filter ...` and the macOS
  **Settings…** window) in `annotate` or `auto_deny` mode using TypeSafe AI Jev
  (recommended), tool-less `claude -p --tools ""`, or a custom command/HTTPS
  adapter. Safety filters never auto-approve; `auto_deny` returns an
  ECDH-authenticated `FilterDenyV1` rejection, records an **Auto-denied**
  Ledger receipt, and posts a coalesced macOS notification.
- Sign `safety-filter.json` and `openers.json` with the device's Secure Enclave
  key (`agent-settings.sig`) on save so external edits cannot forge green
  safety banners or silently enable openers.

### Notes

- A built-in Codex CLI filter preset is intentionally omitted because
  `codex exec` retains local read-only shell access even under
  `--sandbox read-only`, which would allow a prompt-injected remote requester
  to inspect files on the approver's machine. Codex support will be revisited
  if a tool-less mode becomes available. See
  [agent context and safety filters](docs/agent-context.md) for details.

## [0.8.1] - 2026-12-28

### Security

- Show and sign `sudoedit` requests as file edits instead of ordinary commands.
  Approvers see the target paths written as root (or the target account), the
  working folder for relative paths, a warning that sudo writes back from a
  caller-owned temporary copy, and the editor running as the caller. `sudoedit`
  requests need an approver on 0.8.1 or later; older approvers reject them and
  leave password fallback available.
- Run the managed phone approval server and NATS broker as root-managed system
  services under a dedicated `oshioki` (`_oshioki` on macOS) account, with
  root-owned binaries, configuration, and credentials (`oshioki-server --env-file`).
  systemd socket activation (Linux) and launchd sockets (macOS) hold the
  loopback server port across restarts and upgrades, and setup verifies
  listener ownership before trusting the broker, `/healthz`, or Tailscale Serve.
- Upgrade `async-nats` to 0.53.0, drop the unused `websockets` feature, and
  ignore server-advertised reconnect URLs on every NATS client.
- Keep the Linux sudo password fallback available when the approval hook exits
  on a signal or abort, or when a contextual PAM helper writes more than 8 KiB
  to stderr. Terminal error output on sudo lanes is capped by UTF-8 bytes and
  no longer forwards third-party library logs to the terminal.
- Treat unsigned browser denials as unavailable so the local password prompt
  stays usable without waiting on a server confirmation lookup. Signed denials
  from a native Mac device remain final.
- Withdraw any live managed `NOPASSWD` sudoers rule before restoring `sudo.conf`
  during plugin activation rollback, and stage both rollback restores and
  helper/plugin updates via temporary files and atomic renames so an interrupted
  upgrade cannot leave a partial non-executable PAM helper or an unguarded rule.

### Added

- Support `--env-file` / `OSHIOKI_ENV_FILE` and systemd/launchd socket
  activation (`--launchd-socket` / `OSHIOKI_LAUNCHD_SOCKET`) in `oshioki-server`.
- Add `--status` and `--uninstall` (`--purge`) modes to `oshioki-phone-setup`,
  plus automatic migration from 0.8.0 user-level managed phone setups without
  re-enrolling browsers.
- Add `scripts/prototype render` to export dark-mode review screenshot galleries
  across the Mac approval window, Ledger window, and browser prototype.

### Changed

- Re-running `oshioki-phone-setup` on an existing 0.8.0 managed host migrates
  state and services to the root-managed layout while preserving enrolled
  devices and `hook_pass` (with instructions to rotate `hook_pass`). On Linux,
  do not configure the guarded account as Tailscale's `--operator`; on macOS,
  run the browser approval server on a separate host (or use native Touch ID)
  when guarding macOS sudo, because the Tailscale GUI app lets the logged-in
  user control Tailscale Serve.

## [0.8.0] - 2026-12-27

### Added

- Review pending sudo and tool requests in a browser inbox. Open a Web
  Push notification or refresh the inbox, then use a passkey to approve.
  The browser shows the command, caller, working folder and environment.
- Send sealed requests directly to a Linux approval server over Tailscale
  HTTPS. Grant each requester access to sudo, tool permissions or both.
- Run a private Tailscale Serve instance for Codex and Claude Code with
  `oshioki-phone-setup --server-only`. It uses separate tool credentials
  and leaves the machine's sudo settings alone.

### Fixed

- Keep other browser enrollments and notifications working when one
  enrollment is revoked. Connection failures leave saved keys in place.
- Preserve the broker connection for paired approvers during phone setup.
  Managed brokers now grant the subjects needed for authentication and
  tool decisions.

## [0.7.0] - 2026-12-27

### Added

- Request a noninteractive SYSTEM command from Windows 11 x64 with `osudo`
  and approve it with Touch ID on a paired Mac. The MSI preserves settings
  and device pins during installation, rollback and removal.
- Check for a newer stable release with `osudo --check-update` on Windows
  or `oshioki check-update` on Linux, including a standalone `.deb` install.

## [0.6.3] - 2026-12-27

Version 0.6.2 was never published. Its tag was signed with the wrong key, so
the release checks refused it. This is the same code.

### Added

- Refuse an upgrade or rollback that skips too many releases, before anything
  changes, and name the release to install first. This release moves directly
  to and from 0.5.1 or later.
- Test every supported upgrade and rollback with real packages and real sudo,
  including interrupted upgrades.
- Say how to get updates when Oshioki was installed from a downloaded `.deb`.

### Changed

- Update the PAM module when `oshioki-laptop-setup` runs again on a computer
  that already uses Oshioki through PAM. It used to need `--contextual-pam`,
  and otherwise left the module on the old version.
- Make package updates quieter on computers that use PAM. They no longer say
  the approval plugin is disabled or repeat advice about `sudo -n`.
- Update only Oshioki in the Debian guide, and restart a phone server on a Mac
  after an update.

### Fixed

- Update the hook together with the PAM module or plugin on Debian when
  `/etc/oshioki/install.env` is missing. The package used to report the new
  version while sudo kept using the old hook.
- Refuse to move an account to the PAM setup when Oshioki's passwordless rule
  is its only sudo access. The move removes that rule.
- Check everything that can fail before touching the passwordless rule during
  a Debian upgrade, and put the previous hook, plugin and rule back if a later
  step fails. `install-oshioki-hook --restore-refresh` finishes an update that
  was cut off.

## [0.6.1] - 2026-12-26

### Security

- Confirm a new device before trusting it. Enrollment asks for the first 12
  characters of the fingerprint shown on that device.
- Require a hardware-backed device to approve commands while Oshioki's
  passwordless sudo rule is present. Software devices still work where sudo
  asks for a password.
- Let only the host that enrolled a device rename, reactivate or revoke it on
  the server. `revoke` now reports when the server still lists the device as
  active or can't be checked, and exits with status 1.
- Show and sign the folder, account, groups, chroot and security context that
  a command will really use, when they differ from the usual ones.
- Show control, invisible and text-direction characters as visible escapes in
  every review.
- Make laptop and phone setup check and run exactly the files that were
  approved. The approval request now starts with what the step does.
- Refuse to install into, or run the hook from, a directory that someone other
  than root can change. The installer lists each directory and its repair.
- Limit how many requests one host can keep open on an agent, and how many
  push subscriptions the server keeps for a device.
- Explain in the security policy that approving in a browser trusts the
  server that provides the page.

### Changed

- On macOS, sudo asks for your password when Oshioki is unavailable, instead
  of refusing. This fallback never uses Touch ID. Macs that require a smart
  card still have no fallback.
- On Linux, local authentication starts as soon as sudo runs and shows the PAM
  module's own prompt. Enter still skips it without using up an attempt. If
  your sudo policy accepts an SSH agent or another module that needs no action
  from you, commands can run before you review them. To always review, remove
  that module from the sudo service.
- The password fallback no longer accepts accounts with an empty password.
- On macOS, `revoke` won't remove the last device that can approve sudo. It
  prints the commands that turn off sudo approval first.
- Commands with unusual groups, a chroot or a security context need an updated
  device to approve them. Older devices show a notice.

### Fixed

- Start the Mac agent even when setup stops early or a PAM migration is
  declined, so sudo is never left waiting for an agent that isn't running.
- Keep Debian upgrades working when an installation directory is unsafe. The
  installed hook and plugin stay in place and the server is still updated.
- Report a deleted working folder instead of failing.

## [0.6.0] - 2026-12-26

### Added

- Show an approval window with embedded Touch ID on macOS 12 and later.
  Review the complete command before signing, or review the context for a
  sudo session authentication. The system sheet remains available on older
  Macs and through `OSHIOKI_APPROVAL_UI=sheet`.

- Open Oshioki from its menu bar icon or with `oshioki-agent ui`. Use Touch
  ID to view this Mac’s encrypted approval history, see devices reported by
  requesting hosts, and manage recording and retention. On macOS 12 and later,
  Touch ID appears in the Oshioki window or in a panel over the terminal. A
  history touch approves nothing.

### Security

- Update third-party dependencies to versions without known advisories,
  including the SQLite, JSON, URL and Curve25519 libraries. Stop using an
  unmaintained date library and an unreleased JWT library. Existing devices,
  keys, saved state and push subscriptions keep working.

### Changed

- Building from source needs Rust 1.89 or later.

## [0.5.2] - 2026-12-21

### Debian and Ubuntu sudo activation

- Installing with a configuration file and a pinned device now prepares
  the hook without activating the sudo approval plugin. After checking
  enrollment, [activate the plugin explicitly](docs/install.md#activate-a-manually-configured-sudo-host).
  The separate `OSHIOKI_CONTEXTUAL_PAM=1` opt-in still requests PAM migration.
- Upgrades, reinstalls and `dpkg-reconfigure` leave a disabled plugin off.
  When refreshing an active plugin, the installer restores a managed
  passwordless rule only for the same eligible account, regardless of
  who runs apt. Edited plugin blocks require review. The installer
  refuses passwordless rules for `ALL` or names that look like sudoers
  aliases.
- Keep an independent root shell open during updates. If a refresh stops
  partway through, follow [the recovery steps](docs/update.md#recover-an-interrupted-sudo-refresh)
  before retrying. Older packages can reactivate a disabled plugin from
  retained enrollment. Read [the rollback precautions](docs/update.md#debian-or-ubuntu)
  before downgrading or reinstalling an older version.

### Fixed

- Allow contextual authentication requests through the NATS permissions and
  stream subjects generated by phone setup.
- Retry a cancelled passkey prompt on the same enrollment page before the
  link expires. If the first prompt created a passkey, retrying the second
  prompt reuses it.
- Stop macOS laptop setup before asking for sudo when an existing software
  signer would leave the LaunchAgent waiting for a terminal. Laptop setup
  now checks sudo once at the end without an extra noninteractive probe.
- Make the laptop setup script executable in source checkouts. Preserve
  existing build checksums and create a new manifest only after hashing
  both the hook and the plugin.
- Explain how to choose a reachable HTTPS origin when a loopback URL
  prevents browser-only enrollment and how to retry a failed browser
  notification subscription.

### Changed

- Show the session name, when provided, in terminal approval prompts.
- Document apt prerequisites, packaged command paths and recovery after
  removing the broker service.
- Document that contextual PAM needs sudo 1.9.10's scoped
  `noninteractive_auth` setting before `sudo -n` can reach Oshioki, and print
  the setting after successful contextual PAM installation or refresh.

## [0.5.1] - 2026-10-25

This is the first published release of the feature and security changes below.
The immutable `v0.5.0` tag was retained after its release workflow failed on
missing browser-test prerequisites; no 0.5.0 release assets or APT package were
published.

### Added

- One installed phone web app can receive approval notifications for multiple
  authenticated enrollments through a shared origin. Push delivery is deduplicated
  for each endpoint and request, each enrollment can be revoked independently,
  and cross-tab locking coordinates subscription updates.

### Fixed

- Install the browser compatibility test prerequisites in the release workflow,
  and test upgrades from the latest published release rather than an unpublished
  tag.
- Preserve an existing browser push subscription when a new enrollment's
  capability preflight fails, and isolate retained delivery receipts by request
  lane.
- Keep existing sudo enrollments and browser credentials, bearer tokens, and
  encryption identities across upgrades. The same valid, unexpired request from
  the previous release can still be approved after a server restart; explicit
  browser approval remains available when push setup is unavailable or pending.

### Security

- Resolve eight dependency advisories and the dependency-audit warnings without
  adding advisory ignores. Retain the existing Web Push encryption implementation
  with a documented, narrow P-256 0.14 wrapper patch and pin the official
  `jwt-compact` source. See [crypto dependency sources](docs/crypto-dependencies.md)
  for source provenance and compatibility evidence.

### Changed

- The server automatically migrates SQLite schema 4 to schema 5 to separate Web
  Push endpoints from enrollment memberships. Before migration it creates and
  verifies `state.pre-v4.sqlite3` next to `state.sqlite3`, preserving the old
  enrollments, subscriptions, keys, and delivery state. Rollback requires stopping
  the new server and restoring that snapshot before starting the previous binary;
  downgrading the binary alone is insufficient. See [update and restore](docs/update.md).
- Refresh or reopen an older browser bundle before sharing its push subscription
  across enrollments; cached older JavaScript uses single-owner replacement.
- Declare Rust 1.88 as the minimum supported version. Release-candidate validation
  used Rust 1.98; it does not establish a successful Rust 1.88 build.

### Validation

- Automated coverage verifies previous-release pending-request approval, browser
  enrollment continuity under push failures, and schema migration and rollback.
  Physical iPhone push delivery and Touch ID acceptance remain separate device
  checks and were not performed for this release candidate.

## [0.4.3] - 2026-10-12

### Security

- Harden privileged sudo helper execution and approval verification.
- Preserve contextual PAM and Linux sudo-plugin password fallback when an
  approval path is unavailable.
- Require a loaded classic sudo approval plugin before enabling the plugin
  lane's passwordless rule, and reconcile that rule on Debian hosts when
  sudo configuration or binaries change.

## [0.4.2] - 2026-10-06

### Fixed

- Fence local device revocation against outstanding command and contextual PAM
  decisions. Successful approval now revalidates the enrolled device under the
  registry lock used to commit revocation.
- Keep registry state and stable lock files private, and preserve device
  records, revocation epochs, counters, and lock identities when upgrading
  hook, phone, contextual PAM, and Debian package setup.

## [0.4.1] - 2026-10-05

### Added

- Establish prospective SSH signing for commits and annotated release tags,
  with a committed public signer and fail-closed release verification.
- Bind published package and checksum hashes to verified source through an
  APT-key-signed release provenance manifest; repository rebuilds require it.

## [0.4.0] - 2026-10-03

### Added

- Add one-invocation phone approval for Codex and Claude Code permission
  requests, with browser passkey decisions and native permission fallback.

### Fixed

- Phone setup uses its own HTTPS port and refuses to alter local state when
  that port is already occupied or listener ownership cannot be determined.

## [0.3.2] - 2026-09-29

### Added

- Add a signed amd64 apt repository assembled from stable GitHub release
  packages, with isolated `Signed-By` installation instructions. Repository
  publication starts with the manual bootstrap from existing stable releases.

### Fixed

- Push endpoint checks apply the IPv4 public-address policy to IPv4-mapped
  IPv6 addresses.
- The phone setup guide now documents restarting the Linux server service
  after a package update.

## [0.3.1] - 2026-09-26

### Fixed

- Homebrew upgrades refresh an already running Mac agent configured with the
  formula's stable app-bundle path, preserving launchd configuration, identities,
  enrollment, and credentials. The tap validates the new bundle and verifies
  its replacement process; absent, stopped, disabled, and custom agents remain
  unchanged. Retry any approval interrupted by the refresh. Privileged hook,
  plugin, and PAM updates still use the existing setup command. (#120, #48)

## [0.3.0] - 2026-09-26

### Added

- Package `oshioki-browser-relay` in the Mac release and Debian package so
  Google login approval no longer requires a source build. Release checks
  exercise the extracted binary and run the local/remote relay test suite.

- A release compatibility contract so `N-1 → N` upgrades keep enrolled
  devices, identity files, pending requests, and a tested restore path.
  Additive wire fields stay backward-readable; a breaking SQLite change
  writes a verified `<stem>.pre-v<from>.sqlite3` snapshot of the current
  live file (archiving any previous snapshot at that path) before it
  migrates, and rejects a snapshot whose `integrity_check` is not `ok`; a
  legacy identity file keeps `agent.json.prev` until an operator removes
  it; the server widens the `OSHIOKI` stream and recreates
  `oshioki-server-v1` when a new authentication lane needs filters the
  running consumer does not have, instead of warning and serving. A stream
  whose subjects already cover those lanes (`oshioki.>`) is left alone. CI loads
  previous-release goldens, exercises old-reader/new-writer pairs, upgrades
  with an enrolled credential and an in-flight request, and rolls back
  through those restore files. See `docs/compatibility.md`. (#110, #67)

### Fixed

- Browser relay NATS startup now shares the signed ceremony deadline across
  connection, subscription, flushing, and Probe publication, so reconnects
  cannot leave a failed login waiting indefinitely. (#114)
- Browser relay callback failures from unused or aborted extra connections no
  longer cancel an active Google login; gcloud's result and the signed cleanup
  lifecycle remain authoritative. (#113)

- The agent no longer drops a NATS retry for a request it is already holding
  on the local socket. The hook falls back to NATS when the socket
  acknowledgement arrives too late, republishing the same request id, and the
  agent read that retry as a replay: the socket prompt stayed up and device
  approval could recover on neither transport. The claim is now keyed on
  whether the request was answered rather than on when it was first seen, so a
  retry carrying the same body attaches to the one in-flight decision and gets
  it back on its own transport, while an answered id stays a duplicate for the
  whole protocol validity window. A lane that dies without answering leaves the
  request claimable again, and a different body under a claimed id is still
  refused. (#64)
- Browser delivery receipts no longer delay live ones after a NATS outage.
  Receipts share the verdict outbox lane, which drains in id order, so a
  backlog of receipts for requests that had already expired was published ahead
  of the receipt for the request the hook was waiting on. A receipt now carries
  the deadline of its request and is dropped once that deadline passes, before
  each drain and during cleanup. Verdicts and enrollment relays carry no
  deadline and are delivered whenever they can be. (#59)

### Changed

- The database schema advances to version 3 (the outbox gains the deadline a
  delivery receipt is worth delivering until), applied automatically the next
  time the server opens its database. Rows queued before the upgrade carry no
  deadline and are delivered as they always were. Before that bump the server
  writes a verified `<stem>.pre-v<from>.sqlite3` snapshot next to the live
  file; rolling back to an older binary means restoring that snapshot, since
  older binaries refuse a database at a newer schema version.
- A protocol decode fault against the host's own local agent -- version
  skew, a truncated frame, garbage bytes -- no longer denies sudo outright.
  It now maps to the same `CHECK_RC_UNAVAILABLE` path as a dropped socket or
  an unreachable transport, leaving PAM's password fallback eligible on
  Linux instead of locking the user out. This covers the socket
  acknowledgement and post-acknowledgement verdict frames in `hook`'s
  `try_agent_socket`, and the equivalent NATS acknowledgement, delivery
  receipt, and decision decodes in `oshioki-transport`. An explicit `Deny`,
  a verdict that decodes but fails shape or signature validation, and a
  message that decodes fine as the wrong kind for its position (e.g. a
  command-approval decision arriving on the authentication socket) are
  unaffected and continue to fail closed: none of those is a decode fault.
  (#68)
- Control messages on the channels the liveness acknowledgement and the
  signed verdict share -- the socket frame stream after the request
  envelope, and the equivalent NATS acknowledgement subject -- are now
  checked by kind before a reader commits to a type-specific decode. A kind
  this build does not recognize (for example a message type a newer peer
  added) is treated as not yet answered instead of a decode error. Wire
  compatibility: an old peer's untagged `DecisionV1` (no `type` field, only
  `action`) still decodes exactly as before; a peer sending a kind this
  build predates no longer gets denied for it, and instead leaves the
  request outstanding until it times out or a recognized message arrives.
  No previously wire-compatible message changes shape. The socket path and
  the NATS ack/decision subjects both skip an unrecognized kind and keep
  reading the next message, bounded by the same deadline, rather than
  treating its mere presence as an answer or a fault. (#66)
- The command-approval lane's post-acknowledgement socket hangup now
  agrees with the authentication lane's: unavailable, not denied. A
  truncated frame or an oversized claimed length after acknowledging get
  the identical `Dropped` classification as a clean hangup, so a socket
  squatter can no longer trade an honest hangup for a more favorable
  outcome by sending garbage instead. (#66, #68)
- The legacy sudo approval plugin's password-race `SIGINT` guard now saves
  and restores the complete disposition with `sigaction` instead of
  `signal`, on every exit path -- approval, denial, cancellation, timeout, or
  error. glibc's `signal` has BSD semantics and re-applies `SA_RESTART` on
  install and restore, so that flag was not actually being lost; what it
  silently dropped was the blocked-signal mask and any other flag, most
  dangerously `SA_SIGINFO` -- a three-argument `sa_sigaction` handler
  restored through `signal` comes back registered as a one-argument
  `sa_handler`, which is called with the wrong signature.
- The legacy plugin's password fallback resolves the real terminal behind
  its open descriptor with `ttyname_r` and passes that path (e.g.
  `/dev/pts/3`) as `PAM_TTY`, instead of always passing the literal string
  `/dev/tty`. Terminal-specific PAM policies and authentication records now
  see the invocation's actual terminal; `/dev/tty` remains a documented
  last-resort fallback for when resolution fails.
## [0.1.14] - 2026-09-18

### Added

- Enrolled phone browsers can now receive request-triggered Web Push
  notifications for both legacy command approvals and contextual PAM
  authentication, and open the existing encrypted request review and
  passkey flow from the notification. iPhone onboarding walks through
  Home Screen installation before enrollment, since iOS only delivers Web
  Push to an installed app; desktop and Android browsers can enroll
  directly. The server gains device-owned push subscriptions, persistent
  VAPID keys, an independent delivery worker with bounded retries and
  provider-expiry handling, revocation cleanup for dead subscriptions, and
  same-origin notification click routing. Delivery validates subscription
  endpoints and pins resolved addresses before sending. Existing ntfy
  delivery remains available as an optional alternative.
- Both CLIs now treat no arguments, `help`, `-h`, and `--help` as the same
  successful top-level help request, and show the embedded Oshioki logo in
  interactive Kitty-compatible terminals (Kitty, WezTerm, Ghostty); pipes
  and tmux/screen sessions still get plain text. The `oshioki` CLI hides
  its private sudo plugin handshake from that help output.

### Changed

- The README now leads with the supported setup paths and a compact
  command reference, alongside the existing branding, transport, native
  device pairing, offline-records, and credential-boundary explanations.

### Security

- The database schema advances to version 2 (additive: `auth_requests`,
  `auth_sealed_bodies`, `push_subscriptions`, and `push_outbox` tables),
  applied automatically the next time the server opens its database.
  **Back up the server database before upgrading**: rolling back to an
  older binary afterward requires restoring that backup, since older
  binaries refuse a database at a newer schema version.
- Web Push VAPID signing dropped its optional RSA-capable signer in favor
  of `web-push-native` without RSA and `jwt-compact` restricted to P-256,
  removing an unnecessary transitive RSA implementation flagged by the
  dependency audit rather than suppressing the advisory.

## [0.1.13] - 2026-09-13

### Fixed

- `oshioki-laptop-setup` now raises exactly one Touch ID sheet per run on the
  contextual PAM lane, with or without a controlling terminal. `sudo` keys its
  timestamp ticket by tty when it has one and by parent pid when it does not,
  so a run over ssh or under `launchctl asuser` used to authenticate once per
  forked parent: reading eight keys out of `/etc/oshioki/install.env` through
  `$($SUDO cat ... | awk ...)` alone cost eight extra sheets (eleven
  authentications in all on a live Mac). `install.env` is now copied once,
  through a single top-level `sudo`, into a private 0600 temp file that every
  key is read from unprivileged, and the remaining privileged calls — the
  `--privileged-phase` re-invocation, the `install.env` write, the hook
  `status` probe — no longer sit inside a command substitution or a pipeline.

### Security

- `oshioki-laptop-setup` keeps every temp file it writes -- the `install.env`
  snapshot, the staged `install.env`, the values block, the privileged phase's
  report -- in one 0700 run-private directory removed by an EXIT trap, so a
  denied or cancelled sudo, or a Ctrl-C at the Touch ID sheet, can no longer
  orphan a world-readable-directory file holding `NATS_PASS`. `install.env`
  itself is now written through a root-owned `install -m 0600` sibling and an
  atomic `mv` rather than a `cp` that truncates the live file first.

### Changed

- The closing proof in `oshioki-laptop-setup` only announces a Touch ID prompt
  when the `sudo` it is about to run really will be a fresh authentication.
  With the install's ticket still live it says the proof rides the approval
  already given, and a run with no terminal says the ticket dies with the run.
  On that warm-ticket path the sudo never reaches PAM, so the closing line now
  claims only what it proved -- sudo works and the agent socket is live -- and
  reserves "approved through the agent socket" for a sudo that really
  authenticated.

## [0.1.12] - 2026-09-13

### Added

- The macOS release tarball now ships `Oshioki.app` beside the flat binaries,
  and the Homebrew formula installs it in the keg root, so a `brew` install
  gets the native approver with its icon without building anything. The
  bundle's inner binary is a copy of the flat `oshioki-agent` from the same
  build, ad hoc signed so `codesign --verify --deep --strict` passes after a
  bottle pour, and hashed in `SHA256SUMS` under
  `Oshioki.app/Contents/MacOS/oshioki-agent`.

### Changed

- `oshioki-laptop-setup` prefers the keg's bundled agent when it is present
  and verifies against `SHA256SUMS`, falling back to the flat binary for
  kegs from older releases. The flat binary is verified against its own
  manifest entry too, and a mismatch now stops the run instead of installing
  an unverified agent.

### Fixed

- The LaunchAgent plist now names the upgrade-stable `opt` path rather than
  the versioned `Cellar` path, including when an existing plist's
  credentials are preserved. `brew upgrade` followed by `brew cleanup`
  deletes the versioned directory, which left the agent unable to spawn at
  the next login.

## [0.1.11] - 2026-09-13

### Fixed

- `oshioki-laptop-setup`'s Mac agent NATS verification could declare success
  even when the agent was authenticating with the wrong role's credentials:
  the agent logs `NATS connected` before it subscribes, and a `Permissions
  Violation` server error for that subscription can arrive one poll later.
  The verify step now keeps polling for the rest of its timeout budget after
  seeing `NATS connected`, so a violation that lands right after is still
  caught. A non-numeric `OSHIOKI_AGENT_NATS_VERIFY_TIMEOUT` now falls back
  to the default instead of aborting the step.
- An `install.env` written by 0.1.10 or earlier, with no agent NATS keys and
  no existing LaunchAgent plist, used to leave the Mac agent socket-only
  with no warning at all: the install looked complete, but approvals from
  other hosts could never arrive. `oshioki-laptop-setup` now warns loudly
  when this happens and names the fix.
- A LaunchAgent plist mistakenly carrying the hook's own `NATS_USER` (the
  0.1.10 bug) was treated as a real, working device configuration to
  preserve, so the run only failed later at the NATS violation check --
  after the hook was already installed -- with a message that named neither
  `--reconfigure` nor the `OSHIOKI_AGENT_NATS_*` variables. Such a plist is
  now detected as broken and rewritten with the agent's own role, and the
  violation failure now names both.
- The Mac agent's own NATS credentials are no longer hard-required:
  `--yes` with none staged, and the interactive prompt answered blank, both
  now leave the agent socket-only (with the warning above) instead of
  aborting the whole setup.

### Added

- `OSHIOKI_AGENT_NATS_URL`, `OSHIOKI_AGENT_NATS_USER`, and
  `OSHIOKI_AGENT_NATS_PASS` env vars for staging the Mac agent's own NATS
  role non-interactively (see `RUNBOOK.md`).

## [0.1.10] - 2026-09-12

### Fixed

- `install-oshioki-hook` finds the hook, the sudo plugin and the PAM module
  the same way it already finds `SHA256SUMS`. From a Homebrew keg a bare
  `sudo install-oshioki-hook --contextual-pam` died with
  `PAM_MODULE_BIN is required` and a bare `--prelaunch` with
  `missing or unsafe build artifact: <keg>/target/release/oshioki`, so the
  manual flow the tap caveats describe needed environment variables the
  caveats never mentioned. `HOOK_BIN`, `PLUGIN_BIN` and `PAM_MODULE_BIN` now
  probe `target/release` for a checkout, the directory beside the installer
  for the `.deb` and an unpacked release tarball, and the keg's `libexec`
  last. The plugin is probed under both its build name and its installed
  name, since the tarball renames it and verification is by file name. An
  explicit variable still wins, and an unbuilt checkout still fails by naming
  `target/release`.
- `install-oshioki-hook --prelaunch-status` names the contextual PAM lane
  instead of reporting `disabled` on a host that is on it. A lane host has no
  plugin block in `sudo.conf` by design, and `--prelaunch` says so as it
  installs; answering `disabled` was a true statement about the plugin and a
  false one about the install. It made `oshioki-laptop-setup
  --contextual-pam` fail its own final verify and exit before it ever reached
  the migration it was asked for. The lane is only reported when the module
  the PAM entry references is actually there as a root-owned regular file: an
  entry naming a module that is missing is a degraded host, and it now reports
  `FAIL contextual PAM lane: entry present but module missing at <path>` and
  exits non-zero. A half-written managed block in `sudo.conf` is still named
  on a lane host, since that check now runs before the lane is considered.
  Off the lane the answer is unchanged, and `oshioki-laptop-setup
  --contextual-pam` treats a failing verify as something the migration below
  repairs rather than a reason to stop.
- `oshioki enroll` bounds its wait on the approval transport, the way `check`
  and `authenticate` already did. It prints nothing until the enrollment
  intent has been published, so a NATS host that blackholes rather than
  refusing turned a misconfiguration into a silent hang that
  `oshioki-laptop-setup` could only report as `enrollment produced no URL`.
  The connect and the publish now time out after 20s and name the server and
  the file to fix.
- `oshioki-laptop-setup` on macOS stops with a named cause when the login
  keychain is not available to the session, instead of reading that as "no
  agent identity", enrolling a device nobody asked for, and then dying on a
  Security framework string. The agent keeps its box secret in the login
  keychain, which only a graphical login session has unlocked, so running the
  setup over ssh or from a job with no session cannot read or create an
  identity. The error says to run it from a Terminal window on that Mac, or
  to unlock the keychain first.
- `oshioki-laptop-setup` says which of the two enrollment failures it hit:
  `oshioki enroll` exited without printing a URL (its own explanation is
  above), or it was still running when the poll window closed. The window is
  `OSHIOKI_ENROLL_URL_TIMEOUT` seconds, 60 by default, deliberately longer
  than the hook's own transport timeouts so the hook reports first.

## [0.1.9] - 2026-09-12

### Fixed

- `oshioki-laptop-setup` and `install-oshioki-hook` now resolve their own
  path through symlinks before deriving anything from it. Homebrew puts both
  on `PATH` as `/opt/homebrew/bin/<name>`, a symlink into the Cellar; `pwd -P`
  on the dirname resolves symlinked *directories* only, so the scripts took
  `/opt/homebrew/bin` for their install directory, missed
  `../libexec/SHA256SUMS`, and the documented
  `brew install ... && oshioki-laptop-setup --contextual-pam` died on
  `missing or unsafe build artifact: /opt/homebrew/target/release/oshioki`.
  Running the same command by its keg path worked, which is what made this
  look like a Homebrew problem. The walk is a plain `readlink` loop, since
  macOS ships no `readlink -f`. (#91)
- `install-oshioki-hook --contextual-pam-status` finds the `SHA256SUMS`
  shipped in its own keg or package instead of reporting
  `no SHA256SUMS manifest was found to verify it against` until
  `OSHIOKI_CHECKSUMS` was passed by hand. Install and status now share one
  resolver: `target/release/SHA256SUMS` in a repo checkout, `libexec` beside
  `bin` in a Homebrew keg, and the file next to the installer for the `.deb`
  and an unpacked release tarball. An explicit `OSHIOKI_CHECKSUMS` still
  wins, and a manifest that cannot be found is still a `FAIL`, not a skipped
  check. (#91)

## [0.1.8] - 2026-09-12

### Fixed

- Homebrew no longer rewrites the macOS dylibs out of agreement with the
  `SHA256SUMS` shipped beside them. `Keg#fix_dynamic_linkage` sets every
  dylib's `LC_ID_DYLIB` to the keg's `opt` path and ad hoc re-signs each file
  it modified, so a bottled `liboshioki_pam.dylib` and `oshioki.dylib` failed
  the checksum the release recorded and `install-oshioki-hook` refused to
  install them. Both are now linked with that exact install name up front
  (`pam/build.rs`, `plugin/build.rs`, overridable with
  `OSHIOKI_PAM_INSTALL_NAME` / `OSHIOKI_PLUGIN_INSTALL_NAME` for a non-default
  Homebrew prefix), which makes the fixup a no-op and leaves the shipped bytes
  intact. Neither id is used at load time: sudo and OpenPAM both `dlopen` by
  absolute path. `scripts/build-darwin-artifact` asserts both ids with
  `otool -D`, so a build that loses them fails instead of shipping a bottle
  that cannot verify. (#87)
- `oshioki-laptop-setup` no longer mistakes an existing
  `/etc/oshioki/install.env` for a missing one. The directory is root-owned
  0700, so the unprivileged `[ -f ]` that guarded step 1 returned false for a
  file that was there; the run then prompted for values it already had and
  overwrote a good config, or died with "WebAuthn origin has no default" under
  `--yes`. The probe now goes through `sudo`, the same way the script already
  reads the file. (#88)

## [0.1.7] - 2026-09-12

### Added

- Contextual sudo authentication through PAM, as an opt-in alternative to the
  approval plugin and its blanket `NOPASSWD` sudoers rule: a new
  `oshioki-pam` module (`liboshioki_pam.so`, `liboshioki_pam.dylib`) that asks
  the enrolled device from inside sudo's own PAM stack, the hook's
  `authenticate` verb and the NATS authentication lane behind it, and
  `scripts/install-oshioki-hook` modes `--contextual-pam`,
  `--disable-contextual-pam` and `--contextual-pam-status` to migrate, roll
  back and inspect a host. The `.deb` ships the module and the multiarch
  triplet it was built for and migrates on `OSHIOKI_CONTEXTUAL_PAM=1` in
  `/etc/oshioki/install.env`; `oshioki-laptop-setup --contextual-pam` is the
  macOS equivalent. Once a host is on the PAM lane it stays there:
  `--prelaunch` refreshes the hook without re-enabling the approval plugin or
  the blanket rule, and `--contextual-pam` swaps in a newer module in place
  (staged, self-tested, renamed) while leaving the PAM entries untouched.
  `scripts/test-pam-acceptance` drives the lane end to end in a container,
  including the password fallback and the uninstall path.

### Fixed

- The real sudo check now prints the browser approval URL on stderr, where the
  approval plugin forwards hook diagnostics, while keeping the command's
  stdout reserved for the approved command's output (#81).
- `scripts/oshioki-phone-setup` generates NATS permission lists that now
  include `oshioki.ack.*` and `oshioki.delivery.*` for both the hook and
  server users. PR #57 (0.1.4) added the `oshioki.delivery.<request_id>`
  delivery receipt and its `oshioki.ack.<request_id>` companion, but this
  script's `_nats_config` still wrote the pre-#57 permission lists, so every
  phone/browser approval routed through a phone-setup NATS instance failed
  with `Permissions Violation for Publish to "oshioki.delivery.<id>"` on the
  server and a daemon delivery-receipt timeout on the hook.
  `docs/requirements.md`'s hand-written permission checklist is updated to
  match (#80).
- Release packaging ships the PAM module: the `.deb` and the macOS tarball now
  carry `liboshioki_pam.so` / `liboshioki_pam.dylib` and list it in their
  `SHA256SUMS`, so `--contextual-pam` has a module to install from a released
  artifact.
- Review fixes from the contextual-PAM work: the installer refuses a
  non-executable helper rather than wiring PAM to something it cannot run;
  `purge` keeps the helper while any PAM stack still references the module,
  so a purge cannot leave sudo pointing at a module whose helper is gone; the
  legacy approval plugin skips its own password lane when the contextual
  module is live, so a password is prompted for once and by one owner; and
  fault injection is off unless explicitly opted into, so a production host
  cannot be made to fail approvals by environment alone.

## [0.1.6] - 2026-09-10

### Added

- `scripts/test-sudo-plugin-container` now drives `sudo -n` through a
  deliberately hostile caller environment (a multi-line value, invalid
  UTF-8, an oversized entry, and a `BASH_FUNC_*` export) after the existing
  valid-verdict run, asserting that none of it reaches the approval payload
  the hook seals, and that a well-formed `OSHIOKI_SESSION` alongside the same
  junk still does. The previous real-sudo container test only ran sudo under
  `runuser` with a sterile environment, so it would never have caught #76.

### Fixed

- The approval plugin's `open()` callback no longer fails when the invoking
  user's environment holds a multi-line or non-UTF-8 variable. Since 0.1.5 it
  parsed `submit_envp` — the caller's whole pre-`env_reset` environment — with
  the strict parser used for the signed arrays, so a single unrelated entry
  (Woodpecker's multi-line `CI_COMMIT_MESSAGE`, for example) made `open()`
  return sudo's fatal result and every `sudo` from that environment died with
  `sudo: error initializing approval plugin approval_exec`. `submit_envp` is
  now walked leniently: entries that are not single-line valid UTF-8, or that
  carry no `=`, are skipped, and only `OSHIOKI_SESSION` is read out of it,
  still bounded by the same session-label validation as before. A malformed
  `OSHIOKI_SESSION` drops the label instead of denying the request. The strict
  parser is unchanged for `settings`, `user_info`, `command_info`, `run_argv`,
  and `run_envp`, which are signed and forwarded; nothing new is forwarded to
  the hook.

## [0.1.5] - 2026-09-10

### Added

- `RequestV1` carries an optional `session` field: the hook resolves the
  caller's session label on the host from an `OSHIOKI_SESSION` entry in
  the invoking user's own environment, and signs it as part of the
  request, rather than the agent guessing from `pid_chain` or the tty
  alone. The plugin reads `OSHIOKI_SESSION` from sudo's `open()` callback
  (the invoking user's environment before sudoers `env_reset` strips it),
  not from `check()`'s `run_envp` — `env_reset` (the sudoers default)
  removes it before the command executes, so a hook that only saw
  `run_envp` never saw the variable at all on a real host. The label
  crosses into the hook payload as `session.OSHIOKI_SESSION`, kept
  separate from the `env.*` entries that carry the post-`env_reset`
  execution environment. No agent-specific lookup ships in the product;
  `docs/configuration.md` documents `OSHIOKI_SESSION` as the one supported
  mechanism, with recipes (Claude Code, tmux, ssh) labelled as user-side
  shell configuration. Bounded to 64 printable, non-control characters.
  Compatibility: the field is `#[serde(default, skip_serializing_if =
  "Option::is_none")]`, so it serializes to nothing when absent and old
  signatures keep verifying unchanged; no type in this protocol sets
  `deny_unknown_fields`, so a 0.1.4 agent or server decoding a request from
  a 0.1.5 hook simply ignores the unknown field (it falls back to its
  existing `pid_chain`/tty resolution), and a 0.1.5 agent decoding a
  request from a 0.1.4 hook gets `None` and falls back the same way. Only
  the new label itself needs both the hook and the agent upgraded.

### Changed

- Touch ID sheet shows the session name and command again instead of the
  request id and hash. The session name prefers the request's resolved
  `session` field over the agent's own `pid_chain`/tty guesswork, and the
  `pid_chain` fallback now renders as `comm[pid]` (e.g. `claude[44930]`) so
  two concurrent agent sessions on the same host are distinguishable.
- The browser approval page (`/r/<id>`) shows a Session row when the
  request carries one.

### Removed

- The macOS pre-approval review dialog. It added a click before every Touch
  ID sheet, and the raw JSON it displayed was not useful to review in
  practice. Approval goes straight to Touch ID again.

## [0.1.4] - 2026-09-09

### Added

- `oshioki-phone-setup` configures phone enrollment. Tailscale Serve is the
  default for a local, supervised Oshioki server and NATS broker; users
  without Tailscale can point at an existing HTTPS server with host-role NATS
  credentials. Setup verifies readiness before touching host configuration
  and preserves existing devices and the local agent socket.
- macOS artifacts include the server and the phone setup helper; Debian
  packages include the helper.
- Browser requests receive a durable server delivery receipt after routing.
  The browser sends its authenticated opened receipt after decrypting and
  checking the request. Native agents send `AliveV1` before asking for a
  decision. Human browser opening time does not consume the short delivery
  wait.

### Changed

- `oshioki enroll` explains that it must run as root and checks its HTTPS
  endpoint before creating enrollment state. Localhost URLs give an
  actionable setup message; `--allow-localhost` permits local development.
- Phone services keep working across package upgrades, and macOS service
  bootstrap retries while a previous unload settles.
- The hook reports immediate progress on stderr: the command it is trying,
  transport failures, an unresponsive daemon, and the transition to waiting
  for approval. Socket and NATS connection, delivery, and receipt waits are
  bounded before the remaining approval deadline is used for the decision.
- On Linux, the sudo plugin races the hook with an interactive PAM password
  fallback. The installer’s `NOPASSWD` rule makes this fallback available
  when approval transport is unavailable; `sudo -n` skips password
  authentication and never reads a password terminal. Enter skips the
  password attempt without calling PAM.
- Upgrade the server, browser bundle, hook, and agent as one compatibility
  set. There is no rolling negotiation; mixed versions fail closed with an
  upgrade diagnostic. Existing request encryption and decision signatures
  remain compatible while native enrollment records now distinguish software
  keys from Secure Enclave keys.
- A socket agent that disconnects after acknowledging a request causes that
  sudo to be denied, including during an agent restart or laptop suspend.
  The hook does not retry that request through NATS.

### Fixed

- On macOS the audit trail reaches the unified log. The hook hands each
  record to logger(1); datagrams to the legacy syslog socket were accepted
  and then dropped, so nothing was kept.
- Explicit approval denials and invalid approval results fail closed even
  while the password attempt is running. Whichever branch wins cancels and
  reaps the other process, and restores terminal echo and pending input.
- The root-owned sudo plugin and hook now require a matching private framing
  handshake, including the complete environment attestation.

## [0.1.3] - 2026-09-07

### Changed

- The hook is quiet on an approved sudo. Approvals, denials, and a request
  left to NATS by the local agent go to the system log (`authpriv`, like
  sudo; `journalctl -t oshioki`), and only warnings and errors reach the
  terminal, on stderr. The sudo path takes its terminal level from
  `OSHIOKI_LOG` in `config.env`, never from the caller's environment;
  `OSHIOKI_LOG=info` restores the chatter for development and
  `OSHIOKI_LOG=audit=info` shows the audit trail there too.

### Fixed

- The agent keeps connecting to NATS in the background instead of giving up
  after one failed attempt at startup. After a reboot the VPN often comes up
  a minute after the LaunchAgent, which left every remote sudo timing out
  until the agent was restarted. Connection state is logged, and the default
  log level is now `info` so that log says so.

## [0.1.2] - 2026-09-06

Toward the 1.0 release. The v1 protocol and its three approval paths are
implemented and covered by the local end-to-end loop; production deployment
(OCI publication, CI, Homebrew/Debian packages) is deferred until the
protocol and local E2E stabilize.

### Added

- NATS JetStream request relay: the hook seals one exact sudo request per
  enrolled device, the server stores routing data plus opaque ciphertext in
  SQLite (WAL, single active server with one persistent database file) and
  relays verdicts, with idempotent redelivery and a transactional outbox
  that retries after restart.
- WebAuthn browser approvals: per-device sealed bodies served only to the
  device's own token, locally bundled browser UI, virtual-CTAP2 Playwright
  coverage, and HMAC-bound enrollment owned by the hook.
- Secure Enclave native approvals: `oshioki-agent` pairs with one enrollment
  URL, signs approvals directly with a P-256 key (Secure Enclave behind
  `biometryCurrentSet` on macOS, software key elsewhere), with Touch ID
  sheets, terminal prompts, fail-closed deadlines, and `run --auto` gated
  behind the `unattended` cargo feature for tests only.
- Sudo integration: `oshioki` hook binary plus `liboshioki_plugin.so` /
  `oshioki.dylib` approval plugin, with a prelaunch installer, supervised
  acceptance loops (`scripts/dev-acceptance`, including Mac approver over
  Tailscale), and production requirements for running it for real.
- Release packaging: amd64 `.deb` with systemd unit and postinst hooks, plus
  a Homebrew tap with bottles, published by CI from a version tag.
- Local agent socket: the hook can reach `oshioki-agent` over a Unix domain
  socket (`OSHIOKI_AGENT_SOCKET` in `config.env`) instead of NATS, so sudo
  approvals work with no network in the path. Socket-first with NATS fallback
  inside one shared approval deadline, and the agent starts without NATS to
  answer socket requests only. Verdicts stay signature-verified on both
  transports; only Secure Enclave approvals travel the socket.
- One-line laptop setup: `oshioki-laptop-setup` (shipped in the macOS
  artifact) writes `install.env`, applies the prelaunch install, enrolls and
  pairs the agent, installs the macOS LaunchAgent, and proves it with a real
  `sudo true`. On Linux it installs no unit — the agent approves through a
  terminal prompt, which a service manager cannot give it — and instead writes
  `agent.env` (shell-quoted, so a password holding spaces or shell
  metacharacters survives being sourced) and prints the one-liner that runs
  the agent on a terminal.
  Idempotent for post-upgrade re-runs; a unit left by an earlier version is
  disabled and removed. Without python3 the NATS reachability check uses
  `nc`, or bash's own TCP when there is no `nc` either.

### Changed

- Renamed to Oshioki with private identifiers scrubbed.
- Dual-licensed under MIT OR Apache-2.0.
