# Update and restore

Update matching components together: hook/plugin/PAM module, hook/local agent,
and server/browser bundle/hooks. Remote browser relay peers should also use
the same release. An update should preserve enrolled devices and fingerprints.

## Check for a newer release

Run `osudo --check-update` on Windows. On Debian or Ubuntu, run
`/usr/share/oshioki/oshioki check-update` as a regular user to check the
package, even before activating sudo. If the activated helper is on PATH,
`oshioki check-update` checks that copy. The two versions can differ.

The command asks GitHub for the latest published stable release and compares
version numbers. It changes no settings and installs nothing. A network
error means the result is unknown. If your version predates this command,
compare its version with [published releases](https://github.com/epsalmond/oshioki/releases).
Installing a downloaded `.deb` does not add an update source. Configure
the [signed apt repository](apt-repository.md) for normal apt updates.

## Windows

Finish active commands first. Keep an independent administrator session
and the verified previous MSI. Back up `%ProgramData%\Oshioki` privately
with ownership and ACLs intact. It contains credentials and any enrollment
owner secret. Record the current pins with
`& "$env:ProgramFiles\Oshioki\oshioki-elevation-service.exe" check`.

Run `osudo --version` and check the target release's supported range.
Download the target release's MSI, `SHA256SUMS` and
`RELEASE-PROVENANCE.json.asc` into its own folder, then verify and install
together from an administrator PowerShell session in that folder using the
installed verifier:

```powershell
$version = 'X.Y.Z'
& "$env:ProgramFiles\Oshioki\verify-msi.ps1" -Version $version -Install
if ($LASTEXITCODE -ne 0) { throw "Verification or install failed ($LASTEXITCODE)" }
Get-Service OshiokiElevation
```

If upgrading from 0.7–0.10.1 or any release that predates the bundled verifier,
do not execute a user-writable checkout copy of `windows\verify-msi.ps1`
directly in an elevated session. Instead, follow the one-time protected
first-install staging block in [Windows installation](windows.md#install)
(which creates a new uniquely named administrator-only directory, replaces its
ACL with `SYSTEM` and `Administrators` only, verifies the staged
`verify-msi.ps1` SHA-256 against a trusted hash, and runs `-Version $version -Install`
in the same command).
Once this release is installed, all subsequent upgrades and rollbacks can run
`& "$env:ProgramFiles\Oshioki\verify-msi.ps1" -Version $version -Install`
directly. Windows Installer replaces
the binaries, Credential Provider DLL, and scripts in one transaction. Let it
finish, check the version and service, compare the fingerprints and try
`osudo whoami.exe /user` from the allowed account. No setup or pairing step
is needed. Requests interrupted by service replacement must be retried.

To go back one release, run `& "$env:ProgramFiles\Oshioki\verify-msi.ps1" -Version $version -Install`
in the previous release's download folder in the same way. Both releases must
allow the change. Use the stepping stone in the
[compatibility guide](compatibility.md#windows) if the installer refuses.
A failed service start rolls the transaction back. If an upgrade fails,
check the installed version, service and approval again before retrying.
Never disable Windows Installer rollback or work around a refusal by
deleting registry values. Only roll back to a release with the fixes you need.

To uninstall, use **Settings → Apps → Installed apps → Oshioki → Uninstall**
or run this in the installed version's download folder as administrator.

```powershell
$version = 'X.Y.Z'
$msi = (Resolve-Path ".\oshioki-windows-x64-$version.msi").Path
$remove = Start-Process msiexec.exe -ArgumentList "/x `"$msi`" /passive /norestart" -Wait -PassThru
if ($remove.ExitCode -ne 0) { throw "Uninstall returned $($remove.ExitCode)" }
```

Removal leaves private settings, device pins, logs and the compatibility
markers for reinstall. Revoke lost devices before removal. For a retired
machine, also retire its broker credentials and protect any retained state.

## Before updating Linux or macOS

Keep the previous package and a second root shell available. Back up
`/etc/oshioki`, the agent state directory, and server state, preserving ownership
and private permissions. Stop the server for a filesystem copy of its SQLite
database; copying only a live SQLite file can miss WAL contents. Retain the
VAPID key beside it so phone subscriptions keep their server identity.

Do not regenerate identities or enroll devices as a routine update step.

## Choose the next release

Run `/usr/local/sbin/oshioki --version` on the sudo host. This release can
replace **0.5.1 or later** directly and can be rolled back to any published
release in that range. From an older version, bring the **installed helper
and its plugin or PAM module** to 0.5.1 first. Verify the helper version and
test sudo in another terminal before continuing. On Debian, follow the
[stepping-stone instructions](#when-the-package-and-helper-versions-differ)
if the helper is behind the package. For a longer rollback, go back to
0.5.1 first and check that release's instructions. Repeat for each boundary.
After a security fix, follow the [security policy](../SECURITY.md) and use a
fixed release for recovery.

Debian checks the installed version before unpacking, including the version
left after removal with configuration retained. A first install has no
previous version. Reinstalling the same version is supported. An unsupported
jump names the release to install first. Leave the working setup in place
and take that step instead of forcing the install.

Check the target yourself before a downgrade. Packages predating these
guards can accept a downgrade despite the installed package's refusal.
In particular, dpkg retries a failed removal script with the incoming
package's `prerm failed-upgrade`. Some older packages return success there.
Older Mac installers also lack the guard.

## Homebrew

```sh
brew update
brew upgrade epsalmond/oshioki/oshioki
oshioki-laptop-setup --local
```

Leave out `--local` if this Mac uses an Oshioki server. If sudo already uses
Oshioki through PAM, setup updates the PAM module too. Keep a root shell open
until setup reports that `sudo true` succeeded.

If phone setup runs the server on this Mac, re-run `oshioki-phone-setup` to
update the root-owned binary copies under
`/Library/Application Support/Oshioki/phone-server/bin/` and reload the
LaunchDaemons (this also migrates an earlier `0.8.0` user-level LaunchAgent
setup to system LaunchDaemons):

```sh
oshioki-phone-setup
sudo oshioki-phone-setup --status
```

If an existing `0.8.0` user-level setup has not been migrated yet, restarting
its legacy user LaunchAgent still works until you re-run `oshioki-phone-setup`:

```sh
launchctl kickstart -k "gui/$(id -u)/com.oshioki.phone-server.server"
```

Both laptop setup and the direct hook installer check the installed helper
before replacing privileged files. A newer helper reports its own rollback
limit. If the helper is missing or can't report its version, setup continues,
because installing is how a broken helper gets repaired. Status and disable
commands are never blocked. Homebrew itself may already have updated the
user agent.

In a logged-in GUI session, Homebrew refreshes a running `com.oshioki.agent`
when its executable uses the formula's stable
`opt/oshioki/Oshioki.app/Contents/MacOS/oshioki-agent` path. It preserves the
launchd configuration, identity, enrollment, and credentials. Stopped,
disabled, and custom-path installations are unchanged; rerun the original
setup command for a custom path.

If refresh fails or the upgrade runs outside your GUI login session, retry from
a logged-in Terminal:

```sh
brew postinstall epsalmond/oshioki/oshioki
```

Retry any approval interrupted by the restart.

Privileged hook, plugin, and PAM updates still require the setup step above;
automating those components is tracked in [#48](https://github.com/epsalmond/oshioki/issues/48).
An existing PAM installation stays on PAM. Ordinary re-runs
preserve the agent's configured NATS credentials; `--reconfigure` replaces them.

If this Mac only runs browser ceremonies, the package upgrade is enough.
Restart any running `oshioki-browser-relay serve` process after upgrading.

## Debian or Ubuntu

Keep an independent root shell open. The **incoming package** controls sudo
setup. Versions 0.4.3 and 0.5.1 can reactivate a disabled plugin whenever
`/etc/oshioki/install.env` and an active enrollment remain. They can also
choose the account running `sudo apt` for a passwordless rule. Before a
rollback or reinstall of an older package, follow
[restore ordinary sudo](../RUNBOOK.md#restore-ordinary-sudo) to keep an
inactive host on password sudo. Older versions ignore pending recovery.

With the signed [apt repository](apt-repository.md) configured, update only
Oshioki:

```sh
sudo apt update
sudo apt install --only-upgrade oshioki
```

If you installed a downloaded `.deb`, apt doesn't know about new versions.
[Add the repository](apt-repository.md) to get them. Your devices and settings
stay as they are. You can also download each new `.deb` and install it directly:

```sh
sudo apt install ./oshioki_X.Y.Z_amd64.deb
```

With `/etc/oshioki/install.env` the package refreshes the hook and
regenerates its configuration. Without that file it keeps configuration
and enrollment. It updates a supported plugin and hook together. On a PAM
host with intact managed entries it can also replace a missing or
non-executable helper and restore a missing module without editing PAM.
Older packages may leave newer binaries behind on rollback without that
file. Check the helper version after every step.

### When the package and helper versions differ

Compare `dpkg-query -W oshioki` with `/usr/local/sbin/oshioki --version`.
Earlier packages could leave the entire plugin installation behind when
`install.env` was missing. Installing the 0.5.1 package alone may leave
the old helper in place. If the installer cannot identify a supported
helper, it warns and skips the plugin refresh. It still removes a managed
grant if sudo-rs is installed, the plugin directive has disappeared or
sudo ignores `/etc/sudo.conf` because other accounts can write to it.

For a plugin host with a helper older than 0.5.1 and no `install.env`
(if the file is already back in place, continue at step 3):

1. Keep a root shell and verify the enrollment and existing account in
   `/etc/sudoers.d/oshioki`. If the helper version is unknown, confirm it
   from your backup before choosing a release. Keep the working setup
   intact until you have the matching private configuration.
2. Install the verified 0.5.1 package while `install.env` is absent.
   Restore the matching `/etc/oshioki/install.env` from backup as root,
   mode 0600. If you configured the plugin manually, reconstruct those
   original settings using the [installation guide](install.md).
3. In the root shell run `unset SUDO_USER OSHIOKI_SUDO_USER`. Only for an
   existing managed rule, set `export OSHIOKI_SUDO_USER=ACCOUNT` using the
   verified login. Run
   `/usr/share/oshioki/install-oshioki-hook --prelaunch --config-file /etc/oshioki/install.env`
   and then `unset OSHIOKI_SUDO_USER`.
4. Confirm the helper reports 0.5.1, inspect the rule and run `sudo -k`
   followed by `sudo true` as the intended user. Only then install the
   target package and repeat those checks.

### What package configuration changes

First install, upgrade, reinstall and
`dpkg-reconfigure` all leave an inactive plugin inactive. To activate it
after testing an enrollment, follow [manual activation](install.md#activate-a-manually-configured-sudo-host).
An active plugin stays configured. During replacement the installer removes
its managed passwordless rule, then restores it only for the same account
after checking the plugin and device eligibility. Software-only approvals
require a password. A host without a managed rule gets none. An edited or
unrecognized plugin block requires manual review before refresh. The
installer also refuses to grant or renew a rule for `ALL` or a name that
looks like a sudoers alias (an uppercase letter followed by uppercase
letters, digits or underscores). Review the rule before using the
installer's `--remove-sudoers-dropin` to remove an old managed grant.

The separate `OSHIOKI_CONTEXTUAL_PAM=1` setting still requests migration on
the first configure with an eligible device. Remove that setting to cancel a
pending migration. An existing PAM installation stays on PAM even if its
opt-in setting is removed. Check for a deferred migration in the output.

Upgrades try to restart an already running packaged server and preserve
enrolled devices. Restart any running `oshioki-browser-relay serve` manually.

### Recover an interrupted sudo refresh

If configuration stops with `interrupted sudo refresh`, keep the root shell.
The plugin may still be active with a mismatched hook or no passwordless
rule. Linux may still offer password fallback. Inspect the package error, root's `sudo -V`, `/etc/sudo.conf`,
`/etc/sudoers.d/oshioki` and the previous account in
`/etc/oshioki/prelaunch-refresh.pending`. An empty account means there was no
managed rule. Never source this file or delete it to unblock a retry.

1. Fix the cause. If an installer lock remains after a crash, stop automatic
   package jobs and confirm no package manager, setup helper or installer is
   running. Only then use `rmdir /etc/oshioki.install.lock` on the empty
   stale directory. If in doubt, leave it in place.
2. Run `unset SUDO_USER OSHIOKI_SUDO_USER` in the recovery shell. Check for
   a separate PAM opt-in. Use `/usr/share/oshioki/install-oshioki-hook` with
   **one** of the following choices.
   - To return to ordinary sudo, first verify an independent sudo grant.
     Run `--disable-prelaunch` and follow the
     [runbook](../RUNBOOK.md#restore-ordinary-sudo) for any active PAM setup.
   - Without `install.env`, verify the recorded login and existing configuration,
     then run `/usr/share/oshioki/install-oshioki-hook --restore-refresh`.
     This keeps the configuration and checks plugin loading, hardware
     enrollment and sudoers before restoring the recorded account's rule.
     An empty account restores only the plugin.
   - With `install.env`, check the device, transport and private input file.
     Run `--prelaunch --config-file /etc/oshioki/install.env`. Set
     `OSHIOKI_SUDO_USER` explicitly for that command only if you intend a
     passwordless rule for that specific account.
3. Check root's `sudo -V`, the managed rule and `visudo -c`. After successful
   recovery, run `dpkg --configure oshioki`. Check the policy again and test
   `sudo -k` then `sudo true` as the ordinary user in a second terminal. Keep
   root access until the expected approval or password flow works.

### Other services

Managed phone setup runs system services (`oshioki-phone-server-nats.service`,
`oshioki-phone-server.socket`, and `oshioki-phone-server.service`) separate
from the standalone `oshioki-server.service` unit. On Debian upgrades, active
managed phone units that execute `/usr/sbin/oshioki-server` are restarted
automatically while `oshioki-phone-server.socket` continues holding the
loopback port. If your
host still runs an unmigrated `0.8.0` user-level phone setup, or uses copied
binaries under `/opt/oshioki/phone-server/bin`, re-run
`/usr/sbin/oshioki-phone-setup` as your normal user to migrate or refresh them
and inspect status with `sudo /usr/sbin/oshioki-phone-setup --status`. See the
[phone guide](phone-enrollment.md#keep-it-working) for paths, migration
details, and post-migration `hook_pass` rotation. For external HTTPS, restart
the server in its own deployment.

For source installs, rebuild the same components, regenerate the installer
manifest, and repeat the [installation](install.md) using the existing state.

## Verify

Use the appropriate installer path from [installation](install.md) (on macOS
or from a checkout, use a trusted, root-owned copy for direct `sudo` runs;
the installer pins `PATH` to standard system directories under `/bin/bash -p`):

```sh
sudo oshioki status
sudo install-oshioki-hook --prelaunch-status
# On PAM installations:
sudo install-oshioki-hook --contextual-pam-status
sudo -k
sudo true
```

Complete the approval on an already enrolled device. For phone setups, also
check request-triggered notification delivery. For remote setups, request from
the remote host. A running service or healthy endpoint alone does not prove
either journey.

## Restore

If sudo is unavailable, use the retained root shell and
[restore ordinary sudo](../RUNBOOK.md#restore-ordinary-sudo) first.

Reinstall the previous matching binaries. If a schema upgrade prevents the old
server from opening its database, stop the server and restore the verified
`<stem>.pre-v<from>.sqlite3` snapshot for that upgrade. Preserve the failed
database and its WAL/SHM files separately; do not combine a restored database
with the failed database's sidecars. Restore ownership before restarting.
Data created after the snapshot will be lost.

If an older agent cannot read a migrated identity, stop it and restore
`agent.json.prev` to `agent.json` with mode 0600. On macOS, retain the
login keychain as well as the identity file.

To roll back a migrated managed phone setup to `0.8.0` user-level services:

1. Run `oshioki-phone-setup --uninstall` (without `--purge`) **first**, before
   downgrading to `0.8.0`. This stops and removes the system units,
   `oshioki-phone-server.socket` (or macOS LaunchDaemons), `--env-file`
   references, `runtime.json`, and verified Tailscale Serve route while
   preserving SQLite/NATS state and `/etc/oshioki`.
2. Checkpoint the system SQLite WAL before copying anything back (Linux path
   shown; on macOS use
   `/Library/Application Support/Oshioki/phone-server/state/server/state.sqlite3`):

   ```sh
   sudo sqlite3 /var/lib/oshioki/phone-server/server/state.sqlite3 "PRAGMA wal_checkpoint(TRUNCATE);"
   ```

   Then remove any stale `state.sqlite3-wal` and `state.sqlite3-shm` sidecar
   files in `~/.local/share/oshioki/phone-server/server/`, and copy the
   checkpointed `state.sqlite3` and `vapid-private.pem` back into
   `~/.local/share/oshioki/phone-server/server/` (`0600`, user-owned).
3. Remove `~/.local/share/oshioki/phone-server/MIGRATED-TO-SYSTEM`, move the
   archived `*.migrated-<timestamp>` user units or LaunchAgents back to their
   original names, downgrade to `0.8.0` if desired, and re-enable the legacy
   units (`systemctl --user daemon-reload && systemctl --user enable --now oshioki-phone-server-nats.service oshioki-phone-server.service`
   on Linux, or `launchctl bootstrap "gui/$(id -u)" ...` on macOS). If you
   later upgrade and re-run `oshioki-phone-setup`, it detects the restored
   legacy directory, archives the older system `state.sqlite3` as
   `state.pre-remigrate-<timestamp>.sqlite3`, and imports the newer legacy DB.
   Because `hook_pass` and the SQLite schema (`user_version` 5) are preserved
   across migration, existing paired sudo hooks and browser passkeys continue
   to work.

The [compatibility contract](compatibility.md) defines supported version
combinations, snapshot naming, and the automated upgrade/restore checks.
