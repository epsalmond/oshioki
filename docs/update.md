# Update and restore

Update matching components together (hook/plugin/PAM, hook/local agent,
server/browser, and browser relay peers). Routine updates preserve enrolled
devices and fingerprints—do not re-enroll.

Keep a second root/administrator shell open and back up `/etc/oshioki` (or
`%ProgramData%\Oshioki` on Windows), agent state, and server state before
upgrading. Stop `oshioki-server` before copying `state.sqlite3` so the backup
doesn't miss WAL contents, and keep `vapid-private.pem` beside it.

## Check for a newer release

- Windows: `osudo --check-update`
- Debian/Ubuntu: `/usr/share/oshioki/oshioki check-update`

Contacts GitHub only on demand and changes nothing.

## Windows

From an administrator PowerShell 7 session in the target release's download
folder, run the installed verifier (if upgrading from a release before
`verify-msi.ps1` was bundled, use the one-liner in [Windows install](windows.md#install)
instead of running a user-writable checkout script elevated):

```powershell
$version = 'X.Y.Z'
& "$env:ProgramFiles\Oshioki\verify-msi.ps1" -Version $version -Install
Get-Service OshiokiElevation
```

Verify pins with `& "$env:ProgramFiles\Oshioki\oshioki-elevation-service.exe" check`,
then test `osudo whoami.exe /user` (if a Mac is pinned) and a Desktop UAC
prompt (if UAC is enabled).

To roll back one release, run the same `verify-msi.ps1 -Version <prev> -Install`
command in the previous release's download folder. To uninstall, use
**Settings → Apps → Installed apps → Oshioki → Uninstall** (preserves
`%ProgramData%\Oshioki` and the disabled UAC admin account).

## Homebrew (macOS)

```sh
brew update
brew upgrade epsalmond/oshioki/oshioki
oshioki-laptop-setup --local    # omit --local if using a remote server
```

- Keeps existing PAM mode, identity, and NATS credentials (pass `--reconfigure`
  to replace credentials).
- If Homebrew upgraded outside your GUI session, run
  `brew postinstall epsalmond/oshioki/oshioki` in a logged-in Terminal.
- If running a managed phone server on this Mac, re-run `oshioki-phone-setup`
  to refresh system binaries and reload LaunchDaemons.
- Restart `oshioki-browser-relay serve` if you use Google CLI login.

## Debian or Ubuntu

With the [signed apt repository](apt-repository.md):

```sh
sudo apt update
sudo apt install --only-upgrade oshioki
```

Or install a downloaded `.deb`:

```sh
sudo apt install ./oshioki_X.Y.Z_amd64.deb
```

Notes:
- Existing active plugin and PAM installations refresh automatically; inactive
  hosts stay inactive until you run [manual activation](install.md#activate-a-manually-configured-sudo-host).
- Managed phone server units (`oshioki-phone-server*.service`) restart
  automatically while systemd socket activation holds the port. If migrating an
  old `0.8.0` user-level phone setup, re-run `/usr/sbin/oshioki-phone-setup`.

### Recover an interrupted sudo refresh

If configuration stops with `interrupted sudo refresh`, keep your root shell
open, fix the underlying error, run
`/usr/share/oshioki/install-oshioki-hook --restore-refresh` (or
`--disable-prelaunch` to return to password sudo), then run
`sudo dpkg --configure oshioki`.

## Verify

```sh
sudo oshioki status
sudo install-oshioki-hook --prelaunch-status   # or --contextual-pam-status
sudo -k && sudo true
```

Complete a real approval on your Mac or phone.

## Restore

1. If sudo is unavailable, [restore ordinary sudo](../RUNBOOK.md#restore-ordinary-sudo)
   from your root shell first.
2. Reinstall the previous matching package/binaries.
3. If a server schema upgrade blocks downgrade, stop `oshioki-server`, move the
   newer `state.sqlite3` (and its `-wal`/`-shm` sidecars) aside, and copy the
   verified `<stem>.pre-v<from>.sqlite3` snapshot back into place before
   restarting.
4. If an older agent cannot read a migrated `agent.json`, restore
   `agent.json.prev` (`0600`).

For supported direct upgrade/rollback ranges (`0.5.1+` stepping stones, schema
snapshots, and `0.8.0` phone-server rollback), see
[compatibility](compatibility.md).
