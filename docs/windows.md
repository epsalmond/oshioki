# Approve Windows elevation on your Mac or phone

On Windows 11 x64, Oshioki supports two elevation paths backed by the
`OshiokiElevation` service:

- **Desktop UAC (`oshioki_uac_cp.dll` + `OshiokiElevation`):** When Windows
  UAC asks for administrator credentials, Oshioki pushes the prompt to your
  paired **Mac (Touch ID)** and/or **phone or browser (passkey)** and submits
  a short-lived local administrator credential automatically on approval.
  Normal local password entry stays available under **More choices**.
- **CLI elevation (`osudo` → `SYSTEM`):** Run `osudo whoami.exe /user` from a
  configured standard account and approve with Touch ID on a paired Mac.
  `osudo` accepts **Mac Secure Enclave approvers only** and has no password
  fallback.

Use `osudo` for noninteractive system administration and Desktop UAC for
interactive GUI elevation. Always keep an independent local administrator
account for installation and recovery.

<p align="center">
  <img src="images/windows-uac-browser.png" width="46%" alt="Browser passkey Windows Desktop UAC prompt for a verified installer showing publisher, target executable, dedicated local admin account, and Zone 0 origin">
  <img src="images/windows-uac-mac.png" width="46%" alt="Mac Touch ID Windows Desktop UAC prompt showing unsigned application and Internet Zone 3 warnings with scroll-to-end protection">
</p>

## Requirements

- Windows 11 x64
- Requires PowerShell 7 (`pwsh.exe`)
- `gpgv.exe` from Git for Windows or GnuPG (for release verification)
- A reachable [Oshioki server and TLS NATS broker](requirements.md)

## Install

From an administrator PowerShell 7 session, install the latest verified release:

```powershell
irm https://raw.githubusercontent.com/epsalmond/oshioki/main/windows/install-msi.ps1 | iex
Get-Service OshiokiElevation
```

The installer fetches the latest MSI, `SHA256SUMS`, and
`RELEASE-PROVENANCE.json.asc`, verifies the signed provenance against the
[archive key](apt-repository.md), and runs `msiexec.exe`. The MSI has no
Authenticode signature, so Windows may show **Unknown publisher**.

To install a specific release or use a pre-downloaded release folder (do not
execute a user-writable checkout script elevated):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/epsalmond/oshioki/main/windows/install-msi.ps1))) -Version X.Y.Z
```

Pass `-Directory C:\path\to\release` to verify a local download folder, or
`-ExpectedVerifierSha256 <SHA256>` to pin `verify-msi.ps1`. To check a download
without elevating or installing, run `windows\verify-msi.ps1 -Version X.Y.Z`
in a regular PowerShell session.

The MSI installs `osudo.exe`, `OshiokiElevation`, `oshioki_uac_cp.dll`,
`setup.ps1`, and `verify-msi.ps1` into `%ProgramFiles%\Oshioki` and adds that
folder to `PATH`. Subsequent upgrades and rollbacks can run
`& "$env:ProgramFiles\Oshioki\verify-msi.ps1" -Version X.Y.Z -Install`
directly. Open a new terminal to pick up `PATH`.

## Configure and pair

1. Get the HTTPS server URL, TLS NATS URL, **host-role** NATS credentials for
   Windows, and **agent-role** credentials for any Mac approver. On the Mac,
   follow [remote sudo](remote-sudo.md#2-pair-the-mac) to load its credentials.
2. In administrator PowerShell, configure the allowed Windows account and
   endpoints (enter the host-role NATS credentials at the prompt). Add
   `-EnableUac` (with optional `-UacAdminAccount`, default `oshioki-admin`)
   to enable Desktop UAC alongside `osudo`:

   ```powershell
   $bin = Join-Path $env:ProgramFiles 'Oshioki'
   & "$bin\setup.ps1" -AllowedUser "$env:COMPUTERNAME\alex" -Server https://sudo.example.com -Broker tls://nats.example.com:4222 -EnableUac
   & "$bin\oshioki-elevation-service.exe" enroll
   ```

   To enable or change the UAC account later without re-entering NATS
   credentials:

   ```powershell
   & "$bin\oshioki-elevation-service.exe" configure-uac oshioki-admin
   ```

   To change the allowed user or NATS credentials later, rerun `setup.ps1` with
   `-Reconfigure`.
3. Pair one or both approvers within five minutes (rerun `enroll` per device):
   - **Mac (valid for `osudo` and Desktop UAC):** Run
     `oshioki-agent pair - --label my-mac` in the Mac's graphical session,
     paste the private invitation link, and approve with Touch ID.
   - **Phone or browser (valid for Desktop UAC only):** Open the printed
     `/enroll/<id>#<secret>` link on your phone or browser and register a
     passkey.

   Type the 12-character fingerprint from the Mac or phone into Windows
   (preserving case) and wait for **Enrolled**.
4. Verify the setup:

   ```powershell
   & "$bin\oshioki-elevation-service.exe" check
   ```

   Test `osudo whoami.exe /user` (with a paired Mac) and a Desktop UAC prompt
   as the allowed standard user.

For offline Mac pinning without an HTTP enrollment server, export the public
record with `oshioki-agent device-record`, confirm the fingerprint from
`oshioki-agent show` over an independent trusted channel, and run
`& "$bin\oshioki-elevation-service.exe" pin-record .\mac.json`.

## Desktop UAC behavior

- **Zero-click auto-push & auto-submit:** When Windows opens a credential UAC
  prompt for an allowed user, Oshioki pushes the request automatically and
  submits the elevation as soon as the first valid Mac or browser approval
  arrives.
- **Standard users vs. administrators:** Standard users get the Windows
  credential UAC prompt automatically (recommended). Administrator accounts
  default to Windows' Yes/No dialog, which does not load Credential Providers
  unless you configure Windows policy to prompt administrators for credentials.
- **Deny, dismiss, and offline fallback:** Clicking **Deny** on the Mac or
  phone cancels the Oshioki UAC prompt immediately (with a 5-second cooldown).
  Pressing **Esc** on the Mac dismisses only the Mac sheet so another enrolled
  device can still answer. Typing a local admin password under **More choices**
  or cancelling UAC abandons the pending request.
- **Dedicated local admin account:** `-EnableUac` / `configure-uac` creates a
  hidden local administrator account (`oshioki-admin` by default) that stays
  disabled with a scrambled password at rest and is enabled only for the
  duration of an approved `consent.exe` prompt. Elevated GUI apps run under
  that account's user profile.

## Scope and limits

- **`osudo`:** Runs only executables in `System32`, Windows PowerShell's
  `v1.0` folder, or `%ProgramFiles%\PowerShell\7`, with a `System32` working
  directory, closed stdin, and a restricted environment. Approval covers the
  executable and arguments, not the contents of scripts or files they load.
- **Desktop UAC:** Prompt details (Authenticode status, SHA-256,
  Mark-of-the-Web origin, caller chain, COM CLSID) are **observed context, not
  execution enforcement**—Windows `AppInfo` launches the elevated process.
  Approving an elevated shell or installer grants full local administrator
  control for that session.

For the full Windows security boundary (pipe DACLs, `consent.exe`/`AppInfo`
verification, ETW filtering, and account teardown), see
[SECURITY.md](../SECURITY.md#windows-elevation).

## Troubleshooting, revocation, and removal

- **Stalled requests:** Press **Ctrl+C** to abandon an `osudo` request (up to
  4 can run concurrently), or cancel UAC / enter a local password under **More
  choices**. Service logs live in `%ProgramData%\Oshioki\service.log`
  (administrator-only; arguments and credentials are omitted).
- **Revoke a device:** Get the full fingerprint from `check`, then run
  `& "$bin\oshioki-elevation-service.exe" revoke FULL_FINGERPRINT` on every
  host where the device was pinned.
- **Update, roll back, or uninstall:** Follow [update and restore](update.md#windows).
  Uninstalling removes `oshioki_uac_cp.dll` and its registry keys while
  keeping `%ProgramData%\Oshioki` and the disabled UAC admin account intact.
