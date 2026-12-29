# Approve Windows elevation on your Mac or phone

On Windows 11 x64, Oshioki supports two elevation paths backed by the
`OshiokiElevation` LocalSystem service:

- **CLI elevation (`osudo` → `SYSTEM`).** Run `osudo whoami.exe /user` as a
  configured standard user. Check the host, caller, program and arguments on
  your Mac, then use Touch ID. The command and its children receive
  **NT AUTHORITY\\SYSTEM** (`S-1-5-18`) rights without changing the user's
  group membership. `osudo` accepts **Mac Secure Enclave approvers only** and
  has no password fallback if the Mac, network or service is unavailable.
- **Desktop UAC approvals (`oshioki_uac_cp.dll` Credential Provider +
  `OshiokiElevation`).** When Windows User Account Control prompts for
  administrator credentials, Oshioki pushes the observed prompt context to
  your pinned **Mac (Touch ID)** and/or **phone or browser (WebAuthn)**
  approvers and hands a short-lived local administrator credential straight
  to `consent.exe` on approval. Local administrator password entry remains
  available under **More choices** when offline.

Use `osudo` for noninteractive system administration and Desktop UAC for
interactive GUI elevation. Keep an independent local administrator account
for installation and recovery.

## Before you start

Use [PowerShell 7](https://learn.microsoft.com/en-us/powershell/scripting/install/install-powershell-on-windows)
(`pwsh.exe`) for both verification and administrator setup. Open it once as
your regular user and check `$PSVersionTable.PSVersion` and
`Get-ExecutionPolicy -List`. Repeat in the administrator session. These
steps were tested with PowerShell 7 and `RemoteSigned` using a local Git
checkout. Windows PowerShell 5.1 (`powershell.exe`) can default to
`Restricted`, which prevents both scripts from running.

Use a trusted checkout made with Git. Downloaded scripts or a ZIP can
retain an Internet security mark. If the machine or organization blocks
local scripts, stop and ask the administrator for an approved setup.
Keep verification in place and leave machine-wide policy unchanged.

## Get and verify the installer

Use a release that lists **oshioki-windows-x64-X.Y.Z.msi**. Releases through
0.6.3 have no Windows package. Download the MSI, `SHA256SUMS` and
`RELEASE-PROVENANCE.json.asc` from the
[same release](https://github.com/epsalmond/oshioki/releases) into a folder
you control. Keep each release in its own folder, including the previous
installer for rollback.

The release workflow signs the MSI hash and source identity with the
[archive key](apt-repository.md). The MSI has no Authenticode signature.
Windows may show **Unknown publisher**. Verify the signed manifest before
elevating, and stop if verification fails or your organization requires a
trusted Windows publisher.

Use a trusted checkout of Oshioki and an administrator-owned installation of
Git for Windows or GnuPG with `gpgv.exe` under `%ProgramFiles%` (or pass an
administrator-owned `-GpgvPath`). To check a download without installing, run
`verify-msi.ps1` in a regular PowerShell session in the download folder without
`-Install`. For installation, verify and install in the same elevated step
below so the file cannot change between verification and `msiexec.exe`.

The verifier refuses symlinks or junctions on the release files, downloads the
public keyring, checks the signature against the pinned primary fingerprint,
checks the project and version, and compares the MSI with both the signed hash
and the checksum list. Compare the reported commit with the intended release.
Do not run a verifier supplied by an untrusted download alongside the package.

## Install

Open an administrator PowerShell session in the download folder. For a machine
running the earlier experimental service, read [Prototype migration](#prototype-migration)
first. Replace `X.Y.Z` with the numeric version and adjust the checkout path.

Do not execute a user-writable checkout copy of `windows\verify-msi.ps1`
directly in an elevated session. For a first install, copy `verify-msi.ps1`
into a brand-new administrator-only directory (replacing the ACL completely so
no pre-existing user entry can survive), compare its SHA-256 hash against the
SHA-256 of `windows/verify-msi.ps1` from a trusted source (such as the release
notes or a verified copy on another machine — do not run `git` against a
user-writable checkout in the elevated session), and re-check that exact hash
immediately before executing the staged copy:

```powershell
$ErrorActionPreference = 'Stop'
$version = 'X.Y.Z'
$expectedVerifierSha256 = 'REPLACE_WITH_TRUSTED_VERIFY_MSI_PS1_SHA256'

$programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$stage = Join-Path $programData ("OshiokiFirstInstall-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
try {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetOwner([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        ([System.Security.Principal.SecurityIdentifier]'S-1-5-18'), $full, $inherit, $none, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'), $full, $inherit, $none, $allow)))
    Set-Acl -LiteralPath $stage -AclObject $acl

    $src = Get-Item -LiteralPath C:\src\oshioki\windows\verify-msi.ps1 -Force
    if ($src.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point: $($src.FullName)"
    }
    $verifier = Join-Path $stage 'verify-msi.ps1'
    if (Test-Path -LiteralPath $verifier) { throw "Unexpected existing file: $verifier" }
    Copy-Item -LiteralPath $src.FullName -Destination $verifier

    $actual = (Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash
    if ($actual -cne $expectedVerifierSha256.ToUpperInvariant()) {
        throw "verify-msi.ps1 hash mismatch: got $actual"
    }
    & $verifier -Version $version -Install
    if ($LASTEXITCODE -ne 0) { throw "Verification or install failed ($LASTEXITCODE)" }
} finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
Get-Service OshiokiElevation
```

With `-Install`, `verify-msi.ps1` creates a per-run subfolder inside the
persistent administrator-only `%ProgramData%\OshiokiStaging` directory, copies
the MSI, checksums and signed provenance into it, verifies those staged copies
with a trusted `gpgv.exe`, runs
`msiexec.exe /i "<staged-msi>" /passive /norestart` only after verification
succeeds (treating exit code `3010` as a reboot-required success), and removes
the per-run subfolder afterward while leaving the administrator-only
`%ProgramData%\OshiokiStaging` directory in place.

The MSI installs `osudo.exe`, the automatic `OshiokiElevation` LocalSystem
service, `oshioki_uac_cp.dll` (the Desktop UAC Credential Provider), the
setup script, and the verifier (`verify-msi.ps1`) in `%ProgramFiles%\Oshioki`,
registers the Credential Provider CLSID, and adds `%ProgramFiles%\Oshioki` to
the machine PATH. All subsequent upgrades and rollbacks can run the installed
administrator-owned `%ProgramFiles%\Oshioki\verify-msi.ps1` directly. Open a
new terminal to pick up PATH. An unconfigured service rejects both `osudo` and
Desktop UAC requests.

## Configure and pair

1. Have the [server and broker](requirements.md) operator provide an HTTPS
   origin, a TLS NATS URL, **host-role** credentials for Windows and separate
   **agent-role** credentials for any Mac approver. On the Mac, follow
   [the remote agent instructions](remote-sudo.md#2-pair-the-mac) to install
   the agent and load its NATS credentials. Reuse your existing Secure Enclave
   identity and its original device label when pairing with another host.
2. In administrator PowerShell, replace the account and endpoints below.
   Enter the host-role username and password at the credential prompt. Add
   `-EnableUac` (with optional `-UacAdminAccount`, default `oshioki-admin`)
   to provision Desktop UAC approvals alongside `osudo`.

   ```powershell
   $bin = Join-Path $env:ProgramFiles 'Oshioki'
   & "$bin\setup.ps1" -AllowedUser "$env:COMPUTERNAME\alex" -Server https://sudo.example.com -Broker tls://nats.example.com:4222 -EnableUac
   & "$bin\oshioki-elevation-service.exe" enroll
   ```

   To enable or change the Desktop UAC account on an already configured host
   without re-entering NATS credentials, run:

   ```powershell
   & "$bin\oshioki-elevation-service.exe" configure-uac oshioki-admin
   ```

   The allowed account must resolve to an individual local or domain user
   with an account SID beginning `S-1-5-21-`. To replace the caller or
   credentials later, rerun setup with `-Reconfigure` (this preserves
   `OSHIOKI_UAC_ADMIN` and `OSHIOKI_RP_ID`). Setup stops the service,
   replaces the settings atomically and starts the service. Finish any
   running commands first.
3. Pair one or both approver kinds within five minutes (rerun `enroll` for
   each device):
   - **Mac (`SecureEnclave`, valid for both `osudo` and Desktop UAC):** In
     the Mac's graphical session, run `oshioki-agent pair - --label my-mac`.
     Paste the complete private invitation at the prompt, keeping it out of
     command lines and logs, then use Touch ID. Check that both machines
     report Secure Enclave.
   - **Phone or browser (`Webauthn`, valid for Desktop UAC only):** Open the
     private `/enroll/<id>#<secret>` link printed by `enroll` on your phone
     or trusted browser and register a passkey. Keep the link private. Note
     that enrolling a browser approver trusts the `oshioki-server` operator
     for UAC prompt display; see
     [browser approval trust](../SECURITY.md#who-you-trust-for-browser-approvals).

   Type the three groups of four characters **from the Mac or phone** into
   Windows, preserving case. Press Enter to cancel. A mismatch requires a new
   invitation. Device kind is self-reported. Only pair a device and software
   you trust.
4. Wait for **Enrolled** on Windows. The server must return the exact
   activated record over HTTPS before Windows stores the pin. The Mac or
   browser can report pairing before this check finishes. If confirmation
   fails, check the origin and existing label before retrying. Avoid
   replacing a Mac identity, which would require pairing it again on every
   host.
5. Run `oshioki-agent run` on the Mac with the agent credentials loaded, or
   use [Mac autostart](mac-approvals.md#start-at-login). Use only one agent.
   Check the Windows configuration from administrator PowerShell.

   ```powershell
   & "$bin\oshioki-elevation-service.exe" check
   ```

   `check` prints the configured `callers:` SIDs, `uac admin:` account (when
   enabled), active pins labeled `approver (osudo + uac):` for Secure Enclave
   devices or `approver (uac):` for WebAuthn devices, and `approval bus:
   connected`. Complete an `osudo whoami.exe /user` test (when a Mac is
   pinned) and a Desktop UAC prompt as the standard user to verify the actual
   prompts end to end.

For offline Mac pinning, [export the public record](native-agent.md#pair-without-a-server)
on the trusted Mac and run
`& "$bin\oshioki-elevation-service.exe" pin-record .\mac.json` on Windows.
Confirm the fingerprint independently. The broker is still needed for
requests. Offline pinning does not create server ownership.

## Desktop UAC behavior

### Auto-push and auto-submit

When Windows opens an Over-the-Shoulder UAC credential prompt,
`oshioki_uac_cp.dll` starts the approval request automatically without
requiring you to click **More choices**:

- Your pinned Mac and/or phone are prompted immediately for callers listed in
  `OSHIOKI_ALLOWED_SIDS` (other local accounts receive unavailable without
  publishing to NATS). If both are pinned, the first valid `SecureEnclave` or
  `WebAuthn` signature wins and `consent.exe` submits the elevation
  automatically.
- Typing a local administrator password (under **More choices** or in the
  active credential tile) or closing/cancelling the UAC window cancels the
  pending request.
- Clicking **Deny** on the Mac or phone sends an ECDH-MAC authenticated
  denial that fails the pending Oshioki request immediately without waiting
  for the timeout and applies a 5-second cooldown for that requesting user
  SID to prevent rapid re-prompt spam. Pressing **Esc** on the Mac only
  dismisses the Mac sheet locally so another enrolled device (such as your
  phone) can still answer.
- When offline or unreachable, the Oshioki tile reports unavailable and
  normal local administrator password entry stays available under **More
  choices**.

### Standard users versus administrator accounts

- **Standard users (recommended):** Default Windows policy
  (`ConsentPromptBehaviorUser = 3`, Over-the-Shoulder credential prompt)
  launches `consent.exe` in credential-collection mode, which loads
  `oshioki_uac_cp.dll` automatically.
- **Administrator users:** Default Windows policy
  (`ConsentPromptBehaviorAdmin = 5`) shows a Yes/No consent dialog that does
  not load Credential Providers. Oshioki does **not** silently mutate
  machine-wide UAC policy. To use Oshioki UAC from an administrator account,
  either run day-to-day as a standard user or explicitly configure Windows
  policy to prompt administrators for credentials.

### Dedicated local administrator account

`configure-uac` (or `setup.ps1 -EnableUac`) provisions a dedicated local
administrator account (`oshioki-admin` by default) and refuses built-in
accounts (`Administrator` / RID 500, `Guest`, etc.), the invoking
administrator's SID, any pre-existing local account not created by Oshioki,
or any SID listed in `OSHIOKI_ALLOWED_SIDS`:

- The account is hidden from the Windows sign-in screen
  (`Winlogon\SpecialAccounts\UserList`) and denied network and Remote Desktop
  logon rights (`SeDenyNetworkLogonRight`, `SeDenyRemoteInteractiveLogonRight`).
- At rest — and on service startup and shutdown — the account is disabled
  first (`UF_ACCOUNTDISABLE`) and then scrambled with a fresh 32-character
  random password. If the startup lock fails, the service logs the failure
  and refuses Desktop UAC requests while keeping `osudo` running.
- On a verified approval, `OshiokiElevation` acquires a serialized lock,
  rechecks the pin, enables the account with a one-time 32-character random
  password, and hands it to `consent.exe` over the administrator-protected,
  `SYSTEM`-only named pipe
  (`\\.\pipe\ProtectedPrefix\Administrators\oshioki-uac`) under a drop-guarded
  lease. As soon as `consent.exe` exits (or after a
  10-second cap), the lease performs best-effort disable-first teardown and
  logs any failure to `service.log`.
- Elevated GUI applications started through Oshioki UAC run under that
  dedicated local administrator account's user profile and `HKCU` hive, not
  the standard user's profile.

## What approval covers

### CLI elevation (`osudo`)

- The service listens on the administrator-protected local pipes
  (`\\.\pipe\ProtectedPrefix\Administrators\oshioki-elevation` for `osudo` and
  `\\.\pipe\ProtectedPrefix\Administrators\oshioki-uac` for Desktop UAC),
  configures automatic restart recovery once running, and gets the user SID
  from the connected pipe. It prepares the request
  for that Windows account with a fixed working folder of System32, the
  resolved executable, argument list and service-selected environment.
  The Mac signs those exact request bytes. Compare the `#` code printed by
  `osudo` if the [Mac sheet](mac-approvals.md#prompts-and-recovery) shows one.
- Only executables directly in System32, Windows PowerShell's
  `System32\WindowsPowerShell\v1.0` folder or `%ProgramFiles%\PowerShell\7`
  are eligible. Use an executable name or the full path. Relative paths,
  direct script files and encoded PowerShell commands are refused.
- A shell, script interpreter, installer or tool that loads another file can
  run arbitrary code. Approval covers arguments, **not the contents of a
  referenced file**, downloads, or what a program will subsequently do.
  Refuse opaque commands and references that an untrusted user can change.
  Prefer a direct call to a trusted executable.
- Programs run as SYSTEM, with closed standard input, no interactive desktop
  and a restricted environment. User profiles, mapped drives and per-user
  tools such as winget may be unavailable. Output and exit status return
  to the caller. Child processes cannot stay behind in the job after it
  finishes. Cancelling cannot undo work already performed.

### Desktop UAC approvals

- Prompt details come from observed `Microsoft-Antimalware-UacScan` ETW
  events correlated to the connecting `consent.exe` PID, enriched by the
  service with Authenticode signature status (`WinVerifyTrust`), file
  SHA-256, `Zone.Identifier` Mark-of-the-Web metadata, caller process chain,
  and COM CLSID details where available.
- This is **observed context, not execution enforcement**: Windows `AppInfo`
  owns process creation after `consent.exe` authenticates the credential.
- Approving an elevated shell (`cmd.exe`, PowerShell, Windows Terminal) or
  an installer with open/save file dialogs grants full local administrator
  control for that elevated window and desktop session.
- Always keep an independent local administrator account for recovery; local
  password entry remains available under **More choices** whenever your
  approver or network is offline.

## If a request stalls

For `osudo`, the service allows ten seconds to connect to the broker. After
publication, a missing Mac acknowledgement normally fails in three seconds.
A signed denial stops the request immediately. Dismissing the Mac panel,
including its **Deny** button on `osudo` requests, can leave a delivered
request unanswered for up to 85 seconds. Press **Ctrl+C** in Windows to
abandon it. Disconnecting also terminates an active command's job. Up to
four `osudo` requests can await approval independently. The Mac shows one
panel at a time.

For Desktop UAC, clicking **Deny** on the Mac or phone fails the Oshioki
prompt immediately, while pressing **Esc** on the Mac only dismisses the
Mac prompt locally. Cancelling the Windows UAC dialog or entering a local
administrator password under **More choices** abandons the pending request.

Check the service, `check` output, Mac login session and agent connection.
The administrator-only `%ProgramData%\Oshioki\service.log` contains service
events and exit codes. It omits arguments, UAC paths and credentials.

## Revoke and recover

In administrator PowerShell, get the full fingerprint with `check`, then run
`& "$bin\oshioki-elevation-service.exe" revoke FULL_FINGERPRINT`. This disables
the local pin before contacting the broker and invalidates pending approvals.
If Windows cannot determine server status, the inactive pin stays available
for retry. Once the server answers definitively, Windows removes the local
pin. If the record is still active, the command reports an error. On the
original enrolling host, restore its original `owner.json` if necessary and
rerun `revoke` with the full fingerprint. This works even after Windows
has removed the pin. You can explicitly pair a trusted shared Mac again
without reviving any pending approvals. Revoke on every host that pinned
a lost Mac or phone. See [device ownership](configuration.md#device-revocation).

Uninstalling or downgrading the MSI removes `oshioki_uac_cp.dll` and its
Credential Provider registry keys (`Permanent="no"`) while preserving
`%ProgramData%\Oshioki` and the dedicated local UAC administrator account
(which remains disabled with a scrambled password). Remove that local
account manually only if you no longer plan to use Oshioki Desktop UAC.

For updates, rollback and removal, follow [update and restore](update.md#windows).

## Prototype migration

The prototype used a PowerShell installer outside Windows Installer. Save
its binaries, original installer and a private backup of
`%ProgramData%\Oshioki` with its access controls. From the trusted prototype
checkout, use `.\windows\install.ps1 uninstall` as administrator. It leaves
the state directory. The MSI refuses to take over an unmanaged service.
Install the verified MSI. Run setup with `-Reconfigure` to supply the HTTPS
origin and broker and confirm the intended Windows caller. Check the retained
device fingerprint and run the approval test. Do not relax the private state
permissions if the service refuses to start. Use the administrator recovery
account to inspect ownership and ACLs.
