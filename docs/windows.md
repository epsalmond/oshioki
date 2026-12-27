# Approve a Windows command on your Mac

On a Windows 11 x64 machine, run `osudo whoami.exe /user` as a standard
user. Check the host, caller, program and arguments on your Mac, then use
Touch ID. The output should identify **NT AUTHORITY\\SYSTEM**, SID
`S-1-5-18`. Only that command and its children receive the service's rights.
The user's group membership stays the same.

Use this for noninteractive system administration. Keep an independent
administrator account for installation and recovery. If the Mac, network or
service is unavailable, `osudo` refuses the request with no password fallback.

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

Use a trusted checkout of Oshioki and Git for Windows or GnuPG with
`gpgv.exe`. In a regular PowerShell session opened in the download folder,
replace `X.Y.Z` with the numeric version and adjust the checkout path.

```powershell
$version = 'X.Y.Z'
& C:\src\oshioki\windows\verify-msi.ps1 -Version $version
```

The verifier downloads the public keyring, checks the signature against
the pinned primary fingerprint, checks the project and version, and compares
the MSI with both the signed hash and the checksum list. Compare the
reported commit with the intended release. Do not run a verifier supplied
by an untrusted download alongside the package.

## Install

Open an administrator PowerShell session in that same folder. For a machine
running the earlier experimental service, read [Prototype migration](#prototype-migration)
first. For the new installation, substitute the verified version below.

```powershell
$version = 'X.Y.Z'
$msi = (Resolve-Path ".\oshioki-windows-x64-$version.msi").Path
$install = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /passive /norestart" -Wait -PassThru
if ($install.ExitCode -ne 0) { throw "Installer returned $($install.ExitCode)" }
Get-Service OshiokiElevation
```

The MSI installs the client, automatic LocalSystem service and setup script
in `%ProgramFiles%\Oshioki` and adds that directory to the machine PATH.
Open a new terminal to pick up PATH. An unconfigured service rejects everyone.

## Configure and pair

1. Have the [server and broker](requirements.md) operator provide an HTTPS
   origin, a TLS NATS URL, **host-role** credentials for Windows and separate
   **agent-role** credentials for the Mac. On the Mac, follow
   [the remote agent instructions](remote-sudo.md#2-pair-the-mac) to install
   the agent and load its NATS credentials. Reuse your existing Secure Enclave
   identity and its original device label when pairing with another host.
2. In administrator PowerShell, replace the account and endpoints below.
   Enter the host-role username and password at the credential prompt.

   ```powershell
   $bin = Join-Path $env:ProgramFiles 'Oshioki'
   & "$bin\setup.ps1" -AllowedUser "$env:COMPUTERNAME\alex" -Server https://sudo.example.com -Broker tls://nats.example.com:4222
   & "$bin\oshioki-elevation-service.exe" enroll
   ```

   The allowed account must resolve to an individual local or domain user
   with an account SID beginning `S-1-5-21-`. To replace the caller or
   credentials later, rerun setup with `-Reconfigure`. Setup stops the service,
   replaces the settings atomically and starts the service. Finish any
   running commands first.
3. In the Mac's graphical session, run `oshioki-agent pair - --label my-mac`.
   Paste the complete private invitation at the prompt within five minutes.
   Keep it out of command lines and logs. Use Touch ID. Check that both
   machines say Secure Enclave. Type the three groups of four characters
   **from the Mac** into Windows, preserving case. Press Enter to cancel.
   A mismatch requires a new invitation. Device kind is self-reported.
   Only pair a Mac and software you trust.
4. Wait for **Enrolled** on Windows. The server must return the exact
   activated record over HTTPS before Windows stores the pin. The Mac can
   report pairing before this check finishes. If confirmation fails, check
   the origin and existing label before retrying. Avoid replacing the Mac
   identity, which would require pairing it again on every host.
5. Run `oshioki-agent run` on the Mac with the agent credentials loaded, or
   use [Mac autostart](mac-approvals.md#start-at-login). Use only one agent.
   Check the Windows configuration from administrator PowerShell.

   ```powershell
   & "$bin\oshioki-elevation-service.exe" check
   ```

   This lists the allowed SID and active pins and tests broker connectivity.
   Complete the `osudo whoami.exe /user` test as the allowed user to verify
   the actual prompt and command.

For offline pinning, [export the public record](native-agent.md#pair-without-a-server)
on the trusted Mac and run
`& "$bin\oshioki-elevation-service.exe" pin-record .\mac.json` on Windows.
Confirm the fingerprint independently. The broker is still needed for
requests. Offline pinning does not create server ownership.

## What approval covers

- The service gets the user SID from the local pipe. It prepares the request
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

## If a request stalls

The service allows ten seconds to connect to the broker. After publication,
a missing Mac acknowledgement normally fails in three seconds. A signed
denial stops the request immediately. Dismissing the Mac panel, including
its **Deny** button, can leave a delivered request unanswered for up to 85
seconds. Press **Ctrl+C** in Windows to abandon it. Disconnecting also
terminates an active command's job. Up to four requests can await approval
independently. The Mac shows one panel at a time.

Check the service, `check` output, Mac login session and agent connection.
The administrator-only `%ProgramData%\Oshioki\service.log` contains service
events and exit codes. It omits arguments and credentials.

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
a lost Mac. See [device ownership](configuration.md#device-revocation).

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
