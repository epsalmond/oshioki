#Requires -Version 5.1
# Download (if needed), verify signed release provenance, and install Oshioki
# on Windows 11 x64 from an administrator PowerShell 7 session.
#
# One-liner (latest release):
#   irm https://raw.githubusercontent.com/epsalmond/oshioki/main/windows/install-msi.ps1 | iex
#
# Local checkout / offline folder:
#   & C:\src\oshioki\windows\install-msi.ps1 -Version X.Y.Z
#
# Upgrades after initial installation can run the installed verifier directly:
#   & "$env:ProgramFiles\Oshioki\verify-msi.ps1" -Version X.Y.Z -Install
[CmdletBinding()]
param(
    [ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')][string]$Version,
    [string]$Directory = (Get-Location).Path,
    [ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ExpectedVerifierSha256,
    [string]$GpgvPath
)
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an administrator PowerShell 7 session.'
}

$repo = 'epsalmond/oshioki'
$headers = @{ 'User-Agent' = 'oshioki-installer' }

if (!$Version) {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers
    $tag = [string]$release.tag_name
    if ($tag -cnotmatch '\Av([0-9]+\.[0-9]+\.[0-9]+)\z') {
        throw "Unexpected latest release tag: $tag"
    }
    $Version = $Matches[1]
}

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

    $verifier = Join-Path $stage 'verify-msi.ps1'
    $localVerifier = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'verify-msi.ps1' } else { $null }
    if ($localVerifier -and (Test-Path -LiteralPath $localVerifier -PathType Leaf)) {
        $src = Get-Item -LiteralPath $localVerifier -Force -ErrorAction Stop
        if ($src.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing reparse point: $($src.FullName)"
        }
        Copy-Item -LiteralPath $src.FullName -Destination $verifier
    } else {
        $verifierUrl = "https://raw.githubusercontent.com/$repo/v$Version/windows/verify-msi.ps1"
        Invoke-WebRequest -UseBasicParsing -Uri $verifierUrl -Headers $headers -OutFile $verifier
    }

    if ($ExpectedVerifierSha256) {
        $actual = (Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash
        if ($actual -cne $ExpectedVerifierSha256.ToUpperInvariant()) {
            throw "verify-msi.ps1 hash mismatch: got $actual"
        }
    }

    $msiName = "oshioki-windows-x64-$Version.msi"
    $needed = @($msiName, 'SHA256SUMS', 'RELEASE-PROVENANCE.json.asc')
    $haveLocal = $Directory -and ($needed | ForEach-Object {
        Test-Path -LiteralPath (Join-Path $Directory $_) -PathType Leaf
    }) -notcontains $false

    if ($haveLocal) {
        $releaseDir = $Directory
    } else {
        $releaseDir = Join-Path $stage 'release'
        New-Item -ItemType Directory -Path $releaseDir -ErrorAction Stop | Out-Null
        foreach ($file in $needed) {
            $url = "https://github.com/$repo/releases/download/v$Version/$file"
            Invoke-WebRequest -UseBasicParsing -Uri $url -Headers $headers -OutFile (Join-Path $releaseDir $file)
        }
    }

    $verifyArgs = @{
        Version   = $Version
        Directory = $releaseDir
        Install   = $true
    }
    if ($GpgvPath) {
        $verifyArgs.GpgvPath = $GpgvPath
    }
    & $verifier @verifyArgs
    if ($LASTEXITCODE) {
        throw "Verification or install failed ($LASTEXITCODE)"
    }
} finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
