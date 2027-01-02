#Requires -Version 5.1
# Download (if needed), verify signed release provenance, and install Oshioki
# on Windows 11 x64 from an administrator PowerShell 7 session.
#
# One-liner (latest release):
#   irm https://raw.githubusercontent.com/epsalmond/oshioki/main/windows/install-msi.ps1 | iex
#
# Pinned version (or local download folder):
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/epsalmond/oshioki/main/windows/install-msi.ps1))) -Version X.Y.Z
#
# Upgrades after initial installation can run the installed verifier directly:
#   & "$env:ProgramFiles\Oshioki\verify-msi.ps1" -Version X.Y.Z -Install
& {
    [CmdletBinding()]
    param(
        [string]$Version,
        [string]$Directory,
        [string]$ExpectedVerifierSha256,
        [string]$GpgvPath
    )
    $ErrorActionPreference = 'Stop'

    $systemSid = 'S-1-5-18'
    $adminsSid = 'S-1-5-32-544'
    $trustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $trustedAdminSids = @($systemSid, $adminsSid, $trustedInstallerSid)
    $writeRightsMask = 0x500D0156

    if ($Version -and $Version -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+\z') {
        throw "Invalid -Version '$Version' (expected X.Y.Z)."
    }
    if ($ExpectedVerifierSha256 -and $ExpectedVerifierSha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z') {
        throw 'Invalid -ExpectedVerifierSha256 (expected 64 hex characters).'
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this installer from an administrator PowerShell 7 session.'
    }

    function Test-AdminOwned([string]$Path) {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin $trustedAdminSids) { return $false }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            if ($rule.IdentityReference.Value -in $trustedAdminSids) { continue }
            if ($rule.FileSystemRights.value__ -band $writeRightsMask) { return $false }
        }
        $true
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

    $msiName = "oshioki-windows-x64-$Version.msi"
    $needed = @($msiName, 'SHA256SUMS', 'RELEASE-PROVENANCE.json.asc')
    $resolvedLocalDir = $null
    if ($Directory) {
        $resolvedLocalDir = (Resolve-Path -LiteralPath $Directory -ErrorAction Stop).Path
        foreach ($file in $needed) {
            $candidate = Join-Path $resolvedLocalDir $file
            if (!(Test-Path -LiteralPath $candidate -PathType Leaf)) {
                throw "Missing required release file in ${resolvedLocalDir}: $file"
            }
        }
    }

    $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    if (!$programData) { throw 'Could not resolve CommonApplicationData path.' }
    $stage = Join-Path $programData ("OshiokiFirstInstall-" + [guid]::NewGuid().ToString('N'))

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetOwner([System.Security.Principal.SecurityIdentifier]$adminsSid)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        ([System.Security.Principal.SecurityIdentifier]$systemSid), $full, $inherit, $none, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        ([System.Security.Principal.SecurityIdentifier]$adminsSid), $full, $inherit, $none, $allow)))

    $aclExtType = 'System.IO.FileSystemAclExtensions' -as [Type]
    if ($aclExtType -and
        $aclExtType.GetMethod('CreateDirectory', [Type[]]@([System.Security.AccessControl.DirectorySecurity], [string]))) {
        $aclExtType::CreateDirectory($acl, $stage) | Out-Null
    } else {
        New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
        Set-Acl -LiteralPath $stage -AclObject $acl
    }

    try {
        if (!(Test-AdminOwned $stage)) {
            throw "Staging directory failed trust verification: $stage"
        }
        if (@(Get-ChildItem -LiteralPath $stage -Force).Count -ne 0) {
            throw "Staging directory is unexpectedly non-empty: $stage"
        }

        $verifier = Join-Path $stage 'verify-msi.ps1'
        if (Test-Path -LiteralPath $verifier) { throw "Unexpected existing file: $verifier" }

        $localVerifier = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'verify-msi.ps1' } else { $null }
        if ($localVerifier -and (Test-Path -LiteralPath $localVerifier -PathType Leaf) -and (Test-AdminOwned $localVerifier)) {
            Copy-Item -LiteralPath $localVerifier -Destination $verifier
        } else {
            # Use main's verifier so older tags lacking -Install can still be verified and installed.
            $verifierUrl = "https://raw.githubusercontent.com/$repo/main/windows/verify-msi.ps1"
            Invoke-WebRequest -UseBasicParsing -Uri $verifierUrl -Headers $headers -OutFile $verifier
        }

        if (!(Test-AdminOwned $verifier)) {
            throw "Staged verifier failed ownership/ACL verification: $verifier"
        }
        if ($ExpectedVerifierSha256) {
            $actual = (Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash
            if ($actual -cne $ExpectedVerifierSha256.ToUpperInvariant()) {
                throw "verify-msi.ps1 hash mismatch: got $actual"
            }
        }

        if ($resolvedLocalDir) {
            $releaseDir = $resolvedLocalDir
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
} @args
