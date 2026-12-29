#Requires -Version 5.1
# Verify a signed Oshioki Windows release MSI before installation.
# Pass -Install in an administrator PowerShell session to stage, verify and
# install the MSI without a gap between verification and installation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')][string]$Version,
    [string]$Directory = (Get-Location).Path,
    [string]$ExpectedSource,
    [switch]$Install,
    [string]$GpgvPath
)
$ErrorActionPreference = 'Stop'
$signer = 'AA93668ABF0040387C7EB51C1632F50E2226409D'
$systemSid = 'S-1-5-18'
$adminsSid = 'S-1-5-32-544'
$trustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$trustedAdminSids = @($systemSid, $adminsSid, $trustedInstallerSid)
# Write, delete, ACL-change and generic write/all bits.
$writeRightsMask = 0x500D0156
# Delete, child-delete, ACL-change and generic write/all bits on CommonApplicationData itself
# (stock Windows grants BUILTIN\Users CreateFiles/CreateDirectories on C:\ProgramData only).
$parentControlRightsMask = 0x500D0040

function Get-NormalizedPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $root.Length) { return $full.TrimEnd('\', '/') }
    $full
}

function Assert-NotReparsePoint {
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$DirectoryOnly,
        [switch]$FileOnly
    )
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($DirectoryOnly -and !$item.PSIsContainer) { throw "Expected a directory: $Path" }
    if ($FileOnly -and $item.PSIsContainer) { throw "Expected a regular file: $Path" }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point: $Path"
    }
}

function Assert-TrustedAdminPath([string]$Path) {
    $full = Get-NormalizedPath $Path
    Assert-NotReparsePoint -Path $full -FileOnly
    $root = [IO.Path]::GetPathRoot($full)
    $targets = New-Object System.Collections.Generic.List[string]
    $targets.Add($full)
    $cursor = Split-Path -Path $full -Parent
    while ($cursor -and $cursor.Length -gt $root.Length) {
        Assert-NotReparsePoint -Path $cursor -DirectoryOnly
        $targets.Add($cursor)
        $parent = Split-Path -Path $cursor -Parent
        if (!$parent -or $parent -eq $cursor) { break }
        $cursor = $parent
    }
    foreach ($target in $targets) {
        $acl = Get-Acl -LiteralPath $target
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin $trustedAdminSids) {
            throw "Untrusted owner ($owner) on $target"
        }
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            $sid = $rule.IdentityReference.Value
            if ($sid -in $trustedAdminSids) { continue }
            if ($rule.FileSystemRights.value__ -band $writeRightsMask) {
                throw "Non-administrator write permission ($sid) on $target"
            }
        }
    }
}

function Assert-TrustedAdminDirectory([string]$Path) {
    $full = Get-NormalizedPath $Path
    Assert-NotReparsePoint -Path $full -DirectoryOnly
    $acl = Get-Acl -LiteralPath $full
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $trustedAdminSids) {
        throw "Untrusted owner ($owner) on $full"
    }
    if (!$acl.AreAccessRulesProtected) {
        throw "Staging directory ACL must disable inheritance: $full"
    }
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        $sid = $rule.IdentityReference.Value
        if ($sid -in $trustedAdminSids) { continue }
        if ($rule.FileSystemRights.value__ -band $writeRightsMask) {
            throw "Non-administrator write permission ($sid) on $full"
        }
    }
}

function Resolve-Gpgv([bool]$RequireTrusted) {
    if ($GpgvPath) {
        $resolved = (Resolve-Path -LiteralPath $GpgvPath -ErrorAction Stop).Path
        if ($RequireTrusted) { Assert-TrustedAdminPath $resolved }
        else { Assert-NotReparsePoint -Path $resolved -FileOnly }
        return $resolved
    }
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    $programFilesX86 = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
    $candidates = @()
    if ($programFiles) {
        $candidates += (Join-Path $programFiles 'Git\usr\bin\gpgv.exe')
        $candidates += (Join-Path $programFiles 'GnuPG\bin\gpgv.exe')
    }
    if ($programFilesX86) {
        $candidates += (Join-Path $programFilesX86 'GnuPG\bin\gpgv.exe')
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            if ($RequireTrusted) { Assert-TrustedAdminPath $candidate }
            else { Assert-NotReparsePoint -Path $candidate -FileOnly }
            return $candidate
        }
    }
    if ($RequireTrusted) {
        throw 'Could not find gpgv.exe in Program Files (Git for Windows or GnuPG). Install one there or pass an administrator-owned -GpgvPath.'
    }
    $cmd = (Get-Command gpgv.exe -CommandType Application -ErrorAction Stop).Source
    Assert-NotReparsePoint -Path $cmd -FileOnly
    $cmd
}

function New-RandomToken {
    $bytes = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function New-ProtectedDirectorySecurity([bool]$AdminOnly) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$systemSid, $full, $inherit, $prop, $allow)))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$adminsSid, $full, $inherit, $prop, $allow)))
    if ($AdminOnly) {
        $acl.SetOwner([Security.Principal.SecurityIdentifier]$adminsSid)
    } else {
        $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        if ($currentSid.Value -notin $systemSid, $adminsSid) {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($currentSid, $full, $inherit, $prop, $allow)))
        }
    }
    $acl
}

function Ensure-TrustedStagingRoot {
    $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    if (!$programData) { throw 'Could not resolve CommonApplicationData path' }
    $programData = Get-NormalizedPath $programData
    $root = [IO.Path]::GetPathRoot($programData)
    $cursor = $programData
    while ($cursor -and $cursor.Length -gt $root.Length) {
        Assert-NotReparsePoint -Path $cursor -DirectoryOnly
        $parent = Split-Path -Path $cursor -Parent
        if (!$parent -or $parent -eq $cursor) { break }
        $cursor = $parent
    }
    $parentAcl = Get-Acl -LiteralPath $programData
    $parentOwner = $parentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($parentOwner -notin $trustedAdminSids) {
        throw "Untrusted owner ($parentOwner) on $programData"
    }
    foreach ($rule in $parentAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        $sid = $rule.IdentityReference.Value
        if ($sid -in $trustedAdminSids) { continue }
        if ($rule.FileSystemRights.value__ -band $parentControlRightsMask) {
            throw "Non-administrator control permission ($sid) on $programData"
        }
    }

    $stagingRoot = Join-Path $programData 'OshiokiStaging'
    $existing = Get-Item -LiteralPath $stagingRoot -Force -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        New-Item -ItemType Directory -Path $stagingRoot -ErrorAction Stop | Out-Null
        try {
            Assert-NotReparsePoint -Path $stagingRoot -DirectoryOnly
            $acl = New-ProtectedDirectorySecurity -AdminOnly $true
            Set-Acl -LiteralPath $stagingRoot -AclObject $acl
            Assert-TrustedAdminDirectory $stagingRoot
        } catch {
            if (Test-Path -LiteralPath $stagingRoot) {
                try { [IO.Directory]::Delete($stagingRoot, $false) } catch { }
            }
            throw
        }
    } else {
        try {
            Assert-TrustedAdminDirectory $stagingRoot
        } catch {
            throw "Staging directory $stagingRoot failed trust verification ($($_.Exception.Message)). As an administrator, inspect and remove $stagingRoot if a non-administrator created it, then retry."
        }
    }
    $stagingRoot
}

function New-ProtectedWorkDir([bool]$AdminOnly) {
    if ($AdminOnly) {
        $base = Ensure-TrustedStagingRoot
    } else {
        $base = Get-NormalizedPath ([IO.Path]::GetTempPath())
        Assert-NotReparsePoint -Path $base -DirectoryOnly
    }
    $dir = Join-Path $base ("oshioki-verify-" + (New-RandomToken))
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
    try {
        Assert-NotReparsePoint -Path $dir -DirectoryOnly
        $acl = New-ProtectedDirectorySecurity -AdminOnly $AdminOnly
        Set-Acl -LiteralPath $dir -AclObject $acl
        Assert-NotReparsePoint -Path $dir -DirectoryOnly
    } catch {
        if (Test-Path -LiteralPath $dir) {
            try { [IO.Directory]::Delete($dir, $false) } catch { }
        }
        throw
    }
    $dir
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if ($Install -and !$isAdmin) {
    throw 'The -Install switch requires an elevated Administrator PowerShell session'
}
$directory = (Resolve-Path -LiteralPath $Directory -ErrorAction Stop).Path
$gpgv = Resolve-Gpgv -RequireTrusted ([bool]$Install)

$name = "oshioki-windows-x64-$Version.msi"
$srcMsi = Join-Path $directory $name
$srcSums = Join-Path $directory 'SHA256SUMS'
$srcAsc = Join-Path $directory 'RELEASE-PROVENANCE.json.asc'
Assert-NotReparsePoint -Path $srcMsi -FileOnly
Assert-NotReparsePoint -Path $srcSums -FileOnly
Assert-NotReparsePoint -Path $srcAsc -FileOnly
if ($ExpectedSource) {
    $ExpectedSource = (Resolve-Path -LiteralPath $ExpectedSource -ErrorAction Stop).Path
    Assert-NotReparsePoint -Path $ExpectedSource -FileOnly
}

$work = New-ProtectedWorkDir -AdminOnly ([bool]$Install)
$ring = Join-Path $work 'keyring.gpg'
$plain = Join-Path $work 'provenance.json'
$stagedAsc = Join-Path $work 'RELEASE-PROVENANCE.json.asc'
$stagedSums = Join-Path $work 'SHA256SUMS'
$stagedMsi = Join-Path $work $name
$installExit = 0
try {
    Copy-Item -LiteralPath $srcAsc -Destination $stagedAsc
    Copy-Item -LiteralPath $srcSums -Destination $stagedSums
    Copy-Item -LiteralPath $srcMsi -Destination $stagedMsi
    Assert-NotReparsePoint -Path $stagedAsc -FileOnly
    Assert-NotReparsePoint -Path $stagedSums -FileOnly
    Assert-NotReparsePoint -Path $stagedMsi -FileOnly

    Invoke-WebRequest -UseBasicParsing 'https://epsalmond.github.io/oshioki/oshioki-archive-keyring.gpg' -OutFile $ring
    # Git for Windows uses MSYS paths. A drive letter in a keyring path
    # would be interpreted as a URL scheme by that build of gpgv.
    Push-Location -LiteralPath $work
    try {
        $status = & $gpgv --homedir . --keyring keyring.gpg --status-fd 1 --output provenance.json RELEASE-PROVENANCE.json.asc
    } finally { Pop-Location }
    if ($LASTEXITCODE) { throw 'Release signature verification failed' }
    $valid = @($status | Where-Object { $_ -cmatch '^\[GNUPG:\] VALIDSIG ' })
    if ($valid.Count -ne 1 -or ($valid[0] -split ' ')[-1] -cne $signer) { throw 'Unexpected release signer' }
    $manifest = Get-Content -LiteralPath $plain -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($manifest.schema_version -ne 1 -or $manifest.repository -cne 'epsalmond/oshioki' -or
        $manifest.tag -cne "v$Version" -or $manifest.version -cne $Version) { throw 'Wrong project or version' }
    if ($ExpectedSource) {
        $source = Get-Content -LiteralPath $ExpectedSource -Raw | ConvertFrom-Json
        if (!$source.source_commit -or !$source.tag_object -or $manifest.source_commit -cne $source.source_commit -or
            $manifest.tag_object -cne $source.tag_object) { throw 'Wrong signed source' }
    }
    if (!$manifest.sha256.$name -or (Get-FileHash -LiteralPath $stagedSums).Hash -ne $manifest.sha256.SHA256SUMS -or
        (Get-FileHash -LiteralPath $stagedMsi).Hash -ne $manifest.sha256.$name) { throw 'Release hash mismatch or no Windows package' }
    $entries = @(Get-Content -LiteralPath $stagedSums | Where-Object { $_.EndsWith("  $name") })
    if ($entries.Count -ne 1 -or $entries[0] -ne "$($manifest.sha256.$name)  $name") { throw 'Incorrect or duplicate MSI checksum' }
    Write-Host "Verified $name from $($manifest.source_commit)"

    if ($Install) {
        $windowsDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
        $systemDir = [Environment]::SystemDirectory
        if (!$windowsDir -or !$systemDir) {
            throw 'Could not resolve Windows system directory'
        }
        $windowsDir = Get-NormalizedPath $windowsDir
        $systemDir = Get-NormalizedPath $systemDir
        if (!$systemDir.StartsWith("$windowsDir\", [StringComparison]::OrdinalIgnoreCase)) {
            throw "Unexpected system directory outside Windows directory: $systemDir"
        }
        $msiexec = Join-Path $systemDir 'msiexec.exe'
        Assert-TrustedAdminPath $msiexec
        $proc = Start-Process -FilePath $msiexec -ArgumentList "/i `"$stagedMsi`" /passive /norestart" -Wait -PassThru
        $installExit = $proc.ExitCode
    }
} finally {
    foreach ($path in $ring, $plain, $stagedAsc, $stagedSums, $stagedMsi) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $work) {
        try {
            [IO.Directory]::Delete($work, $false)
        } catch {
            Write-Warning "Could not remove staging directory ${work}: $_"
        }
    }
}
if ($Install) {
    if ($installExit -eq 3010) {
        Write-Host 'Installation succeeded (exit code 3010: restart required to complete file updates).'
    } elseif ($installExit -ne 0) {
        [Console]::Error.WriteLine("Windows Installer returned $installExit")
        exit $installExit
    }
}
