#Requires -Version 7.2
#Requires -RunAsAdministrator
# Administrative extraction is safe alongside an existing installation.
# Service and PATH tests belong on a fresh, disposable hosted runner.
[CmdletBinding()]
param(
    [switch]$HostedRunner,
    [string]$MsiPath,
    [switch]$SkipPayloadMatch
)
$ErrorActionPreference = 'Stop'
$msi = if ($MsiPath) { (Resolve-Path -LiteralPath $MsiPath).Path } else { $null }
Set-Location (Split-Path $PSScriptRoot -Parent)
$metadata = cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Could not read version' }
$version = ($metadata.packages | Where-Object name -eq 'oshioki-windows').version
$out = Join-Path $PWD 'target\windows-msi\release'
New-Item -ItemType Directory -Path $out -Force | Out-Null
if (!$msi) { $msi = Join-Path $out "oshioki-windows-x64-$version.msi" }
if (!(Test-Path -LiteralPath $msi -PathType Leaf)) { throw "Missing release MSI at $msi" }
$extract = Join-Path $out ([guid]::NewGuid().ToString('N'))
function Invoke-Msi([string]$Action, [string]$Path, [string]$Extra = '') {
    $log = Join-Path $out "$([guid]::NewGuid()).log"
    $proc = Start-Process "$env:SystemRoot\System32\msiexec.exe" -Wait -PassThru -ArgumentList "/$Action `"$Path`" $Extra /qn /norestart /l*v `"$log`""
    if ($proc.ExitCode) { throw "MSI $Action failed ($($proc.ExitCode)). See $log" }
}
if (!$SkipPayloadMatch) {
    Invoke-Msi a $msi "TARGETDIR=`"$extract`""
    foreach ($name in 'osudo.exe','oshioki-elevation-service.exe','oshioki_uac_cp.dll','setup.ps1','verify-msi.ps1') {
        $file = @(Get-ChildItem -LiteralPath $extract -File -Recurse -Filter $name)
        $expected = if ($name -in 'setup.ps1','verify-msi.ps1') { "windows\$name" } else { "target\release\$name" }
        if ($file.Count -ne 1 -or (Get-FileHash -LiteralPath $file[0].FullName).Hash -ne
            (Get-FileHash -LiteralPath $expected).Hash) { throw "Wrong MSI contents for $name" }
    }
    Write-Host "Verified release MSI payload at $msi"
    # Verify windows/install-msi.ps1 parses and runs cleanly under real Invoke-Expression
    # (catching PowerShell #8778 ValidatePattern and ErrorActionPreference leaks), and
    # refuses missing files when -Directory is passed explicitly.
    $installSrc = Get-Content -LiteralPath 'windows\install-msi.ps1' -Raw
    $installSb = [scriptblock]::Create($installSrc)
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $iexSentinel = 'OSHIOKI-IEX-TEST-SENTINEL'
        function Invoke-RestMethod { throw $iexSentinel }
        try {
            $iexErr = $null
            try { Invoke-Expression $installSrc } catch { $iexErr = $_.Exception.Message }
            if ($iexErr -cne $iexSentinel) { throw "install-msi.ps1 Invoke-Expression check failed: $iexErr" }
            if ($ErrorActionPreference -ne 'Continue') { throw 'install-msi.ps1 leaked ErrorActionPreference under Invoke-Expression' }
        } finally {
            Remove-Item -Path Function:\Invoke-RestMethod -ErrorAction SilentlyContinue
        }
        $badErr = $null
        try { & $installSb -Version 'not-a-version' } catch { $badErr = $_.Exception.Message }
        if ($badErr -notlike 'Invalid -Version*') { throw "install-msi.ps1 bad -Version check failed: $badErr" }
        $emptyDir = Join-Path $out ("empty-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $emptyDir -Force | Out-Null
        try {
            $dirErr = $null
            try { & $installSb -Version '0.10.2' -Directory $emptyDir } catch { $dirErr = $_.Exception.Message }
            if ($dirErr -notlike '*Missing required release file*') {
                throw "install-msi.ps1 explicit -Directory check failed: $dirErr"
            }
        } finally {
            Remove-Item -LiteralPath $emptyDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
    Write-Host 'Verified windows/install-msi.ps1 Invoke-Expression execution and argument guards'
}
if (!$HostedRunner) { return }
$bin = Join-Path $env:ProgramFiles 'Oshioki'
$state = Join-Path $env:ProgramData 'Oshioki'
function Test-OshiokiPath {
    [bool]([Environment]::GetEnvironmentVariable('Path', 'Machine').Split(';') |
        Where-Object { $_.TrimEnd('\') -eq $bin })
}
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or (Get-Service OshiokiElevation -ErrorAction SilentlyContinue) -or
    (Test-Path $bin) -or (Test-Path $state) -or (Test-Path HKLM:\SOFTWARE\Oshioki) -or (Test-OshiokiPath)) {
    throw 'Release install tests require a clean GitHub-hosted runner'
}
function Install-Release([string]$Path, [string]$Expected) {
    Invoke-Msi i $Path
    if ((Get-Service OshiokiElevation).Status -ne 'Running' -or !(Test-OshiokiPath)) { throw 'Service or PATH missing' }
    if ((& "$bin\osudo.exe" --version) -cne "osudo $Expected") { throw "Expected $Expected" }
}
# Select previous packages by published version, starting with the first tag
# whose source includes the MSI. A later missing asset is a release failure.
$tags = python -X utf8 scripts/select-compat-previous-release --window
if ($LASTEXITCODE -or !$tags) { throw 'Could not enumerate previous releases' }
$previous = @()
foreach ($tag in $tags) {
    $hasMsi = git ls-tree --name-only $tag -- windows/oshioki.wxs
    if ($LASTEXITCODE) { throw "Cannot inspect $tag" }
    if (!$hasMsi) { Write-Host "$tag predates Windows packages"; continue }
    $dir = Join-Path $out $tag
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $identity = Join-Path $dir 'identity.json'
    python -X utf8 scripts/verify-release-tag $tag > $identity
    if ($LASTEXITCODE) { throw "Invalid release tag $tag" }
    $old = $tag.Substring(1)
    $name = "oshioki-windows-x64-$old.msi"
    gh release download $tag --repo epsalmond/oshioki --dir $dir --clobber -p $name -p SHA256SUMS -p RELEASE-PROVENANCE.json.asc
    if ($LASTEXITCODE) { throw "Cannot download $tag" }
    & "$PSScriptRoot\verify-msi.ps1" -Version $old -Directory $dir -ExpectedSource $identity
    $previous += @{ Path = Join-Path $dir $name; Expected = $old }
}
Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
Install-Release $msi $version
foreach ($package in $previous) {
    Install-Release @package
    Install-Release $msi $version
}
Invoke-Msi x $msi
if ((Get-Service OshiokiElevation -ErrorAction SilentlyContinue) -or (Test-Path $bin) -or (Test-OshiokiPath)) {
    throw 'Release uninstall left a service, program or PATH entry'
}
