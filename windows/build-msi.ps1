#Requires -Version 7.2
# Build only from the locked workspace. A debug package uses separate names
# for the product, service, pipe, registry and state, and leaves PATH alone.
[CmdletBinding()]
param(
    [switch] $Development,
    [string] $ExpectedVersion,
    [string] $FixtureVersion,
    [string] $FixtureFloor,
    [switch] $FailedStart,
    [switch] $SkipBuild
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$profile = if ($Development) { 'debug' } else { 'release' }
$out = Join-Path $root "target\windows-msi\$profile"
$bin = Join-Path $root "target\$profile"
New-Item -ItemType Directory -Force -Path $out | Out-Null

function ConvertTo-VersionKey([string] $Value) {
    if ($Value -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') { throw "Invalid stable version $Value" }
    $v = [version]$Value
    if ($v.Major -gt 255 -or $v.Minor -gt 255 -or $v.Build -gt 65535) { throw "Version outside the MSI range: $Value" }
    'v{0:d3}.{1:d3}.{2:d5}' -f $v.Major, $v.Minor, $v.Build
}
function Get-Wix {
    # The x64 .NET Framework compiler is bundled in this NuGet package.
    # No machine-wide tool or installer extension is needed.
    $archive = Join-Path $root 'target\windows-msi\wixtoolset.sdk.5.0.2.zip'
    $hash = 'e0f1f6003babb38772e5791b0f41705dd324c74dced9da5f6e67d20a411867d8'
    if (!(Test-Path -LiteralPath $archive)) {
        Invoke-WebRequest 'https://api.nuget.org/v3-flatcontainer/wixtoolset.sdk/5.0.2/wixtoolset.sdk.5.0.2.nupkg' -OutFile $archive
    }
    if ((Get-FileHash -LiteralPath $archive).Hash -ne $hash) { throw 'Unexpected WiX SDK checksum' }
    $tools = Join-Path $root 'target\windows-msi\wix-5.0.2'
    $exe = Join-Path $tools 'tools\net472\x64\wix.exe'
    if (!(Test-Path $exe)) { Expand-Archive -LiteralPath $archive -DestinationPath $tools -Force }
    $exe
}

$metadata = cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Could not read workspace version' }
$version = ($metadata.packages | Where-Object name -eq 'oshioki-windows').version
if (!$version -or ($ExpectedVersion -and $version -cne $ExpectedVersion)) { throw 'Expected the workspace release version' }
$floor = (Get-Content -Raw 'packaging\oldest-direct-upgrade').Trim()
if (!$SkipBuild) {
    $flags = @()
    if (!$Development) { $flags += '--release' }
    cargo build --locked -p oshioki-windows --bins @flags
    if ($LASTEXITCODE) { throw 'Windows binary build failed' }
    cargo build --locked -p oshioki-windows-uac-cp @flags
    if ($LASTEXITCODE) { throw 'Windows Credential Provider build failed' }
}
foreach ($name in 'osudo','oshioki-elevation-service') {
    $reported = & "$bin\$name.exe" --version
    if ($LASTEXITCODE -or $reported -cne "$name $version") { throw "Wrong $name version: $reported" }
}
if (!(Test-Path -LiteralPath "$bin\oshioki_uac_cp.dll")) { throw 'Missing oshioki_uac_cp.dll' }

$defines = @()
if ($Development) {
    $product = 'OshiokiDev'
    $service = 'OshiokiElevationDev'
    $upgrade = '0891522D-CE6B-4B3F-8392-809D40FE40B8'
    $cpClsid = '{9F4D6B2A-7C31-4E8B-A102-5E9C3D8F41A9}'
    $defines += @('-d','Development=1')
    if ($FixtureVersion) { $version = $FixtureVersion }
    if ($FixtureFloor) { $floor = $FixtureFloor }
} else {
    if ($FixtureVersion -or $FixtureFloor -or $FailedStart -or $SkipBuild) { throw 'Only development packages can use fixture options or skip building' }
    $product = 'Oshioki'
    $service = 'OshiokiElevation'
    $upgrade = 'F247F01E-104E-44E8-8BA0-EBA161472AC1'
    $cpClsid = '{9F4D6B2A-7C31-4E8B-A102-5E9C3D8F41A8}'
}
$versionKey = ConvertTo-VersionKey $version
$floorKey = ConvertTo-VersionKey $floor
if ([version]$floor -gt [version]$version) { throw 'Upgrade floor exceeds the package version' }
$package = Join-Path $out "oshioki-windows-x64-$version.msi"
$settings = @{
    Product = $product
    Service = $service
    Arguments = if ($FailedStart) { 'invalid-startup-fixture' } else { 'service' }
    UpgradeCode = $upgrade
    CpClsid = $cpClsid
    Bin = $bin
    Setup = Join-Path $PSScriptRoot 'setup.ps1'
    Verify = Join-Path $PSScriptRoot 'verify-msi.ps1'
    Version = $version
    VersionKey = $versionKey
    Floor = $floor
    FloorKey = $floorKey
}
foreach ($item in $settings.GetEnumerator()) { $defines += @('-d', "$($item.Key)=$($item.Value)") }
$wix = Get-Wix
& $wix build -arch x64 -o $package -intermediateFolder "$out\obj" @defines "$PSScriptRoot\oshioki.wxs"
if ($LASTEXITCODE -or !(Test-Path $package)) { throw 'MSI creation failed' }
Write-Host "Built $package"
