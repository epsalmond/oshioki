#Requires -Version 7.2
#Requires -RunAsAdministrator
# Exercise the real Windows Installer transaction, service and approval path.
# Use only the debug product and loopback broker, even on a release runner.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
. "$PSScriptRoot\test-broker.ps1"
$out = Join-Path $root 'target\windows-msi\debug'
$bin = Join-Path $env:ProgramFiles 'OshiokiDev'
$state = Join-Path $env:ProgramData 'OshiokiDev'
$key = 'HKLM:\SOFTWARE\OshiokiDev'
$cpKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{9F4D6B2A-7C31-4E8B-A102-5E9C3D8F41A9}'
$clsidKey = 'HKLM:\SOFTWARE\Classes\CLSID\{9F4D6B2A-7C31-4E8B-A102-5E9C3D8F41A9}'
$uninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
$service = 'OshiokiElevationDev'
$meta = cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
$version = ($meta.packages | Where-Object name -eq 'oshioki-windows').version
$floor = (Get-Content -Raw 'packaging\oldest-direct-upgrade').Trim()
$broken = '254.0.0'
$future = '255.0.0'
$ancient = '0.0.1'
if (!$version -or [version]$version -le [version]$floor -or [version]$version -ge [version]$broken) {
    throw 'Choose distinct supported MSI fixture versions'
}
function Get-DevProduct {
    Get-ItemProperty $uninstall | Where-Object DisplayName -ceq 'OshiokiDev'
}
function Get-StateHashes {
    foreach ($name in 'config.env','devices.json','owner.json','fixture.bin') {
        (Get-FileHash -LiteralPath (Join-Path $state $name)).Hash
    }
}
function Assert-ServiceRecovery {
    $deadline = (Get-Date).AddSeconds(5)
    while ($true) {
        $failure = (& "$env:SystemRoot\System32\sc.exe" qfailure $service | Out-String)
        $failureCode = $LASTEXITCODE
        $flag = (& "$env:SystemRoot\System32\sc.exe" qfailureflag $service | Out-String)
        $flagCode = $LASTEXITCODE
        if ($failureCode -eq 0 -and $flagCode -eq 0 -and
            $failure -match 'RESET_PERIOD.*:\s*86400' -and
            $failure -match 'RESTART -- Delay = 5000 milliseconds' -and
            $failure -match 'RESTART -- Delay = 10000 milliseconds' -and
            $failure -match 'RESTART -- Delay = 30000 milliseconds' -and
            $flag -match 'FAILURE_ACTIONS_ON_NONCRASH_FAILURES\s*:\s*TRUE') {
            return
        }
        if ((Get-Date) -ge $deadline) {
            throw "Unexpected service recovery configuration:`n$failure`n$flag"
        }
        Start-Sleep -Milliseconds 100
    }
}
function Assert-Installation([string]$Version) {
    $product = @(Get-DevProduct)
    if (!$Version) {
        if ($product.Count -or (Get-Service $service -ErrorAction SilentlyContinue) -or (Test-Path $bin) -or
            (Test-Path $cpKey) -or (Test-Path $clsidKey)) {
            throw 'Uninstall left an installed product, service, executable or Credential Provider registration'
        }
    } else {
        if ($product.Count -ne 1 -or $product[0].DisplayVersion -cne $Version -or
            (Get-Service $service).Status -ne 'Running' -or
            !(Test-Path -LiteralPath (Join-Path $bin 'verify-msi.ps1')) -or
            !(Test-Path -LiteralPath (Join-Path $bin 'oshioki_uac_cp.dll')) -or
            !(Test-Path $cpKey) -or !(Test-Path $clsidKey)) { throw "Expected running $Version with Credential Provider" }
        $v = [version]$Version
        $expected = 'v{0:d3}.{1:d3}.{2:d5}' -f $v.Major,$v.Minor,$v.Build
        if ((Get-ItemProperty $key).Version -cne $expected) { throw 'Wrong persisted version marker' }
        Assert-ServiceRecovery
    }
    if ($hashes -and (Compare-Object $hashes (Get-StateHashes))) { throw 'Enrollment or settings changed' }
}
function Invoke-Installer([string]$Step, [string]$Version, [string]$ExpectedFailure, [string]$Extra) {
    Write-Host "MSI $Step $Version"
    $log = Join-Path $out "$Step.log"
    $operation = if ($Version) { "/i `"$out\oshioki-windows-x64-$Version.msi`"" } else { "/x $((Get-DevProduct).PSChildName)" }
    $proc = Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "$operation $Extra /qn /norestart /l*v `"$log`"" -PassThru -Wait
    if ($ExpectedFailure) {
        if ($proc.ExitCode -ne 1603 -or !(Select-String -Path $log -Pattern $ExpectedFailure -Quiet)) {
            throw "Expected refusal '$ExpectedFailure', got $($proc.ExitCode). See $log"
        }
    } elseif ($proc.ExitCode) {
        throw "Installer returned $($proc.ExitCode). See $log"
    }
}
function Test-Approval {
    cargo test --locked -p oshioki-windows --test installed installed_service -- --ignored --exact --nocapture
    if ($LASTEXITCODE) { throw 'Installed approval test failed' }
    & "$bin\oshioki-elevation-service.exe" check
    if ($LASTEXITCODE) { throw 'Installed device check failed' }
}

if ((Get-DevProduct) -or (Get-Service $service -ErrorAction SilentlyContinue) -or
    (Test-Path $bin) -or (Test-Path $state) -or
    (Get-ItemProperty $key -ErrorAction SilentlyContinue | Where-Object { $_.Version -or $_.Floor })) {
    throw 'Run on a machine without an existing development MSI or development settings'
}
$build = Join-Path $PSScriptRoot 'build-msi.ps1'
& $build -Development
& $build -Development -SkipBuild -FixtureVersion $floor
& $build -Development -SkipBuild -FixtureVersion $future -FixtureFloor $future
& $build -Development -SkipBuild -FixtureVersion $ancient -FixtureFloor $ancient
& $build -Development -SkipBuild -FixtureVersion $broken -FailedStart

$fixture = Start-TestBroker
$hashes = $null
$ownsState = $false
try {
    Invoke-Installer unmanaged $floor 'Remove the unmanaged' 'UNMANAGEDSERVICE=1'
    Assert-Installation
    Invoke-Installer install $floor
    Assert-Installation $floor
    $ownsState = $true
    & "$bin\osudo.exe" whoami
    if ($LASTEXITCODE -ne 1) { throw 'Unconfigured service should refuse every caller' }
    & "$bin\setup.ps1" -AllowedUser ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -Server https://example.invalid -Broker $fixture.Url -Credential $fixture.Credential
    Test-Approval
    $hashes = Get-StateHashes
    Invoke-Installer no-rollback $version 'Enable Windows Installer rollback' 'DISABLEROLLBACK=1'
    Assert-Installation $floor
    Invoke-Installer upgrade $version
    Assert-Installation $version
    Test-Approval
    Invoke-Installer jump $future 'Unsupported Oshioki version change'
    Invoke-Installer too-old $ancient 'Unsupported Oshioki version change'
    Assert-Installation $version
    $before = (Get-DevProduct).PSChildName
    Invoke-Installer failed-start $broken 'Error 1920'
    Assert-Installation $version
    if ((Get-DevProduct).PSChildName -ne $before) { throw 'Rollback failed to restore the original product code' }
    Test-Approval
    Invoke-Installer downgrade $floor
    Assert-Installation $floor
    Test-Approval
    Invoke-Installer uninstall
    Assert-Installation
    Invoke-Installer jump-after-removal $future 'Unsupported Oshioki version change'
    Assert-Installation
    Invoke-Installer reinstall $version
    Assert-Installation $version
    Test-Approval
    cargo test --locked -p oshioki-windows --test installed unavailable_mac -- --ignored --exact --nocapture
    if ($LASTEXITCODE) { throw 'Unavailable Mac test failed' }
    cargo test --locked -p oshioki-windows --test installed unconfirmed_revocation -- --ignored --exact --nocapture
    if ($LASTEXITCODE) { throw 'Revocation failed' }
    $hashes = Get-StateHashes
    Invoke-Installer remove
    Assert-Installation
    Write-Host 'MSI upgrade, failed replacement, rollback, refusal, uninstall and reinstall passed'
} finally {
    if (!$fixture.Process.HasExited) { $fixture.Process.Kill() }
    if (Get-DevProduct) { Invoke-Installer cleanup }
    # Only the development state created by this test. Never recurse.
    if ($ownsState -and (Test-Path -LiteralPath $state)) {
        if ((Get-Item -LiteralPath $state).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected state link' }
        foreach ($name in 'fixture.bin','fixture.json','devices.json','owner.json','config.env','service.log','.lifecycle.lock') {
            $path = Join-Path $state $name
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
        }
        [IO.Directory]::Delete($state, $false)
    }
    if ($ownsState -and (Test-Path $key)) { Remove-ItemProperty $key -Name Version,Floor -ErrorAction SilentlyContinue }
}
