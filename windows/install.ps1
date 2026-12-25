<#
Installs, inspects, or removes the Oshioki elevation service. Run elevated.

  install.ps1 install -Source DIR -AllowedUser NAME
  install.ps1 status
  install.ps1 uninstall

DIR holds osudo.exe, oshioki-elevation-service.exe, config.env (NATS_URL,
NATS_USER, NATS_PASS) and devices.json (the pinned Mac). This script never
changes who is an administrator.
#>
param(
  [Parameter(Mandatory = $true, Position = 0)][ValidateSet('install', 'status', 'uninstall')][string]$Action,
  [string]$Source,
  [string]$AllowedUser
)
$ErrorActionPreference = 'Stop'
$service = 'OshiokiElevation'
$programs = Join-Path $env:ProgramFiles 'Oshioki'
$state = Join-Path $env:ProgramData 'Oshioki'
$daemon = Join-Path $programs 'oshioki-elevation-service.exe'
$binaries = 'osudo.exe', 'oshioki-elevation-service.exe'

function Invoke-Native([string]$File, [string[]]$Arguments) {
  $output = & $File @Arguments 2>&1
  if ($LASTEXITCODE -ne 0) { throw "$File failed ($LASTEXITCODE): $output" }
}
# Prints everything the check says: under 'Stop', PowerShell would throw at the
# first line of an error and hide its cause.
function Test-Configuration([int]$Attempts) {
  $ErrorActionPreference = 'Continue'
  for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
    & $daemon check 2>&1 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -eq 0) { return $true }
    if ($attempt -lt $Attempts) { Write-Host 'Retrying in 5 seconds.'; Start-Sleep 5 }
  }
  return $false
}
function Set-MachinePath([bool]$Present) {
  $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
  try {
    # Unexpanded, so entries such as %SystemRoot% survive the rewrite.
    $current = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $entries = @($current -split ';' | Where-Object { $_ -and $_ -ne $programs })
    if ($Present) { $entries += $programs }
    $updated = $entries -join ';'
    if ($updated -ne $current) { $key.SetValue('Path', $updated, $key.GetValueKind('Path')) }
  } finally { $key.Close() }
}
function Stop-Elevation {
  $existing = Get-Service $service -ErrorAction SilentlyContinue
  if ($existing -and $existing.Status -ne 'Stopped') {
    Stop-Service $service
    $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
  }
}

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run this elevated' }

if ($Action -eq 'status') {
  Get-Service $service | Format-List Name, Status, StartType
  if (Test-Configuration 1) { exit 0 } else { exit 1 }
}

if ($Action -eq 'uninstall') {
  Stop-Elevation
  if (Get-Service $service -ErrorAction SilentlyContinue) { Invoke-Native 'sc.exe' @('delete', $service) }
  Set-MachinePath $false
  foreach ($name in $binaries) { Remove-Item (Join-Path $programs $name) -Force -ErrorAction SilentlyContinue }
  Write-Host "Removed the service. Configuration and log remain in $state."
  exit 0
}

if (-not $Source -or -not $AllowedUser) { throw 'install needs -Source and -AllowedUser' }
foreach ($name in $binaries + 'config.env', 'devices.json') {
  if (-not (Test-Path (Join-Path $Source $name) -PathType Leaf)) { throw "$Source has no $name" }
}
$sid = (New-Object Security.Principal.NTAccount $AllowedUser).Translate([Security.Principal.SecurityIdentifier]).Value

# Any user may create folders in ProgramData, so one that was planted before
# this install must not become the place the pinned key is read from.
$trusted = 'S-1-5-18', 'S-1-5-32-544'
if (Test-Path $state) {
  $owner = (Get-Acl $state).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($trusted -notcontains $owner) { throw "$state is owned by $owner; inspect and remove it first" }
} else {
  New-Item -ItemType Directory $state | Out-Null
}
Invoke-Native 'icacls.exe' @($state, '/setowner', '*S-1-5-32-544')
Invoke-Native 'icacls.exe' @($state, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')

Stop-Elevation
New-Item -ItemType Directory -Force $programs | Out-Null
foreach ($name in $binaries) { Copy-Item (Join-Path $Source $name) $programs -Force }
$config = @(Get-Content (Join-Path $Source 'config.env') | Where-Object { $_ -notmatch '^\s*OSHIOKI_ALLOWED_SIDS=' })
$config += "OSHIOKI_ALLOWED_SIDS=$sid"
# No byte-order mark: it would become part of the first setting's name.
[IO.File]::WriteAllLines((Join-Path $state 'config.env'), [string[]]$config)
[IO.File]::WriteAllBytes((Join-Path $state 'devices.json'), [IO.File]::ReadAllBytes((Join-Path $Source 'devices.json')))
foreach ($name in 'config.env', 'devices.json') { Invoke-Native 'icacls.exe' @((Join-Path $state $name), '/reset') }

if (-not (Test-Configuration 3)) { throw 'the installed configuration does not work; the service was not started' }

if (-not (Get-Service $service -ErrorAction SilentlyContinue)) {
  New-Service -Name $service -BinaryPathName "`"$daemon`" service" -DisplayName 'Oshioki elevation' `
    -Description 'Runs a command as SYSTEM after Touch ID approval on the pinned Mac.' -StartupType Automatic | Out-Null
}
Invoke-Native 'sc.exe' @('failure', $service, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')
Invoke-Native 'sc.exe' @('failureflag', $service, '1')
Set-MachinePath $true
Start-Service $service
Get-Service $service | Format-List Name, Status, StartType
Write-Host "$AllowedUser ($sid) can now run: osudo <command>"
