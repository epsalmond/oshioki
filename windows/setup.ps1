#Requires -RunAsAdministrator
<#
Configure the local requester after installing the MSI. Run from an elevated
PowerShell session. Credentials never appear in a command line or MSI log.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $AllowedUser,
    [Parameter(Mandatory)][string] $Server,
    [Parameter(Mandatory)][string] $Broker,
    [pscredential] $Credential,
    [switch] $Reconfigure,
    [switch] $EnableUac,
    [string] $UacAdminAccount = 'oshioki-admin'
)
$ErrorActionPreference = 'Stop'
$service = if ((Split-Path $PSScriptRoot -Leaf) -eq 'OshiokiDev') { 'OshiokiElevationDev' } else { 'OshiokiElevation' }
$daemon = Join-Path $PSScriptRoot 'oshioki-elevation-service.exe'
$sid = [Security.Principal.NTAccount]::new($AllowedUser).Translate([Security.Principal.SecurityIdentifier]).Value
if (!$Credential) { $Credential = Get-Credential -Message 'Enter the NATS credentials for the Oshioki host role' }
if (!$Credential) { throw 'No NATS credentials supplied' }
$verb = if ($Reconfigure) { 'reconfigure' } else { 'configure' }
$OutputEncoding = [Text.UTF8Encoding]::new($false)
# Do not let the previous pipe ACL coexist with the new caller or broker.
$running = (Get-Service $service).Status -eq 'Running'
if ($running) { Stop-Service $service }
try {
    @{
        sid = $sid
        server = $Server
        broker = $Broker
        user = $Credential.UserName
        password = $Credential.GetNetworkCredential().Password
    } | ConvertTo-Json -Compress | & $daemon $verb
    if ($LASTEXITCODE) { throw 'Oshioki configuration failed' }
    if ($EnableUac) {
        & $daemon configure-uac $UacAdminAccount
        if ($LASTEXITCODE) { throw 'Oshioki Windows UAC configuration failed' }
    }
} finally {
    if ($running) { Start-Service $service }
}
if (!$running) { Start-Service $service }
Write-Host "Configured $AllowedUser. To pair a Mac or phone/browser, run oshioki-elevation-service enroll."
