#Requires -Version 5.1
# Run a trusted copy of this script as a regular user in the download folder.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [string]$Directory = (Get-Location).Path,
    [string]$ExpectedSource
)
$ErrorActionPreference = 'Stop'
$signer = 'AA93668ABF0040387C7EB51C1632F50E2226409D'
$directory = (Resolve-Path -LiteralPath $Directory).Path
$gpgv = Join-Path $env:ProgramFiles 'Git\usr\bin\gpgv.exe'
if (!(Test-Path -LiteralPath $gpgv)) { $gpgv = (Get-Command gpgv.exe -CommandType Application -ErrorAction Stop).Source }
$work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$ring = Join-Path $work 'keyring.gpg'
$plain = Join-Path $work 'provenance.json'
try {
    Invoke-WebRequest -UseBasicParsing 'https://epsalmond.github.io/oshioki/oshioki-archive-keyring.gpg' -OutFile $ring
    # Git for Windows uses MSYS paths. A drive letter in a keyring path
    # would be interpreted as a URL scheme by that build of gpgv.
    Copy-Item -LiteralPath (Join-Path $directory 'RELEASE-PROVENANCE.json.asc') -Destination $work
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
    $name = "oshioki-windows-x64-$Version.msi"
    $package = Join-Path $directory $name
    $sums = Join-Path $directory 'SHA256SUMS'
    if (!$manifest.sha256.$name -or (Get-FileHash -LiteralPath $sums).Hash -ne $manifest.sha256.SHA256SUMS -or
        (Get-FileHash -LiteralPath $package).Hash -ne $manifest.sha256.$name) { throw 'Release hash mismatch or no Windows package' }
    $entries = @(Get-Content -LiteralPath $sums | Where-Object { $_.EndsWith("  $name") })
    if ($entries.Count -ne 1 -or $entries[0] -ne "$($manifest.sha256.$name)  $name") { throw 'Incorrect or duplicate MSI checksum' }
    Write-Host "Verified $name from $($manifest.source_commit)"
} finally {
    Remove-Item -LiteralPath $ring,$plain,(Join-Path $work 'RELEASE-PROVENANCE.json.asc') -ErrorAction SilentlyContinue
    [IO.Directory]::Delete($work, $false)
}
