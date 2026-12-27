# Loopback only, with fresh credentials for a disposable development MSI.
# Invoked by test-msi.ps1. Never touches the production service or its state.
function Start-TestBroker {
    $tools = Join-Path (Split-Path $PSScriptRoot -Parent) 'target\windows-msi\test-broker'
    New-Item -ItemType Directory -Force $tools | Out-Null
    $archive = Join-Path $tools 'nats.zip'
    if (!(Test-Path $archive)) {
        Invoke-WebRequest 'https://github.com/nats-io/nats-server/releases/download/v2.15.4/nats-server-v2.15.4-windows-amd64.zip' -OutFile $archive
    }
    if ((Get-FileHash $archive).Hash -ne '77775b4a249eaceb3c582c3332cd8861ad0588fbdfaef07107cacb8ab601530e') {
        throw 'Unexpected nats-server checksum'
    }
    $exe = Join-Path $tools 'nats-server-v2.15.4-windows-amd64\nats-server.exe'
    if (!(Test-Path $exe)) { Expand-Archive $archive -DestinationPath $tools -Force }
    $socket = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $socket.Start()
    $port = $socket.LocalEndpoint.Port
    $socket.Stop()
    $secret = [guid]::NewGuid().ToString('N')
    $config = Join-Path $tools 'nats.conf'
    Set-Content $config -Value @(
        "listen: 127.0.0.1:$port"
        "authorization { user: fixture, password: $secret }"
    ) -Encoding ascii
    $process = Start-Process $exe -ArgumentList @('-c',('"{0}"' -f $config)) -PassThru -NoNewWindow -RedirectStandardError (Join-Path $tools 'nats.log')
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        do {
            if ($process.HasExited -or [DateTime]::UtcNow -gt $deadline) { throw 'Test broker failed to start' }
            $client = [Net.Sockets.TcpClient]::new()
            try { $client.Connect('127.0.0.1',$port); break }
            catch { Start-Sleep -Milliseconds 100 }
            finally { $client.Dispose() }
        } while ($true)
        Remove-Item -LiteralPath $config
        $credential = [pscredential]::new('fixture', (ConvertTo-SecureString $secret -AsPlainText -Force))
        @{ Process = $process; Url = "nats://127.0.0.1:$port"; Credential = $credential }
    } catch {
        if (!$process.HasExited) { $process.Kill() }
        throw
    }
}
