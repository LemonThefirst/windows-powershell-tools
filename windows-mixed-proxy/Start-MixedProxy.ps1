#requires -Version 5.1
<#
One TCP port for authenticated HTTP (including CONNECT) and SOCKS5.
Each run creates a new random port, username and password.
Keep the console open; press Ctrl+C to stop this instance.
#>
[CmdletBinding()]
param(
    [string]$ListenAddress = '127.0.0.1',
    [switch]$OpenFirewall,
    [string]$AllowedRemoteAddress = 'Any'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$gostVersion = '3.3.3'
$proxyProcess = $null
$firewallCreated = $false
$firewallName = $null
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$utf8 = New-Object System.Text.UTF8Encoding($false)

function New-RandomHex([int]$ByteCount) {
    $bytes = New-Object byte[] $ByteCount
    $random.GetBytes($bytes)
    return ([BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function Get-RandomFreePort([Net.IPAddress]$Address) {
    $bytes = New-Object byte[] 2
    for ($attempt = 0; $attempt -lt 256; $attempt++) {
        # Rejection sampling: uniformly choose from 10000..59999.
        do {
            $random.GetBytes($bytes)
            $value = [BitConverter]::ToUInt16($bytes, 0)
        } while ($value -ge 50000)
        $candidatePort = 10000 + [int]$value
        $probe = New-Object Net.Sockets.TcpListener($Address, $candidatePort)
        try {
            $probe.ExclusiveAddressUse = $true
            $probe.Start()
            return $candidatePort
        } catch [Net.Sockets.SocketException] {
            # A busy or Windows-reserved port is skipped.
        } finally {
            $probe.Stop()
        }
    }
    throw 'Could not find a free TCP port. Run the script again.'
}

function Get-GostExecutable([string]$DataDirectory) {
    $nativeArch = $env:PROCESSOR_ARCHITEW6432
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    $arch = switch ($nativeArch.ToUpperInvariant()) {
        'AMD64' { 'amd64' }
        'ARM64' { 'arm64' }
        'X86'   { '386' }
        default { throw "Unsupported Windows architecture: $nativeArch" }
    }
    $binDirectory = Join-Path $DataDirectory "bin\$gostVersion-$arch"
    $exePath = Join-Path $binDirectory 'gost.exe'
    $hashPath = Join-Path $binDirectory 'gost.exe.sha256'
    if ((Test-Path -LiteralPath $exePath) -and (Test-Path -LiteralPath $hashPath)) {
        $savedHash = (Get-Content -LiteralPath $hashPath -Raw).Trim()
        if ((Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash -eq $savedHash) {
            return $exePath
        }
        throw "Cached GOST hash mismatch. Delete this directory and retry: $binDirectory"
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $assetName = "gost_${gostVersion}_windows_${arch}.zip"
    $releaseUrl = "https://github.com/go-gost/gost/releases/download/v$gostVersion"
    $downloadDirectory = Join-Path $DataDirectory ('download-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $downloadDirectory -Force | Out-Null
    try {
        Write-Host "Downloading official GOST $gostVersion ($arch)..."
        $archive = Join-Path $downloadDirectory $assetName
        $checksumFile = Join-Path $downloadDirectory 'checksums.txt'
        Invoke-WebRequest -UseBasicParsing -Uri "$releaseUrl/$assetName" -OutFile $archive -TimeoutSec 180
        Invoke-WebRequest -UseBasicParsing -Uri "$releaseUrl/checksums.txt" -OutFile $checksumFile -TimeoutSec 60
        $pattern = '^([A-Fa-f0-9]{64})\s+\*?' + [regex]::Escape($assetName) + '\s*$'
        $expectedHash = $null
        foreach ($line in (Get-Content -LiteralPath $checksumFile)) {
            if ($line -match $pattern) { $expectedHash = $Matches[1]; break }
        }
        if (-not $expectedHash) { throw "No official checksum found for $assetName" }
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) {
            throw 'GOST download failed SHA256 verification. Nothing was executed.'
        }
        $expanded = Join-Path $downloadDirectory 'expanded'
        Expand-Archive -LiteralPath $archive -DestinationPath $expanded
        $executables = @(Get-ChildItem -LiteralPath $expanded -Recurse -File -Filter 'gost.exe')
        if ($executables.Count -ne 1) { throw 'Unexpected GOST archive layout.' }
        New-Item -ItemType Directory -Path $binDirectory -Force | Out-Null
        Copy-Item -LiteralPath $executables[0].FullName -Destination $exePath -Force
        [IO.File]::WriteAllText($hashPath, (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash, $utf8)
        return $exePath
    } finally {
        Remove-Item -LiteralPath $downloadDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}

try {
    if ($env:OS -ne 'Windows_NT') { throw 'This launcher requires Windows.' }
    $ipAddress = [Net.IPAddress]::Parse($ListenAddress)
    if ($ipAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
        throw 'ListenAddress must be an IPv4 address, for example 127.0.0.1 or 0.0.0.0.'
    }
    $ListenAddress = $ipAddress.ToString()
    if ($OpenFirewall) {
        if ([Net.IPAddress]::IsLoopback($ipAddress)) { throw 'Use a non-loopback ListenAddress with -OpenFirewall.' }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Opening the firewall requires Administrator. Right-click start-remote.cmd and select Run as administrator.'
        }
    }

    $dataDirectory = Join-Path $env:LOCALAPPDATA 'RandomMixedProxy'
    New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null
    $exe = Get-GostExecutable $dataDirectory
    $port = Get-RandomFreePort $ipAddress
    $username = 'u' + (New-RandomHex 6)
    $password = New-RandomHex 16
    $instanceId = [Guid]::NewGuid().ToString('N')
    $runDirectory = Join-Path $dataDirectory "runs\$instanceId"
    New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
    $configPath = Join-Path $runDirectory 'gost.json'
    $infoPath = Join-Path $runDirectory 'proxy-info.txt'
    $errorLog = Join-Path $runDirectory 'stderr.log'
    $outputLog = Join-Path $runDirectory 'stdout.log'

    $config = @{
        services = @(@{
            name = 'random-mixed-proxy'
            addr = "${ListenAddress}:$port"
            handler = @{
                type = 'auto'
                auth = @{ username = $username; password = $password }
            }
            listener = @{ type = 'tcp' }
        })
    }
    [IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json -Depth 8), $utf8)

    # Credentials stay in the configuration file instead of the process command line.
    $arguments = '-C "{0}"' -f $configPath
    $proxyProcess = Start-Process -FilePath $exe -ArgumentList $arguments -NoNewWindow -PassThru -RedirectStandardOutput $outputLog -RedirectStandardError $errorLog
    # Retain the handle so Windows PowerShell 5.1 can read the final exit code.
    $processHandle = $proxyProcess.Handle

    # Verify that this GOST process owns the listener before reporting success.
    $listening = $false
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        Start-Sleep -Milliseconds 250
        $proxyProcess.Refresh()
        if ($proxyProcess.HasExited) { break }
        $ownedListener = @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $proxyProcess.Id })
        if ($ownedListener.Count -gt 0) { $listening = $true; break }
    }
    if (-not $listening) {
        $detail = Get-Content -LiteralPath $errorLog -Tail 10 -ErrorAction SilentlyContinue
        throw ("GOST did not start listening. Try again if the port was taken. Log: $errorLog`n" + ($detail -join "`n"))
    }

    if ($OpenFirewall) {
        $firewallName = "RandomMixedProxy-$instanceId"
        $firewallLocalAddress = $ListenAddress
        if ($ListenAddress -eq '0.0.0.0') { $firewallLocalAddress = 'Any' }
        New-NetFirewallRule -Name $firewallName -DisplayName "Random mixed proxy TCP $port" -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -LocalAddress $firewallLocalAddress -RemoteAddress $AllowedRemoteAddress -Program $exe -Profile Any | Out-Null
        $firewallCreated = $true
    }

    $connectAddress = $ListenAddress
    if ($ListenAddress -eq '0.0.0.0') { $connectAddress = 'SERVER_IP' }
    $info = @"
HTTP + SOCKS5 proxy is listening on ONE TCP port.
Listen:   ${ListenAddress}:$port
Port:     $port
Username: $username
Password: $password

HTTP:     http://${username}:${password}@${connectAddress}:$port
SOCKS5:   socks5://${username}:${password}@${connectAddress}:$port

Replace SERVER_IP with this computer's reachable LAN/public IP, if shown.
For HTTPS websites, use the HTTP proxy URL above (CONNECT is supported).
Keep this console open. Press Ctrl+C to stop this instance.
Log: $errorLog
"@
    [IO.File]::WriteAllText($infoPath, $info, $utf8)
    Write-Host "`n$info" -ForegroundColor Green
    Write-Host "Credentials saved to: $infoPath"
    if ($firewallCreated) {
        Write-Host "Windows firewall rule: $firewallName"
        Write-Host 'For internet access, also allow this TCP port in your cloud firewall/router.'
    }

    while (-not $proxyProcess.HasExited) {
        Start-Sleep -Milliseconds 500
        $proxyProcess.Refresh()
    }
    $exitCode = $proxyProcess.ExitCode
    if ($null -ne $exitCode -and $exitCode -ne 0) { throw "GOST exited with code $exitCode. Read $errorLog" }
} catch {
    Write-Host "`nERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    if ($null -ne $proxyProcess) {
        try {
            if (-not $proxyProcess.HasExited) {
                $proxyProcess.Kill()
                [void]$proxyProcess.WaitForExit(3000)
            }
        } catch { Write-Warning "Could not stop GOST: $($_.Exception.Message)" }
        $proxyProcess.Dispose()
    }
    if ($firewallCreated) {
        try { Remove-NetFirewallRule -Name $firewallName -ErrorAction Stop }
        catch { Write-Warning "Remove the leftover firewall rule as Administrator: Remove-NetFirewallRule -Name '$firewallName'" }
    }
    $random.Dispose()
}
