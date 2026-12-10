#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Install')]
param(
    [Parameter(Position=0, ParameterSetName='Install')]
    [string] $ProxyUrl,
    [Parameter(ParameterSetName='Install')]
    [ipaddress[]] $ManagementAddress = @(),
    [Parameter(Mandatory, ParameterSetName='Remove')]
    [switch] $Uninstall
)

$ErrorActionPreference = 'Stop'
$taskName = 'WindowsTunProxy'
$tunName = 'WindowsTunProxy'
$owner = 'Managed by Install-WindowsTunProxy.ps1'
$version = '1.14.8'
$zipHash = '2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6'

function Read-ProxyEndpoint([string] $value) {
    [uri] $uri = $null
    if (-not [uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -notin 'http','https' -or -not $uri.Host -or $uri.Port -lt 1 -or
        $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or
        $value -match '[\s\\]' -or $value -match '%(?![0-9a-fA-F]{2})') {
        throw 'Expected https://[username:password@]host:port (or http://). Percent-encode reserved characters in credentials.'
    }
    $server = $uri.IdnHost.Trim('[',']')
    $outbound = @{type='http'; tag='proxy'; server=$server; server_port=$uri.Port}
    if ($uri.Scheme -eq 'https') {
        $outbound.tls = @{enabled=$true; server_name=$server}
    }
    if ($uri.UserInfo) {
        $parts = $uri.UserInfo -split ':',2
        if ($parts.Count -ne 2 -or -not $parts[0]) { throw 'Proxy authentication requires username:password.' }
        $outbound.username = [uri]::UnescapeDataString($parts[0])
        $outbound.password = [uri]::UnescapeDataString($parts[1])
        if (($outbound.username -match '[:\x00-\x1f\x7f]') -or ($outbound.password -match '[\x00-\x1f\x7f]')) {
            throw 'Invalid characters in HTTP Basic credentials.'
        }
    }
    return $outbound
}

function Get-HostPrefix([ipaddress] $ip) {
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ($ip.AddressFamily -eq 'InterNetwork') { return "$ip/32" }
    return (($ip.IPAddressToString -split '%')[0] + '/128')
}

function New-TunConfig($outbound, [string[]] $bypass) {
    return @{
        log = @{level='warn'; timestamp=$true; output='sing-box.log'}
        dns = @{
            servers = @(@{type='https'; tag='doh'; server='1.1.1.1'; tls=@{server_name='cloudflare-dns.com'}; detour='proxy'})
            final = 'doh'
        }
        inbounds = @(@{
            type='tun'; tag='tun-in'; interface_name=$tunName; stack='mixed'
            address=@('172.31.255.1/30','fdfe:dcba:9876::1/126')
            auto_route=$true; strict_route=$true; dns_mode='hijack'; route_exclude_address=$bypass
        })
        outbounds = @($outbound)
        route = @{
            auto_detect_interface=$true; final='proxy'
            rules=@(@{port=53; action='hijack-dns'}, @{network='udp'; action='reject'})
        }
    }
}

function Get-ManagedTask {
    $task = Get-ScheduledTask -TaskPath '\' | Where-Object TaskName -eq $taskName
    if ($task -and $task.Description -ne $owner) { throw "Task name already in use: $taskName" }
    return $task
}

function Stop-ManagedTask {
    $task = Get-ManagedTask
    if ($task -and $task.State -in 'Running','Queued') {
        Stop-ScheduledTask -InputObject $task
        for ($i = 0; $i -lt 50; $i++) {
            if ((Get-ManagedTask).State -notin 'Running','Queued') { return }
            Start-Sleep -Milliseconds 200
        }
        throw 'Timed out stopping the TUN task.'
    }
}

function Get-ProxyEngine([string] $stage) {
    $asset = "sing-box-$version-windows-amd64"
    $archive = Join-Path $root "$asset.zip"
    if (-not (Test-Path -LiteralPath $archive) -or (Get-FileHash $archive).Hash -ne $zipHash) {
        $download = Join-Path $stage 'download.zip'
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 180 -OutFile $download -Uri "https://github.com/SagerNet/sing-box/releases/download/v$version/$asset.zip"
        if ((Get-FileHash $download).Hash -ne $zipHash) { throw 'The official sing-box ZIP failed SHA-256 verification.' }
        Move-Item -LiteralPath $download -Destination $archive -Force
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $stage
    $exe = Join-Path $stage "$asset\sing-box.exe"
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Missing sing-box.exe in the release archive.' }
    return $exe
}

function Invoke-TunProbe([uri] $site, $adapter) {
    $remote = [Net.Dns]::GetHostAddresses($site.DnsSafeHost) |
        Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
    if (-not $remote) { throw 'DNS returned no IPv4 address' }
    $tcp = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $tls = $null
    $phase = 'TCP connect'
    try {
        $connect = $tcp.ConnectAsync($remote, $site.Port)
        if (-not $connect.Wait(8000)) { throw 'timed out' }
        $socket = $tcp.Client
        $phase = 'route lookup'
        $route = @(Find-NetRoute -LocalIPAddress $socket.LocalEndPoint.Address.IPAddressToString -RemoteIPAddress $socket.RemoteEndPoint.Address.IPAddressToString)
        if ($route.InterfaceIndex -notcontains $adapter.ifIndex) {
            $found = ($route.InterfaceIndex | Sort-Object -Unique) -join ','
            throw "route interface=$found, expected TUN=$($adapter.ifIndex)"
        }
        $phase = 'TLS handshake'
        $tls = [Net.Security.SslStream]::new($tcp.GetStream(), $false)
        $handshake = $tls.AuthenticateAsClientAsync($site.DnsSafeHost, [Security.Cryptography.X509Certificates.X509CertificateCollection]::new(), [Security.Authentication.SslProtocols]::None, $true)
        if (-not $handshake.Wait(12000)) { throw 'timed out' }
        # Request HTTP/1.0 with connection close so the response body is not chunked.
        $phase = 'HTTPS response'
        $tls.WriteTimeout = 8000
        $request = "GET $($site.PathAndQuery) HTTP/1.0`r`nHost: $($site.Authority)`r`nConnection: close`r`n`r`n"
        $bytes = [Text.Encoding]::ASCII.GetBytes($request)
        $tls.Write($bytes, 0, $bytes.Length)
        $buffer = [byte[]]::new(4096)
        $response = [Text.StringBuilder]::new()
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            $remaining = 12000 - [int]$clock.ElapsedMilliseconds
            if ($remaining -le 0) { throw 'timed out' }
            $tls.ReadTimeout = $remaining
            $count = $tls.Read($buffer, 0, $buffer.Length)
            if ($response.Length + $count -gt 131072) { throw 'response exceeded 128 KiB' }
            $null = $response.Append([Text.Encoding]::ASCII.GetString($buffer, 0, $count))
        } while ($count -gt 0)
    } catch {
        throw ("{0}: {1}" -f $phase, $_.Exception.GetBaseException().Message)
    } finally {
        if ($tls) { $tls.Dispose() }
        $tcp.Close()
    }
    $parts = $response.ToString() -split "\r\n\r\n", 2
    if ($parts.Count -ne 2 -or $parts[0] -notmatch '^HTTP/1\.[01] (\d{3})\b') { throw 'invalid HTTP response' }
    if ($Matches[1] -ne '200') { throw "HTTP=$($Matches[1])" }
    $body = $parts[1].Trim()
    if ($site.Host -eq 'example.com') {
        if ($body -notmatch '(?i)Example Domain') { throw 'unexpected HTTPS test page' }
        return 'HTTPS verified via TUN; public exit IP unavailable'
    }
    if ($site.Host -eq 'www.cloudflare.com' -and $body -match '(?m)^ip=([^\s]+)') { $body = $Matches[1] }
    [ipaddress] $exitAddress = $null
    if (-not [ipaddress]::TryParse($body, [ref]$exitAddress)) { throw 'unexpected exit-IP response' }
    return "Public exit IP: $($exitAddress.IPAddressToString)"
}

function Test-TunExit([ipaddress[]] $peers) {
    for ($i = 0; $i -lt 30; $i++) {
        $adapter = Get-NetAdapter -Name $tunName -IncludeHidden -ErrorAction SilentlyContinue
        if ($adapter -and $adapter.Status -eq 'Up' -and (Get-ManagedTask).State -eq 'Running') { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $adapter -or $adapter.Status -ne 'Up' -or (Get-ManagedTask).State -ne 'Running') {
        throw 'The TUN adapter or startup task did not come up.'
    }
    foreach ($peer in $peers) {
        $path = @(Find-NetRoute -RemoteIPAddress $peer.IPAddressToString)
        if (-not $path.Count -or $path.InterfaceIndex -contains $adapter.ifIndex) {
            throw "Management return route failed for $peer."
        }
    }
    # Query the TUN DNS address explicitly so a cached system answer cannot mask broken DoH.
    $answers = @(Resolve-DnsName -Server '172.31.255.2' -Name 'www.cloudflare.com' -Type A -DnsOnly -NoHostsFile -QuickTimeout)
    if (-not ($answers | Where-Object IPAddress)) { throw 'DNS through the TUN did not return an address.' }
    Write-Host 'TUN, management routes and DNS checks passed.'
    foreach ($site in 'https://api.ipify.org','https://www.cloudflare.com/cdn-cgi/trace','https://example.com/') {
        try { return (Invoke-TunProbe $site $adapter) } catch {
            Write-Warning ("HTTPS probe {0}: {1}" -f ([uri]$site).Host, $_.Exception.Message)
        }
    }
    throw 'All HTTPS probes failed; see the probe warnings above.'
}

if ($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Run 64-bit administrator PowerShell on x64 Windows Server.'
}
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $taskName
$marker = Join-Path $root 'managed.txt'
$mutex = [Threading.Mutex]::new($false, 'Global\WindowsTunProxyInstaller')
try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
if (-not $locked) { $mutex.Dispose(); throw 'Another TUN installation is in progress.' }
try {
    $previous = Get-ManagedTask
    if (Test-Path -LiteralPath $root) {
        if (((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            -not (Test-Path -LiteralPath $marker -PathType Leaf) -or [IO.File]::ReadAllText($marker) -ne $owner) {
            throw "Installation directory already exists and is not managed by this installer: $root"
        }
    }
    if ($Uninstall) {
        if ($previous) {
            Stop-ManagedTask
            Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
        }
        if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
        Write-Host 'WindowsTunProxy removed.'
        return
    }
    if (-not $ProxyUrl) {
        $ProxyUrl = Read-Host 'Paste the proxy URL'
    }
    $outbound = Read-ProxyEndpoint $ProxyUrl
    # Pin the upstream address before changing DNS/routes; keep its original TLS name.
    [ipaddress] $ip = $null
    if (-not [ipaddress]::TryParse($outbound.server, [ref]$ip)) {
        $addresses = [Net.Dns]::GetHostAddresses($outbound.server)
        $ip = $addresses | Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
        if (-not $ip) { $ip = $addresses | Select-Object -First 1 }
        if (-not $ip) { throw 'Could not resolve the proxy hostname.' }
    }
    $outbound.server = $ip.IPAddressToString
    $rdpPort = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
    $active = @(Get-NetTCPConnection | Where-Object { $_.LocalPort -eq $rdpPort -and $_.State -eq 'Established' })
    if ($env:SESSIONNAME -like 'RDP-*' -and -not $active.Count -and -not $ManagementAddress.Count) {
        throw 'Could not identify the active RDP client. Supply -ManagementAddress with its IP.'
    }
    $peers = @(@($ManagementAddress) + @($active | ForEach-Object { [ipaddress]$_.RemoteAddress }) |
        ForEach-Object { if ($_.IsIPv4MappedToIPv6) { $_.MapToIPv4() } else { $_ } } | Sort-Object IPAddressToString -Unique)
    $bypass = @('127.0.0.0/8','169.254.0.0/16','224.0.0.0/4','255.255.255.255/32','::1/128','fe80::/10','ff00::/8', (Get-HostPrefix $ip))
    $bypass += @($peers | ForEach-Object { Get-HostPrefix $_ })
    if ($peers.Count) { Write-Host "Keeping management return routes for: $($peers -join ', ')" }

    if (-not (Test-Path -LiteralPath $root)) {
        $null = New-Item -ItemType Directory -Path $root
        $acl = Get-Acl -LiteralPath $root
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
            $identity = [Security.Principal.SecurityIdentifier]::new($sid)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
        }
        Set-Acl -LiteralPath $root -AclObject $acl
        [IO.File]::WriteAllText($marker, $owner)
    }
    $stage = Join-Path $root ('install-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $stage
    $keepStage = $false
    try {
        $exe = Get-ProxyEngine $stage
        $configFile = Join-Path $stage 'config.json'
        $config = New-TunConfig $outbound @($bypass | Sort-Object -Unique)
        [IO.File]::WriteAllText($configFile, ($config | ConvertTo-Json -Depth 12))
        & $exe check -D $stage -c $configFile
        if ($LASTEXITCODE -ne 0) { throw 'sing-box rejected the candidate configuration.' }

        $action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $stage -Argument ('run -D "{0}" -c "{1}"' -f $stage,$configFile)
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
        $oldXml = if ($previous) { Export-ScheduledTask -TaskName $taskName -TaskPath '\' }
        $wasRunning = $previous -and $previous.State -in 'Running','Queued'
        if ($previous) { Stop-ManagedTask }
        try {
            $null = Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Description $owner -Force
            Start-ScheduledTask -TaskName $taskName -TaskPath '\'
            $exitSummary = Test-TunExit $peers
        } catch {
            $failure = $_
            try {
                Stop-ManagedTask
                if ($previous) {
                    $null = Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Xml $oldXml -Force
                    if ($wasRunning) { Start-ScheduledTask -TaskName $taskName -TaskPath '\' }
                } elseif (Get-ManagedTask) {
                    Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
                }
            } catch {
                $keepStage = $true
                throw "TUN setup and rollback both failed. Use the host console. Setup: $failure Rollback: $_"
            }
            $engineLog = Join-Path $stage 'sing-box.log'
            if (Test-Path -LiteralPath $engineLog) {
                try {
                    $savedLog = Join-Path $root 'last-failure.log'
                    $logText = (@(Get-Content -LiteralPath $engineLog -Tail 120) -join [Environment]::NewLine)
                    if ($logText) {
                        [IO.File]::WriteAllText($savedLog, $logText)
                        Write-Warning "Local sing-box log for this attempt: $savedLog"
                    } else {
                        [IO.File]::WriteAllText($savedLog, 'No sing-box warnings or errors were logged for this attempt.')
                        Write-Warning 'sing-box recorded no warnings or errors for this attempt.'
                    }
                    if ($logText -match '\b407\b|proxy authentication required') {
                        Write-Warning 'Engine log contains HTTP 407 (proxy authentication required).'
                    } elseif ($logText -match 'x509:|certificate verify failed') {
                        Write-Warning 'Engine log contains a TLS certificate verification error.'
                    } elseif ($logText -match 'connection refused|actively refused') {
                        Write-Warning 'Engine log contains a refused TCP connection.'
                    }
                } catch { Write-Warning 'Could not save the local sing-box log.' }
            }
            throw "TUN setup failed; restored the previous task state. $failure"
        }
        $keepStage = $true
        Get-ChildItem -LiteralPath $root -Directory -Filter 'install-*' |
            Where-Object { $_.Name -match '^install-[0-9a-f]{32}$' -and $_.FullName -ne $stage } |
            Remove-Item -Force -Recurse
        Write-Host "WindowsTunProxy ready. $exitSummary. Startup task: $taskName."
    } finally {
        if (-not $keepStage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    }
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
