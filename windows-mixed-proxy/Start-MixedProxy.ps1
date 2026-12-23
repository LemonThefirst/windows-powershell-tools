#requires -Version 5.1
<#
One TCP port for authenticated HTTP (including CONNECT) and SOCKS5.
Use -InstallRemote to choose a total number of persistent proxies at the prompt.
Use -InstallRemote -Count 3 to ensure at least three without prompting.
Existing proxies are kept, even if the requested total is smaller.
Each port accepts HTTP and SOCKS5 on all IPv4 interfaces with separate credentials.
Foreground runs create a new random port, username and password.
Keep the console open; press Ctrl+C to stop this instance.
#>
[CmdletBinding()]
param(
    [string]$ListenAddress = '127.0.0.1',
    [switch]$OpenFirewall,
    [string]$AllowedRemoteAddress = 'Any',
    [switch]$InstallRemote,
    [ValidateRange(1, 50000)]
    [int]$Count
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
    } catch {
        # Windows may wrap the antivirus error inside a PowerShell exception.
        $cause = $_.Exception
        while ($null -ne $cause) {
            if ($cause.HResult -in -2147024671, -2147024670 -or
                $cause.Message -match 'contains a virus or potentially unwanted software') {
                Write-Warning "Security software blocked $assetName during installation. Check its detection history for the threat name and action."
                break
            }
            $cause = $cause.InnerException
        }
        throw
    } finally {
        Remove-Item -LiteralPath $downloadDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Write-ProxyConfig($Path, $Address, $Port, $Username, $Password) {
    $config = @{
        services = @(@{
            name = 'random-mixed-proxy'
            addr = "${Address}:$Port"
            handler = @{
                type = 'auto'
                auth = @{ username = $username; password = $password }
            }
            listener = @{ type = 'tcp' }
        })
    }
    [IO.File]::WriteAllText($Path, ($config | ConvertTo-Json -Depth 8), $utf8)
}

function Resolve-ProxyCount([int]$Existing, [int]$Requested) {
    $default = [Math]::Max(1, $Existing)
    if (-not $Requested) {
        if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected -or
            [Environment]::GetCommandLineArgs() -contains '-NonInteractive') {
            return $default
        }
        $Requested = Read-ProxyCount $Existing $default
    }
    if ($Requested -lt $Existing) {
        Write-Warning "Keeping all $Existing existing proxies. No proxies will be removed."
    }
    return [Math]::Max($Existing, $Requested)
}

function Read-ProxyCount([int]$Existing, [int]$Default) {
    while ($true) {
        $answer = Read-Host "Existing proxies: $Existing. Target total (only adds proxies) [$Default]"
        if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
        if ($answer.Trim() -match '^[1-9][0-9]{0,4}$' -and [int]$answer -le 50000) {
            return [int]$answer
        }
        Write-Warning 'Enter a whole number from 1 to 50000, or press Enter for the default.'
    }
}

function Get-PersistentProxies($Directory) {
    $ports = @{}
    $names = @{}
    $passwords = @{}
    foreach ($file in Get-ChildItem -LiteralPath $Directory -File -Filter 'gost*.json') {
        if ($file.Name -notmatch '^gost(?:-([1-9][0-9]*))?\.json$') { continue }
        $index = if ($Matches[1]) { [int]$Matches[1] } else { 1 }
        if ($file.Name -eq 'gost-1.json') { throw 'The first proxy must use gost.json.' }
        $path = $file.FullName
        try {
            $config = [IO.File]::ReadAllText($path) | ConvertFrom-Json
        } catch {
            # JSON parser errors can include plaintext credentials.
            throw "Cannot read proxy configuration: $path"
        }
        if ($config.services.Count -ne 1) { throw "Expected one proxy service in $path" }
        $service = $config.services[0]
        $auth = $service.handler.auth
        if ($service.addr -notmatch '^0\.0\.0\.0:([0-9]{1,5})$' -or
            $service.handler.type -ne 'auto' -or $service.listener.type -ne 'tcp' -or
            -not $auth.username -or -not $auth.password) {
            throw "Invalid persistent proxy configuration: $path"
        }
        $port = [int]$Matches[1]
        if ($port -lt 1 -or $port -gt 65535 -or $ports.ContainsKey($port) -or
            $names.ContainsKey($auth.username) -or $passwords.ContainsKey($auth.password)) {
            throw "Invalid port or duplicate port, username or password in $path"
        }
        $ports[$port] = $true
        $names[$auth.username] = $true
        $passwords[$auth.password] = $true
        [pscustomobject]@{ Index = $index; Path = $path; Port = $port; Auth = $auth }
    }
}

function Start-PersistentProxy($Proxy, $Exe, $Directory) {
    # Keep the original task, rule and file names for the first proxy.
    $taskName = 'RandomMixedProxy-Remote'
    if ($Proxy.Index -gt 1) { $taskName += "-$($Proxy.Index)" }
    $port = $Proxy.Port
    $arguments = '-C "{0}"' -f $Proxy.Path
    $task = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task -and ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ine $Exe -or
        $task.Actions[0].Arguments -ine $arguments)) {
        throw "Task $taskName uses a different program or configuration. Leaving it unchanged."
    }
    if (-not $task) {
        $action = New-ScheduledTaskAction -Execute $Exe -Argument $arguments -WorkingDirectory $Directory
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $localService = ([Security.Principal.SecurityIdentifier]'S-1-5-19').Translate([Security.Principal.NTAccount]).Value
        $principal = New-ScheduledTaskPrincipal -UserId $localService -LogonType ServiceAccount
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal | Out-Null
    } else {
        if ($task.State -eq 'Disabled') { Enable-ScheduledTask -TaskName $taskName | Out-Null }
        if (-not ($task.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' -and $_.Enabled })) {
            Set-ScheduledTask -TaskName $taskName -Trigger (New-ScheduledTaskTrigger -AtStartup) | Out-Null
        }
    }
    if ((Get-ScheduledTask -TaskPath '\' -TaskName $taskName).State -ne 'Running') {
        Start-ScheduledTask -TaskName $taskName
    }

    # Every task shares gost.exe. Check the config argument as well as the image.
    $ready = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $socket = Get-NetTCPConnection -State Listen -LocalAddress '0.0.0.0' -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($socket) {
            $owner = Get-CimInstance Win32_Process -Filter "ProcessId = $($socket.OwningProcess)"
            if ($owner.ExecutablePath -eq $Exe -and $owner.CommandLine -and
                $owner.CommandLine.EndsWith(" $arguments", [StringComparison]::OrdinalIgnoreCase)) {
                $ready = $true
                break
            }
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) {
        $result = (Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
        throw "Proxy did not listen on TCP $port. Task: $taskName, last result: $result"
    }
    $rule = @{
        Name = $taskName
        Enabled = 'True'
        Direction = 'Inbound'
        Action = 'Allow'
        Protocol = 'TCP'
        LocalPort = $port
        Program = $Exe
    }
    if (Get-NetFirewallRule -Name $taskName -ErrorAction SilentlyContinue) {
        # Preserve administrator restrictions on remote addresses and profiles.
        Set-NetFirewallRule @rule | Out-Null
    } else {
        New-NetFirewallRule @rule -DisplayName $taskName -Profile Any | Out-Null
    }
}

function Install-ProxySet($Directory, [int]$Requested) {
    $existing = @(Get-PersistentProxies $Directory | Sort-Object Index)
    $target = Resolve-ProxyCount $existing.Count $Requested
    $exe = Get-GostExecutable $Directory
    $proxies = New-Object 'System.Collections.Generic.List[object]'
    foreach ($proxy in $existing) {
        Start-PersistentProxy $proxy $exe $Directory
        $proxies.Add($proxy)
    }

    # Each config is committed once. A retry can repair a missing task or rule
    # without rotating credentials, even after a partially completed install.
    $index = 1
    while ($proxies.Count -lt $target) {
        while ($proxies.Index -contains $index) { $index++ }
        $fileName = if ($index -eq 1) { 'gost.json' } else { "gost-$index.json" }
        $path = Join-Path $Directory $fileName
        do { $port = Get-RandomFreePort ([Net.IPAddress]::Any) } while ($proxies.Port -contains $port)
        do { $username = 'u' + (New-RandomHex 6) } while ($proxies.Auth.username -contains $username)
        do { $password = New-RandomHex 16 } while ($proxies.Auth.password -contains $password)
        $auth = [pscustomobject]@{ username = $username; password = $password }
        $proxy = [pscustomobject]@{ Index = $index; Path = $path; Port = $port; Auth = $auth }
        Write-ProxyConfig "$path.new" '0.0.0.0' $port $username $password
        [IO.File]::Move("$path.new", $path)
        Start-PersistentProxy $proxy $exe $Directory
        $proxies.Add($proxy)
        $index++
    }
    Write-Host "Background proxies ready: $($proxies.Count) ($($proxies.Count - $existing.Count) added). Each starts at boot."
    $addresses = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue |
        Where-Object { $_.NetAdapter.Status -eq 'Up' } |
        Sort-Object { if ($_.IPv4DefaultGateway) { 0 } else { 1 } } |
        ForEach-Object { $_.IPv4Address } |
        Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^(127\.|169\.254\.|0\.)' } |
        Select-Object -ExpandProperty IPAddress -Unique)
    if (-not $addresses.Count) {
        Write-Warning 'Could not determine the host IPv4 address. Replace SERVER_IP with its reachable address.'
        $addresses = @('SERVER_IP')
    }
    foreach ($address in $addresses) {
        Write-Host "HTTP / SOCKS5 on $address (IP:port:username:password):"
        foreach ($proxy in $proxies | Sort-Object Index) {
            Write-Host ("{0}:{1}:{2}:{3}" -f $address, $proxy.Port, $proxy.Auth.username, $proxy.Auth.password)
        }
    }
    Write-Host "Allow TCP ports $($proxies.Port -join ', ') in your cloud firewall/router if needed. For NAT, use the mapped public IP and ports."
    Write-Host "Credentials: $Directory\gost*.json"
}

function Install-RemoteProxy([int]$Requested) {
    $programRoot = $env:ProgramW6432
    if (-not $programRoot) { $programRoot = $env:ProgramFiles }
    $directory = Join-Path $programRoot 'RandomMixedProxy'
    [void][IO.Directory]::CreateDirectory($directory)

    # Limit access to the executable and plaintext credentials before creating them.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-19') {
        $account = [Security.Principal.SecurityIdentifier]::new($sid)
        $rights = if ($sid -eq 'S-1-5-19') { 'ReadAndExecute' } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $account, $rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $directory -AclObject $acl
    $lock = [IO.File]::Open((Join-Path $directory 'install.lock'), 'OpenOrCreate', 'Write', 'None')
    try {
        Install-ProxySet $directory $Requested
    } finally {
        $lock.Dispose()
    }
}

try {
    if ($env:OS -ne 'Windows_NT') { throw 'This launcher requires Windows.' }
    if ($InstallRemote) {
        if ($PSBoundParameters.ContainsKey('ListenAddress') -or $PSBoundParameters.ContainsKey('AllowedRemoteAddress') -or $OpenFirewall) {
            throw 'Use -InstallRemote with only the optional -Count parameter.'
        }
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run -InstallRemote from an Administrator PowerShell window.'
        }
        Install-RemoteProxy $Count
        return
    }
    if ($PSBoundParameters.ContainsKey('Count')) { throw '-Count requires -InstallRemote.' }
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

    Write-ProxyConfig $configPath $ListenAddress $port $username $password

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
