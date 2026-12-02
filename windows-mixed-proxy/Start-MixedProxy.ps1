#requires -Version 5.1
<#
One TCP port for authenticated HTTP (including CONNECT) and SOCKS5.
Use -InstallRemote for a persistent, authenticated proxy on all IPv4 interfaces.
Foreground runs create a new random port, username and password.
Keep the console open; press Ctrl+C to stop this instance.
#>
[CmdletBinding()]
param(
    [string]$ListenAddress = '127.0.0.1',
    [switch]$OpenFirewall,
    [string]$AllowedRemoteAddress = 'Any',
    [switch]$InstallRemote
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

function Get-QueueExecutable($Directory) {
    # Compile with the .NET Framework that ships with Windows PowerShell 5.1.
    $source = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

public static class MixedProxyQueue {
    const int Capacity = 10, WaitingLimit = 100, WaitSeconds = 15;
    sealed class Pending {
        public TcpClient Client;
        public Stopwatch Age = Stopwatch.StartNew();
    }
    static readonly Queue<Pending> waiting = new Queue<Pending>();
    static int active, backendPort;

    // Called with the queue lock held. Never send expired clients to GOST.
    static void Expire() {
        while (waiting.Count > 0 && waiting.Peek().Age.Elapsed.TotalSeconds >= WaitSeconds)
            waiting.Dequeue().Client.Close();
    }
    static void Dispatch() {
        Expire();
        while (active < Capacity && waiting.Count > 0) {
            TcpClient client = waiting.Dequeue().Client;
            active++;
            ThreadPool.QueueUserWorkItem(delegate { Forward(client); });
        }
    }
    static void Copy(NetworkStream input, NetworkStream output, TcpClient from, TcpClient to) {
        try {
            input.CopyTo(output);
            to.Client.Shutdown(SocketShutdown.Send);
        } catch (Exception) {
            from.Close();
            to.Close();
        }
    }
    static void Forward(TcpClient client) {
        try {
            using (client)
            using (TcpClient backend = new TcpClient()) {
                backend.Connect(IPAddress.Loopback, backendPort);
                NetworkStream remote = client.GetStream();
                NetworkStream local = backend.GetStream();
                Thread upload = new Thread(delegate() { Copy(remote, local, client, backend); });
                upload.IsBackground = true;
                upload.Start();
                Copy(local, remote, backend, client);
                upload.Join();
            }
        } catch (SocketException) {
            client.Close();
        } finally {
            lock (waiting) { active--; Dispatch(); }
        }
    }
    public static void Main(string[] args) {
        backendPort = int.Parse(args[1]);
        TcpListener listener = new TcpListener(IPAddress.Any, int.Parse(args[0]));
        listener.ExclusiveAddressUse = true;
        listener.Start();
        using (Timer timer = new Timer(delegate { lock (waiting) { Expire(); } }, null, 250, 250)) {
            while (true) {
                TcpClient client = listener.AcceptTcpClient();
                lock (waiting) {
                    Expire();
                    if (waiting.Count >= WaitingLimit) { client.Close(); continue; }
                    waiting.Enqueue(new Pending { Client = client });
                    Dispatch();
                }
            }
        }
    }
}
'@
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $version = [BitConverter]::ToString($hash.ComputeHash($utf8.GetBytes($source))).Replace('-', '').Substring(0, 16)
    } finally { $hash.Dispose() }
    $queueExe = Join-Path $Directory "queue-$version.exe"
    if (-not (Test-Path -LiteralPath $queueExe)) {
        $sourcePath = Join-Path $Directory 'queue.cs'
        [IO.File]::WriteAllText($sourcePath, $source, $utf8)
        $compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
        $pending = Join-Path $Directory 'queue-build.exe'
        & $compiler /nologo /target:exe /optimize+ "/out:$pending" $sourcePath | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not build the TCP queue with the Windows .NET Framework compiler.' }
        [IO.File]::Move($pending, $queueExe)
    }
    return $queueExe
}

function Stop-RunningProxyTask($Task) {
    if (-not $Task -or $Task.State -ne 'Running') { return }
    $name = $Task.TaskName
    Stop-ScheduledTask -TaskName $name
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while ((Get-ScheduledTask -TaskName $name).State -eq 'Running') {
        if ([DateTime]::UtcNow -ge $deadline) { throw "Timed out stopping $name." }
        Start-Sleep -Milliseconds 250
    }
}

function Start-ProxyTask($Name, $Program, $Arguments, $Address, $Port, $Directory) {
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if (-not $task -or $task.Actions[0].Execute -ine $Program -or $task.Actions[0].Arguments -cne $Arguments) {
        Stop-RunningProxyTask $task
        $action = New-ScheduledTaskAction -Execute $Program -Argument $Arguments -WorkingDirectory $Directory
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $account = ([Security.Principal.SecurityIdentifier]'S-1-5-19').Translate([Security.Principal.NTAccount]).Value
        $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType ServiceAccount
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    }
    if ((Get-ScheduledTask -TaskName $Name).State -ne 'Running') { Start-ScheduledTask -TaskName $Name }
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $socket = Get-NetTCPConnection -State Listen -LocalAddress $Address -LocalPort $Port -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($socket -and (Get-Process -Id $socket.OwningProcess -ErrorAction SilentlyContinue).Path -eq $Program) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Task $Name did not listen on ${Address}:$Port (task result: $((Get-ScheduledTaskInfo -TaskName $Name).LastTaskResult))."
}

function Install-RemoteProxy {
    $taskName = 'RandomMixedProxy-Remote'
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
        $exe = Get-GostExecutable $directory
        $configPath = Join-Path $directory 'gost.json'
        if (-not (Test-Path -LiteralPath $configPath)) {
            $port = Get-RandomFreePort ([Net.IPAddress]::Any)
            $temporaryConfig = "$configPath.new"
            Write-ProxyConfig $temporaryConfig '0.0.0.0' $port ('u' + (New-RandomHex 6)) (New-RandomHex 16)
            [IO.File]::Move($temporaryConfig, $configPath)
        }
        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $service = $config.services[0]
        if ($service.addr -notmatch '^0\.0\.0\.0:(\d+)$' -or
            -not $service.handler.auth.username -or -not $service.handler.auth.password) {
            throw "Invalid persistent proxy configuration: $configPath"
        }
        $port = [int]$Matches[1]
        $queueExe = Get-QueueExecutable $directory
        # Keep the original config as the public endpoint record and rollback source.
        $backendConfig = Join-Path $directory 'gost-loopback.json'
        if (Test-Path -LiteralPath $backendConfig) {
            $backend = Get-Content -LiteralPath $backendConfig -Raw | ConvertFrom-Json
            if ($backend.services[0].addr -notmatch '^127\.0\.0\.1:(\d+)$') { throw "Invalid backend address: $backendConfig" }
            $backendPort = [int]$Matches[1]
        } else {
            do { $backendPort = Get-RandomFreePort ([Net.IPAddress]::Loopback) } while ($backendPort -eq $port)
        }
        $service.addr = "127.0.0.1:$backendPort"
        # The entry point owns all forwarding slots, including during TCP teardown.
        $service.PSObject.Properties.Remove('climiter')
        $backendText = $config | ConvertTo-Json -Depth 100
        $backendTask = "$taskName-Backend"
        if (-not (Test-Path -LiteralPath $backendConfig)) {
            [IO.File]::WriteAllText("$backendConfig.new", $backendText, $utf8)
            [IO.File]::Move("$backendConfig.new", $backendConfig)
        } elseif ([IO.File]::ReadAllText($backendConfig) -cne $backendText) {
            $runningBackend = Get-ScheduledTask -TaskName $backendTask -ErrorAction SilentlyContinue
            Stop-RunningProxyTask $runningBackend
            [IO.File]::WriteAllText("$backendConfig.new", $backendText, $utf8)
            [IO.File]::Replace("$backendConfig.new", $backendConfig, "$backendConfig.bak")
        }
        Start-ProxyTask $backendTask $exe ('-C "{0}"' -f $backendConfig) '127.0.0.1' $backendPort $directory
        $oldTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        $restoreLegacy = $oldTask -and $oldTask.Actions[0].Execute -ieq $exe -and $oldTask.State -eq 'Running'
        try {
            Start-ProxyTask $taskName $queueExe "$port $backendPort" '0.0.0.0' $port $directory
            $ruleSettings = @{
                Name = $taskName
                Enabled = 'True'
                Direction = 'Inbound'
                Action = 'Allow'
                Profile = 'Any'
                RemoteAddress = 'Any'
                Protocol = 'TCP'
                LocalPort = $port
                Program = $queueExe
            }
            if (Get-NetFirewallRule -Name $taskName -ErrorAction SilentlyContinue) {
                Set-NetFirewallRule @ruleSettings
            } else {
                New-NetFirewallRule @ruleSettings -DisplayName $taskName | Out-Null
            }
        } catch {
            if ($restoreLegacy) {
                Write-Warning 'Restoring the previous public listener.'
                Start-ProxyTask $taskName $exe ('-C "{0}"' -f $configPath) '0.0.0.0' $port $directory
            }
            throw
        }
        Write-Host "Background proxy ready (10 active, 100 queue slots, 15s queue timeout). Startup task: $taskName"
        $addresses = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue |
            Where-Object { $_.NetAdapter.Status -eq 'Up' } |
            Sort-Object { if ($_.IPv4DefaultGateway) { 0 } else { 1 } } |
            ForEach-Object { $_.IPv4Address } |
            Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^(127\.|169\.254\.|0\.)' } |
            Select-Object -ExpandProperty IPAddress -Unique)
        $auth = $service.handler.auth
        Write-Host 'HTTP / SOCKS5 (IP:port:username:password):'
        if (-not $addresses.Count) {
            Write-Warning 'Could not determine the host IPv4 address. Replace SERVER_IP with its reachable address.'
            $addresses = @('SERVER_IP')
        }
        foreach ($address in $addresses) {
            Write-Host ("{0}:{1}:{2}:{3}" -f $address, $port, $auth.username, $auth.password)
        }
        Write-Host "For access through NAT, use the mapped public IP and port. Allow TCP $port in your cloud firewall/router if needed."
        Write-Host "Credentials: $configPath"
    } finally {
        $lock.Dispose()
    }
}

try {
    if ($env:OS -ne 'Windows_NT') { throw 'This launcher requires Windows.' }
    if ($InstallRemote) {
        if ($PSBoundParameters.ContainsKey('ListenAddress') -or $PSBoundParameters.ContainsKey('AllowedRemoteAddress') -or $OpenFirewall) {
            throw 'Use -InstallRemote alone for the persistent remote proxy.'
        }
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run -InstallRemote from an Administrator PowerShell window.'
        }
        Install-RemoteProxy
        return
    }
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
