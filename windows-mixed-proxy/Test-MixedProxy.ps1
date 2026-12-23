#requires -Version 5.1
# Run in a clean Windows PowerShell session. Exercise the real installer logic
# without downloading GOST, installing tasks, or changing the firewall.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'Start-MixedProxy.ps1'
$parseErrors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw ($parseErrors.Message -join ', ') }
foreach ($item in $tree.EndBlock.Statements) {
    if ($item -is [Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($item.Extent.Text))
    }
}

function Assert-True($Result, $Message) { if (-not $Result) { throw $Message } }
function Get-GostExecutable($Directory) { Join-Path $Directory 'gost.exe' }
function Get-NetIPConfiguration {}
function Write-Host {}
function Read-Host { $answers.Dequeue() }
function Get-ScheduledTask($TaskName, $TaskPath) { $tasks[$TaskName] }
function Register-ScheduledTask($TaskName, $Action, $Trigger, $Settings, $Principal) {
    Assert-True ($Trigger.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger') 'No boot trigger'
    Assert-True ($Action.Arguments -match '^-C ".+\.json"$') 'Expected a config file argument'
    $tasks.Add($TaskName, [pscustomobject]@{ State = 'Ready'; Actions = @($Action); Triggers = @($Trigger) })
}
function Start-ScheduledTask($TaskName) {
    $task = $tasks[$TaskName]
    Assert-True ($task.State -eq 'Ready') 'Unexpected restart'
    $task.State = 'Running'
    $action = $task.Actions[0]
    $config = [IO.File]::ReadAllText($action.Arguments.Split('"')[1]) | ConvertFrom-Json
    $port = [int]$config.services[0].addr.Split(':')[1]
    $listeners.Add($port, [pscustomobject]@{
        ExecutablePath = $action.Execute
        CommandLine = ('"{0}" {1}' -f $action.Execute, $action.Arguments)
    })
}
function Set-ScheduledTask { throw 'Unexpected startup task modification' }
function Enable-ScheduledTask { throw 'Unexpected task enable' }
function Get-NetTCPConnection($LocalPort) {
    if ($listeners.ContainsKey($LocalPort)) { [pscustomobject]@{ OwningProcess = $LocalPort } }
}
function Get-CimInstance($ClassName, $Filter) { $listeners[[int]$Filter.Split('=')[1]] }
function Get-NetFirewallRule($Name) { $rules[$Name] }
function New-NetFirewallRule($Name, $LocalPort) { $rules.Add($Name, $LocalPort) }
function Set-NetFirewallRule($Name, $LocalPort) {
    Assert-True ($rules[$Name] -eq $LocalPort) 'Firewall port changed on rerun'
}
function Get-ConfigHashes {
    (Get-ChildItem -LiteralPath $root -Filter '*.json' | Sort-Object Name | Get-FileHash).Hash -join ','
}

$root = Join-Path ([IO.Path]::GetTempPath()) ("Mixed Proxy " + [guid]::NewGuid())
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$utf8 = New-Object System.Text.UTF8Encoding($false)
$tasks = @{}
$rules = @{}
$listeners = @{}
$answers = New-Object System.Collections.Queue
try {
    [void][IO.Directory]::CreateDirectory($root)
    foreach ($inputText in @('', '', '0', '-1', '1.2', '50001', 'bad', ' 3 ')) { $answers.Enqueue($inputText) }
    Assert-True ((Read-ProxyCount 0 1) -eq 1) 'Wrong first-install default'
    Assert-True ((Read-ProxyCount 4 4) -eq 4) 'Enter should keep existing proxies'
    Assert-True ((Read-ProxyCount 1 1) -eq 3 -and $answers.Count -eq 0) 'Prompt validation failed'
    Write-Output 'PASS prompt defaults and invalid input'

    $bind = [scriptblock]::Create($tree.ParamBlock.Extent.Text + [Environment]::NewLine + 'return $Count')
    Assert-True ((& $bind -InstallRemote -Count 3) -eq 3) 'Explicit count did not bind'
    foreach ($invalid in @(0, -1, 50001)) {
        $rejected = $false
        try { & $bind -InstallRemote -Count $invalid | Out-Null } catch { $rejected = $true }
        Assert-True $rejected 'Invalid explicit count accepted'
    }
    Write-Output 'PASS parameter binding and invalid counts'

    Install-ProxySet $root 1
    $first = Join-Path $root 'gost.json'
    $hash = (Get-FileHash $first).Hash
    Assert-True ($tasks.ContainsKey('RandomMixedProxy-Remote')) 'Original task name changed'
    Install-ProxySet $root 3
    Assert-True ((Get-FileHash $first).Hash -eq $hash) 'Original configuration changed'
    $all = @(Get-PersistentProxies $root)
    Assert-True ($all.Count -eq 3 -and $tasks.Count -eq 3 -and $rules.Count -eq 3) 'Expected 3 instances'
    Assert-True (@($all.Port | Sort-Object -Unique).Count -eq 3) 'Duplicate port'
    Assert-True (@($all.Auth.username | Sort-Object -Unique).Count -eq 3) 'Duplicate username'
    Assert-True (@($all.Auth.password | Sort-Object -Unique).Count -eq 3) 'Duplicate password'
    Write-Output 'PASS 1 -> 3, distinct ports and credentials, boot triggers and rules'

    $hashes = Get-ConfigHashes
    Install-ProxySet $root 3
    Install-ProxySet $root 1
    Assert-True ((Get-ConfigHashes) -eq $hashes) 'Repeat or smaller target modified existing files'
    $listeners.Remove($rules['RandomMixedProxy-Remote-2'])
    $tasks.Remove('RandomMixedProxy-Remote-2')
    $rules.Remove('RandomMixedProxy-Remote-2')
    Install-ProxySet $root 3
    Assert-True ($rules.Count -eq 3 -and $listeners.Count -eq 3) 'Missing rule was not restored'
    Assert-True ($tasks.Count -eq 3 -and (Get-ConfigHashes) -eq $hashes) 'Task repair modified existing files'
    Write-Output 'PASS 3 -> 3, 3 -> 1 and missing task and firewall repair'

    $bad = Join-Path $root 'gost-4.json'
    [IO.File]::WriteAllText($bad, '{invalid', $utf8)
    $rejected = $false
    try { Install-ProxySet $root 5 } catch { $rejected = $_.Exception.Message -like 'Cannot read proxy configuration:*' }
    Assert-True ($rejected -and $tasks.Count -eq 3 -and [IO.File]::ReadAllText($bad) -eq '{invalid') 'Corrupt config not protected'
    Write-Output 'PASS corrupt configuration preserved'
} finally {
    $random.Dispose()
    Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue
}
