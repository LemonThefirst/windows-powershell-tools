& {
    $ErrorActionPreference = 'Stop'

    # 查找 Chrome
    $chrome = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe"
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    ) | Where-Object {
        Test-Path -LiteralPath $_ -PathType Leaf
    } | Select-Object -First 1

    if (-not $chrome) {
        throw '未找到 Chrome，请先将 $chrome 设置为 chrome.exe 的完整路径。'
    }

    # 交互输入：可粘贴一行或多行，单独输入 END 结束
    Write-Host ''
    Write-Host '请粘贴名称列表，支持 Tab、空格、换行、逗号或分号分隔。' -ForegroundColor Cyan
    Write-Host '输入完成后，单独输入 END 并回车，开始创建。' -ForegroundColor Yellow

    $inputLines = [System.Collections.Generic.List[string]]::new()
    while ($true) {
        $line = Read-Host '名称 / END'
        if ($line.Trim() -ieq 'END') { break }
        if (-not [string]::IsNullOrWhiteSpace($line)) {
            $inputLines.Add($line)
        }
    }

    # 按输入顺序去重，不区分大小写
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $names = @(
        (($inputLines -join "`n") -split '[\s,;，；]+') |
            Where-Object { $_ -and $seen.Add($_) }
    )

    if ($names.Count -eq 0) {
        Write-Host '没有输入名称，已结束。'
        return
    }

    # 使用 Chrome 稳定版的常规数据目录
    $userDataDir = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'
    $desktop = [Environment]::GetFolderPath('Desktop')
    if ([string]::IsNullOrWhiteSpace($desktop)) {
        throw '无法获取桌面路径。'
    }
    [void][System.IO.Directory]::CreateDirectory($desktop)

    $shell = New-Object -ComObject WScript.Shell
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $launchItems = [System.Collections.Generic.List[object]]::new()
    $created = 0
    $reused = 0

    try {
        foreach ($name in $names) {
            # 固定标识：相同名称始终对应同一份资料，与输入顺序无关
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($name.ToUpperInvariant())
            $hash = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
            $profileId = $hash.Substring(0, 20)
            $profileDir = "ScriptLocal-$profileId"
            $profilePath = Join-Path $userDataDir $profileDir

            # 仅在全新目录中设置初始显示名称
            if (-not (Test-Path -LiteralPath $profilePath)) {
                [void][System.IO.Directory]::CreateDirectory($profilePath)
                $preferences = @{
                    profile = @{
                        name = $name
                        using_default_name = $false
                    }
                } | ConvertTo-Json -Depth 4

                [System.IO.File]::WriteAllText(
                    (Join-Path $profilePath 'Preferences'),
                    $preferences,
                    $utf8
                )
                $created++
            } else {
                $reused++
            }

            # 快捷方式采用输入名称；特殊字符、过长名称另加标识
            $safeName = ($name -replace '[<>:"/\\|?*\x00-\x1F]', '_').TrimEnd([char[]]' .')
            if ($safeName.Length -gt 80) {
                $safeName = $safeName.Substring(0, 80)
            }
            if ($safeName -cne $name) {
                $safeName = "$safeName-$profileId"
            }

            $launchArgs = @(
                "--user-data-dir=`"$userDataDir`""
                "--profile-directory=`"$profileDir`""
                '--no-first-run'
                '--no-default-browser-check'
                '--new-window'
                'about:blank'
            ) -join ' '

            $shortcutPath = Join-Path $desktop "Chrome - $safeName.lnk"
            $shortcut = $shell.CreateShortcut($shortcutPath)
            if ((Test-Path -LiteralPath $shortcutPath) -and
                (($shortcut.TargetPath -ine $chrome) -or
                 ($shortcut.Arguments -cne $launchArgs))) {
                throw "桌面已有指向其他目标的同名快捷方式，请先改名后重试：$shortcutPath"
            }

            $shortcut.TargetPath = $chrome
            $shortcut.Arguments = $launchArgs
            $shortcut.WorkingDirectory = Split-Path -Parent $chrome
            $shortcut.IconLocation = "$chrome,0"
            $shortcut.Description = "Chrome 本地资料：$name"
            $shortcut.Save()

            $launchItems.Add([pscustomobject]@{
                Name = $name
                Arguments = $launchArgs
            })
            Write-Host "已准备：$name"
        }
    } finally {
        $sha256.Dispose()
    }

    # 全部准备完成后，再依次打开
    foreach ($item in $launchItems) {
        Start-Process -FilePath $chrome -ArgumentList $item.Arguments
        Write-Host "已发送启动请求：$($item.Name)"
        Start-Sleep -Milliseconds 800
    }

    Write-Host "`n完成：新建 $created 个，复用 $reused 个，共处理 $($names.Count) 个名称。" -ForegroundColor Green
    Write-Host '以后双击桌面上对应的 Chrome 快捷方式即可打开。'
}
