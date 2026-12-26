# 夜盾（NightShield）AI Harness 零接触入口脚本（权威源码，兼容 Windows PowerShell 5.1 与 PowerShell 7）
# 用法：
#   .\nightshield-harness.ps1 status
#   .\nightshield-harness.ps1 proxy
#   .\nightshield-harness.ps1 ingest --group <组> --title <标题> [...]  (密钥从 stdin 管道传入)
#   .\nightshield-harness.ps1 exec -- <exe程序> [公开参数...]

$script:prevConsoleEncoding = $null
$script:hasPrevConsoleEncoding = $false
try {
    $script:prevConsoleEncoding = [Console]::OutputEncoding
    $script:hasPrevConsoleEncoding = $true
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
    # 无交互控制台或宿主不允许修改 OutputEncoding 时安全忽略
}
$OutputEncoding = [System.Text.Encoding]::UTF8

function Restore-ConsoleEncoding {
    if ($script:hasPrevConsoleEncoding -and $null -ne $script:prevConsoleEncoding) {
        try {
            [Console]::OutputEncoding = $script:prevConsoleEncoding
        } catch {
        }
    }
}

function Assert-RegularFile {
    param([string]$Path, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "未找到普通文件 ${Label}：$Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer) {
        throw "${Label} 不是普通文件：$Path"
    }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "拒绝使用重解析点/符号链接 ${Label}：$Path"
    }
}

function Invoke-DongleUtf8 {
    param([string]$ExePath, [string[]]$DongleArgs)
    $saved = $null
    $hasSaved = $false
    try {
        $saved = [Console]::OutputEncoding
        $hasSaved = $true
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    } catch {
    }
    $proc = $null
    try {
        # Do not use the call operator here. When harness-status cold-starts the
        # daemon, a descendant that inherited PowerShell's stdout pipe can keep
        # that pipe open after the CLI child itself has exited.
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $ExePath
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.WorkingDirectory = (Split-Path -Parent $ExePath)
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
        $quoted = New-Object 'System.Collections.Generic.List[string]'
        foreach ($arg in $DongleArgs) {
            $quoted.Add((ConvertTo-NativeArgument -Arg ([string]$arg)))
        }
        $psi.Arguments = ($quoted.ToArray() -join ' ')
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -eq $proc) {
            return @{ Code = 1; Text = '' }
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        # The companion may spend 12 seconds waiting for a cold daemon,
        # plus the final IPC query. Keep a separate limit on pipe drainage.
        if (-not $proc.WaitForExit(22000)) {
            try { $proc.Kill() } catch {}
            return @{ Code = 124; Text = '' }
        }
        # A cold-started daemon must never hold the caller hostage. If an old
        # binary still inherited one of the pipes, abandon that read after a
        # bounded grace period and report a timeout to the caller.
        if (-not [System.Threading.Tasks.Task]::WaitAll(
            [System.Threading.Tasks.Task[]]@($stdoutTask, $stderrTask), 1000
        )) {
            return @{ Code = 124; Text = '' }
        }
        return @{
            Code = [int]$proc.ExitCode
            Text = [string]$stdoutTask.Result
        }
    } finally {
        if ($null -ne $proc) {
            try { $proc.Dispose() } catch {}
        }
        if ($hasSaved -and $null -ne $saved) {
            try {
                [Console]::OutputEncoding = $saved
            } catch {
            }
        }
    }
}

function Resolve-ExeApplication {
    param([string]$CommandName)
    if ([string]::IsNullOrWhiteSpace($CommandName)) {
        throw '目标程序名不能为空。'
    }
    $cmds = @(Get-Command -Name $CommandName -CommandType Application -ErrorAction SilentlyContinue)
    if ($cmds.Count -eq 0) {
        throw "仅允许直接执行 .exe 应用程序，已拒绝或未找到：$CommandName"
    }
    $selected = $null
    foreach ($c in $cmds) {
        $candidate = [string]$c.Path
        if ([string]::IsNullOrWhiteSpace($candidate)) {
            $candidate = [string]$c.Source
        }
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        $ext = [IO.Path]::GetExtension($candidate)
        if ([string]::Equals($ext, '.exe', [StringComparison]::OrdinalIgnoreCase)) {
            $selected = $candidate
            break
        }
    }
    if ($null -eq $selected) {
        throw "仅允许 .exe 应用程序，已拒绝脚本/批处理/cmdlet：$CommandName"
    }
    $full = [IO.Path]::GetFullPath($selected)
    Assert-RegularFile -Path $full -Label '目标程序'
    return $full
}

function ConvertTo-NativeArgument {
    param([string]$Arg)
    if ($null -eq $Arg -or $Arg.Length -eq 0) {
        return '""'
    }
    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    for ($i = 0; $i -lt $Arg.Length; $i++) {
        $ch = $Arg[$i]
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            if ($backslashes -gt 0) {
                [void]$sb.Append(('\' * ($backslashes * 2)))
                $backslashes = 0
            }
            [void]$sb.Append('\"')
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append(('\' * $backslashes))
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append(('\' * ($backslashes * 2)))
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Write-SafeProxyError {
    param([string]$FallbackReason, [object]$ParsedInfo)
    $reason = $FallbackReason
    if ($null -ne $ParsedInfo -and ($ParsedInfo.PSObject.Properties.Name -contains 'reason')) {
        $candidate = [string]$ParsedInfo.reason
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and $candidate.IndexOf('token', [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            $reason = $candidate
        }
    }
    $escaped = $reason.Replace('\', '\\').Replace('"', '\"').Replace("`r", ' ').Replace("`n", ' ')
    [Console]::Error.WriteLine("{`"ready`":false,`"reason`":`"$escaped`"}")
}

function Invoke-HarnessMain {
    param([string]$ScriptDir, [object[]]$RawArgs)

    $token = $null
    $info = $null
    $res = $null
    $psi = $null
    $envMap = $null
    $proc = $null
    $exitCode = 0

    try {
        $dongleExe = Join-Path $ScriptDir 'usbvault-dongle.exe'
        try {
            Assert-RegularFile -Path $dongleExe -Label 'usbvault-dongle.exe'
        } catch {
            [Console]::Error.WriteLine($_.Exception.Message)
            return 2
        }

        $mode = if ($RawArgs.Count -ge 1) { [string]$RawArgs[0] } else { 'status' }

        switch ($mode) {
            'status' {
                $res = Invoke-DongleUtf8 -ExePath $dongleExe -DongleArgs @('harness-status')
                if ($res.Code -eq 124) {
                    [Console]::Error.WriteLine('读取伴侣状态超时，请检查托盘伴侣后重试。')
                } elseif (-not [string]::IsNullOrEmpty($res.Text)) {
                    [Console]::Out.WriteLine($res.Text.TrimEnd())
                }
                $exitCode = $res.Code
            }
            'proxy' {
                $res = Invoke-DongleUtf8 -ExePath $dongleExe -DongleArgs @('harness-proxy')
                if (-not [string]::IsNullOrEmpty($res.Text)) {
                    [Console]::Out.WriteLine($res.Text)
                }
                $exitCode = $res.Code
            }
            'exec' {
                $idx = 1
                if ($RawArgs.Count -gt 1 -and [string]$RawArgs[1] -eq '--') {
                    $idx = 2
                }
                if ($RawArgs.Count -le $idx) {
                    [Console]::Error.WriteLine('用法：nightshield-harness.ps1 exec -- <exe程序> [参数...]')
                    return 2
                }

                $target = [string]$RawArgs[$idx]
                $targetArgs = @()
                if ($RawArgs.Count -gt ($idx + 1)) {
                    for ($i = $idx + 1; $i -lt $RawArgs.Count; $i++) {
                        $targetArgs += [string]$RawArgs[$i]
                    }
                }

                $exePath = $null
                try {
                    $exePath = Resolve-ExeApplication -CommandName $target
                } catch {
                    [Console]::Error.WriteLine($_.Exception.Message)
                    return 2
                }

                $res = Invoke-DongleUtf8 -ExePath $dongleExe -DongleArgs @('harness-proxy')
                if ($res.Code -ne 0 -or [string]::IsNullOrWhiteSpace($res.Text)) {
                    $maybeInfo = $null
                    if (-not [string]::IsNullOrWhiteSpace($res.Text)) {
                        try { $maybeInfo = $res.Text | ConvertFrom-Json } catch { $maybeInfo = $null }
                    }
                    Write-SafeProxyError -FallbackReason '零明文代理尚未就绪' -ParsedInfo $maybeInfo
                    $maybeInfo = $null
                    return 3
                }

                try {
                    $info = $res.Text | ConvertFrom-Json
                } catch {
                    Write-SafeProxyError -FallbackReason '解析代理端点响应失败' -ParsedInfo $null
                    return 3
                }
                $res = $null

                $token = if ($null -ne $info.token) { [string]$info.token } else { '' }
                $addr = if ($null -ne $info.addr) { [string]$info.addr } else { '' }
                if (-not $info.ready -or [string]::IsNullOrEmpty($addr) -or [string]::IsNullOrEmpty($token)) {
                    Write-SafeProxyError -FallbackReason '零明文代理未就绪或端点信息不完整' -ParsedInfo $info
                    return 3
                }

                if ($addr -notmatch '^127\.0\.0\.1:([1-9]\d{0,4})$') {
                    Write-SafeProxyError -FallbackReason '拒绝非回环或格式无效的代理地址' -ParsedInfo $null
                    return 3
                }
                $port = [int]$Matches[1]
                if ($port -lt 1 -or $port -gt 65535) {
                    Write-SafeProxyError -FallbackReason '拒绝越界的代理端口' -ParsedInfo $null
                    return 3
                }

                $routes = @()
                if ($null -ne $info.routes) {
                    $routes = @($info.routes | Where-Object { $null -ne $_ -and [string]$_ -ne '' })
                }

                $envMap = @{}
                $envMap['UVPX_TOKEN'] = $token

                if ($routes.Count -eq 1) {
                    $onlyRid = [string]$routes[0]
                    if ($onlyRid -notmatch '^[A-Za-z0-9_-]{1,48}$') {
                        Write-SafeProxyError -FallbackReason '拒绝格式无效的路由标识' -ParsedInfo $null
                        return 3
                    }
                    $envMap['UVPX_BASE_URL'] = "http://$addr/r/$onlyRid"
                }

                $seenUpperKeys = @{}
                $openaiMapped = $false
                $anthropicMapped = $false
                $geminiMapped = $false
                $openaiNoV1 = ([string]$env:UVPX_OPENAI_NO_V1 -eq '1')

                foreach ($r in $routes) {
                    $rid = [string]$r
                    if ($rid -notmatch '^[A-Za-z0-9_-]{1,48}$') {
                        Write-SafeProxyError -FallbackReason '拒绝格式无效的路由标识' -ParsedInfo $null
                        return 3
                    }

                    $upper = $rid.ToUpperInvariant().Replace('-', '_')
                    $upperKey = "UVPX_BASE_URL_$upper"
                    if ($seenUpperKeys.ContainsKey($upperKey) -and $seenUpperKeys[$upperKey] -ne $rid) {
                        Write-SafeProxyError -FallbackReason '检测到路由环境变量名碰撞（- 与 _ 归一化冲突）' -ParsedInfo $null
                        return 3
                    }
                    $seenUpperKeys[$upperKey] = $rid

                    $routeUrl = "http://$addr/r/$rid"
                    $envMap[$upperKey] = $routeUrl

                    $lower = $rid.ToLowerInvariant()
                    $isAnthropic = $lower.Contains('anthropic') -or $lower.Contains('claude')
                    $isOpenAi = (
                        $lower.Contains('openai') -or
                        $lower.Contains('gpt') -or
                        $lower.Contains('deepseek') -or
                        $lower.Contains('openrouter') -or
                        $lower.Contains('newapi') -or
                        $lower.Contains('oneapi') -or
                        $lower.Contains('siliconflow') -or
                        $lower.Contains('qwen') -or
                        $lower.Contains('dashscope') -or
                        $lower.Contains('moonshot') -or
                        $lower.Contains('kimi') -or
                        $lower.Contains('zhipu') -or
                        $lower.Contains('glm') -or
                        $lower.Contains('groq') -or
                        $lower.Contains('xai') -or
                        $lower.Contains('together') -or
                        $lower.Contains('fireworks') -or
                        $lower.Contains('relay')
                    )
                    $isGemini = $lower.Contains('gemini')

                    # 互斥判断：避免 claude-relay 等同时含 relay 的路由被误映射到 OpenAI 变量
                    if ($isAnthropic) {
                        if (-not $anthropicMapped) {
                            $envMap['ANTHROPIC_BASE_URL'] = $routeUrl
                            $envMap['ANTHROPIC_API_KEY'] = $token
                            $envMap['ANTHROPIC_AUTH_TOKEN'] = $token
                            $anthropicMapped = $true
                        }
                    } elseif ($isOpenAi) {
                        if (-not $openaiMapped) {
                            $openaiBase = if ($openaiNoV1) { $routeUrl } else { "$routeUrl/v1" }
                            $envMap['OPENAI_BASE_URL'] = $openaiBase
                            $envMap['OPENAI_API_KEY'] = $token
                            $openaiMapped = $true
                        }
                    } elseif ($isGemini) {
                        if (-not $geminiMapped) {
                            $envMap['GOOGLE_GEMINI_BASE_URL'] = $routeUrl
                            $envMap['GEMINI_API_KEY'] = $token
                            $geminiMapped = $true
                        }
                    }
                }

                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $exePath
                $psi.UseShellExecute = $false
                $psi.RedirectStandardInput = $false
                $psi.RedirectStandardOutput = $false
                $psi.RedirectStandardError = $false
                if ($targetArgs.Count -gt 0) {
                    $escapedArgs = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($a in $targetArgs) {
                        $escapedArgs.Add((ConvertTo-NativeArgument -Arg $a))
                    }
                    $psi.Arguments = ($escapedArgs.ToArray() -join ' ')
                }

                foreach ($key in $envMap.Keys) {
                    $psi.EnvironmentVariables[[string]$key] = [string]$envMap[$key]
                }

                $proc = [System.Diagnostics.Process]::Start($psi)
                if ($null -eq $proc) {
                    [Console]::Error.WriteLine('启动目标子进程失败。')
                    return 1
                }
                $proc.WaitForExit()
                $exitCode = [int]$proc.ExitCode
            }
            'ingest' {
                $ingestArgs = New-Object 'System.Collections.Generic.List[string]'
                $ingestArgs.Add('ingest')
                for ($i = 1; $i -lt $RawArgs.Count; $i++) {
                    $ingestArgs.Add((ConvertTo-NativeArgument -Arg ([string]$RawArgs[$i])))
                }
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $dongleExe
                $psi.Arguments = ($ingestArgs.ToArray() -join ' ')
                $psi.UseShellExecute = $false
                $psi.RedirectStandardInput = $true
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $false
                $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8

                $proc = [System.Diagnostics.Process]::Start($psi)
                if ($null -eq $proc) {
                    [Console]::Error.WriteLine('{"ok":false,"reason":"无法启动盲录进程"}')
                    return 1
                }
                $inBuf = New-Object byte[] 8196
                try {
                    $stdinStream = [Console]::OpenStandardInput()
                    $total = 0
                    while ($total -lt $inBuf.Length) {
                        $n = $stdinStream.Read($inBuf, $total, $inBuf.Length - $total)
                        if ($n -le 0) { break }
                        $total += $n
                    }
                    if ($total -gt 0) {
                        $proc.StandardInput.BaseStream.Write($inBuf, 0, $total)
                        $proc.StandardInput.BaseStream.Flush()
                    }
                } finally {
                    [Array]::Clear($inBuf, 0, $inBuf.Length)
                    try { $proc.StandardInput.Close() } catch {}
                }
                $outText = $proc.StandardOutput.ReadToEnd().Trim()
                $proc.WaitForExit()
                if (-not [string]::IsNullOrEmpty($outText)) {
                    [Console]::Out.WriteLine($outText)
                }
                $exitCode = [int]$proc.ExitCode
            }
            default {
                [Console]::Error.WriteLine('用法：nightshield-harness.ps1 status | proxy | ingest --group <组> --title <标题> | exec -- <exe程序> [参数...]')
                $exitCode = 2
            }
        }
    } finally {
        if ($null -ne $proc) {
            try { $proc.Dispose() } catch {}
            $proc = $null
        }
        if ($null -ne $psi) {
            try { $psi.EnvironmentVariables.Clear() } catch {}
            $psi = $null
        }
        if ($null -ne $envMap) {
            try { $envMap.Clear() } catch {}
            $envMap = $null
        }
        $token = $null
        $info = $null
        $res = $null
        Restore-ConsoleEncoding
    }

    return $exitCode
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$finalCode = Invoke-HarnessMain -ScriptDir $scriptDir -RawArgs $args
exit $finalCode
