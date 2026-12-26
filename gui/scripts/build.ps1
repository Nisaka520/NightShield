# 兼容 Windows PowerShell 5.1 与 PowerShell 7，本地构建时不写入上层工作区。
[CmdletBinding()]
param([switch]$Test,[switch]$Offline,[switch]$Readers,[switch]$NoMirror,[switch]$SkipGuiStart)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$repo = Split-Path -Parent $root
$target = Join-Path $root 'target'
$names = @('CARGO_HOME','CARGO_TARGET_DIR','CARGO_BUILD_BUILD_DIR','CARGO_RESOLVER_LOCKFILE_PATH',
    'CARGO_ENCODED_RUSTFLAGS','TEMP','TMP')
$old = @{}
foreach ($n in $names) { $old[$n] = [Environment]::GetEnvironmentVariable($n) }
function Invoke-CheckedCargo([string[]] $Options) {
    & cargo @Options
    if ($LASTEXITCODE -ne 0) { throw "Cargo 步骤失败 $($Options[0])" }
}
function Test-NightShieldStart([string]$Image) {
    $argument = if ($SkipGuiStart) { '--help' } else { '--self-test' }
    $proc = Start-Process -FilePath $Image -ArgumentList $argument -WorkingDirectory $target -WindowStyle Hidden -PassThru
    try {
        if (!$proc.WaitForExit(30000)) {
            $proc.Kill()
            throw "GUI $argument 超时"
        }
        if ($proc.ExitCode -ne 0) { throw "GUI $argument 失败，退出码 $($proc.ExitCode)" }
    } finally { $proc.Dispose() }
}
Push-Location -LiteralPath $root
try {
    if ($env:CI) {
        if ($old['CARGO_HOME']) {
            $env:CARGO_HOME = $old['CARGO_HOME']
        } else {
            $env:CARGO_HOME = Join-Path $env:USERPROFILE '.cargo'
        }
    } else {
        $env:CARGO_HOME = Join-Path $target 'cargo-home'
    }
    $env:CARGO_TARGET_DIR = $target
    $env:CARGO_BUILD_BUILD_DIR = $target
    $env:CARGO_RESOLVER_LOCKFILE_PATH = Join-Path $root 'Cargo.lock'
    $env:TEMP = Join-Path $target 'tmp'
    $env:TMP = $env:TEMP
    foreach ($dir in @($env:TEMP,$env:CARGO_HOME)) { [IO.Directory]::CreateDirectory($dir) | Out-Null }
    $cfg = Join-Path $env:CARGO_HOME 'config.toml'
    if (!$NoMirror -and !$env:CI -and !(Test-Path -LiteralPath $cfg)) {
        @(
            '[source.crates-io]'
            "replace-with = 'ustc'"
            '[source.ustc]'
            "registry = 'sparse+https://mirrors.ustc.edu.cn/crates.io-index/'"
        ) | Set-Content -LiteralPath $cfg -Encoding ascii
    }
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        '-Ctarget-feature=+crt-static'
        "--remap-path-prefix=$root=/nightshield"
        "--remap-path-prefix=$repo=/src"
        "--remap-path-prefix=$HOME=/build"
    ) -join [char]31
    $compiler = & rustc -vV
    if ($LASTEXITCODE -or $compiler -notcontains 'host: x86_64-pc-windows-msvc') { throw '需要 x64 MSVC Rust 工具链' }
    $common = @('--locked','--quiet')
    if ($Offline) { $common += '--offline' }
    if ($Test) {
        Invoke-CheckedCargo @('fmt','--check')
        Invoke-CheckedCargo (@('clippy') + $common + @('--all-targets','--','-D','warnings'))
        Invoke-CheckedCargo (@('test') + $common)
    }
    Invoke-CheckedCargo (@('build','--release') + $common)
    if ($Readers) {
        & py -3.12 -I -B (Join-Path $PSScriptRoot 'check-readers.py')
        if ($LASTEXITCODE) { throw '恢复端互验失败' }
    }
    $image = Join-Path $target 'release\nightshield-gui.exe'
    $dump = (Get-Command dumpbin.exe -ErrorAction SilentlyContinue).Source
    if (!$dump) {
        $dump = Get-ChildItem 'C:\Program Files*\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe' |
            Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if (!$dump) { throw '缺少 VS 2022 dumpbin' }
    $deps = & $dump /nologo /dependents $image
    if ($LASTEXITCODE) { throw '无法读取导入表' }
    $imports = @($deps | ForEach-Object { if ($_ -match '^\s+([\w.-]+\.dll)\s*$') { $Matches[1] } })
    if (!$imports.Count) { throw '导入表为空' }
    foreach ($dll in $imports) {
        if ($dll -match '^(msvcr\d|vcruntime|msvcp\d|ucrtbase|api-ms-win-crt)' -or
           ($dll -notmatch '^(api|ext)-ms-win-' -and !(Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) $dll)))) {
            throw "发现需要复核的动态依赖 $dll"
        }
    }
    $bytes = [IO.File]::ReadAllBytes($image)
    foreach ($decoded in @([Text.Encoding]::UTF8.GetString($bytes),[Text.Encoding]::Unicode.GetString($bytes),
                            [Text.Encoding]::Unicode.GetString($bytes,1,$bytes.Length-1))) {
        if ($decoded.IndexOf($repo,[StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $decoded -match '[a-z]:[\\/]Users[\\/]|\.pdb\b|usbvault-interop|carry_vector|isolated-test\.exe') {
            throw '发布映像包含本机构建路径、调试引用或测试标记'
        }
    }
    Test-NightShieldStart $image
    $destination = Join-Path $root 'nightshield-gui.exe'
    $digest = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash
    if (Test-Path -LiteralPath $destination) {
        if ((Get-Item -LiteralPath $destination -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw '拒绝向链接写入发布文件'
        }
    }
    $stage = Join-Path $target ("publish-{0}.exe" -f [guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::Copy($image,$stage,$false)
        Move-Item -LiteralPath $stage -Destination $destination -Force
    } finally {
        if (Test-Path -LiteralPath $stage -PathType Leaf) {
            Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue
        }
    }
    if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne $digest) { throw '发布副本不一致' }
    Test-NightShieldStart $destination
    Write-Host "发布成功  $destination"
    Write-Host "系统导入  $($imports -join ', ')"
    Write-Host "大小  $($bytes.Length) 字节"
    Write-Host "SHA-256  $digest"
} finally {
    foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n,$old[$n]) }
    Pop-Location
}
