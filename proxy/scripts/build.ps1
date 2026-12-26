# Windows PowerShell 5.1 and PowerShell 7. Run from any directory.
$ErrorActionPreference = 'Stop'
$base = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$target = Join-Path $base 'target'
$triple = 'x86_64-pc-windows-msvc'
$saved = @{}
foreach ($name in @('CARGO_HOME','CARGO_TARGET_DIR','CARGO_ENCODED_RUSTFLAGS','TEMP','TMP')) {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
Push-Location -LiteralPath $base
try {
    $env:CARGO_HOME = Join-Path $target 'cargo-home'
    $env:CARGO_TARGET_DIR = $target
    $env:TEMP = Join-Path $target 'tmp'
    $env:TMP = $env:TEMP
    New-Item -ItemType Directory -Path $env:TEMP, $env:CARGO_HOME -Force | Out-Null

    $dump = Get-Command dumpbin.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
    if (!$dump) {
        $vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
        $dump = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' |
            Sort-Object -Descending | Select-Object -First 1
    }
    if (!$dump) { throw 'MSVC dumpbin not found.' }

    $repo = Split-Path -Parent $base
    $sysroot = & rustc --print sysroot
    if ($LASTEXITCODE -ne 0) { throw 'Rust toolchain unavailable.' }
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        '-Ctarget-feature=+crt-static',
        '-Cdebuginfo=0',
        '-Clink-arg=/Brepro',
        "--remap-path-prefix=$sysroot=/toolchain",
        "--remap-path-prefix=$repo=/src",
        "--remap-path-prefix=$env:CARGO_HOME=/cargo"
    ) -join [char]31
    & cargo build --locked --release --no-default-features --target $triple --bin usbvault-proxy
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed.' }
    $exe = Join-Path $target "$triple\release\usbvault-proxy.exe"
    $imports = & $dump /nologo /dependents $exe
    if ($LASTEXITCODE -ne 0) { throw 'dumpbin failed.' }
    $names = @($imports | ForEach-Object {
        if ($_ -match '^\s*(\S+\.dll)\s*$') { $Matches[1] }
    })
    if (!$names.Count) { throw 'No imports parsed.' }
    Write-Output ("PE imports: " + ($names -join ', '))
    $allowed = @('kernel32.dll','ntdll.dll','user32.dll','advapi32.dll','bcrypt.dll',
        'bcryptprimitives.dll','ws2_32.dll','userenv.dll','wtsapi32.dll','secur32.dll',
        'ole32.dll','shell32.dll','iphlpapi.dll','crypt32.dll','psapi.dll','dbghelp.dll')
    foreach ($lib in $names) {
        if ($lib -notin $allowed -and $lib -notmatch '^api-ms-win-(core|security|eventing)-[\w-]+\.dll$') {
            throw "Unexpected dynamic dependency: $lib"
        }
    }
    $bytes = [IO.File]::ReadAllBytes($exe)
    $text = [Text.Encoding]::UTF8.GetString($bytes)
    $wide = [Text.Encoding]::Unicode.GetString($bytes)
    $odd = [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1)
    foreach ($path in @($repo, $sysroot, $env:CARGO_HOME)) {
        foreach ($needle in @($path, $path.Replace('\','/'))) {
            foreach ($view in @($text, $wide, $odd)) {
                if ($view.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    throw 'Local build path found in executable.'
                }
            }
        }
    }
    if ($text -match '(?i)[a-z]:[\\/]Users[\\/]|[a-z]:[\\/][^:\x00\r\n]{1,200}\.pdb\b') {
        throw 'Unmapped user or PDB path found.'
    }
    Write-Output "Verified static CRT, Windows imports and remapped paths: $exe"
} finally {
    foreach ($name in $saved.Keys) {
        if ($null -eq $saved[$name]) { Remove-Item -LiteralPath Env:$name -ErrorAction SilentlyContinue } else { [Environment]::SetEnvironmentVariable($name,$saved[$name],'Process') }
    }
    Pop-Location
}
