[CmdletBinding()]
param([switch]$Test)
$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $workspace 'scripts\release-checks.ps1')
$target = 'x86_64-pc-windows-msvc'
$vars = @('CARGO_TARGET_DIR','CARGO_BUILD_BUILD_DIR','CARGO_RESOLVER_LOCKFILE_PATH','CARGO_ENCODED_RUSTFLAGS','TEMP','TMP')
$previous = @{}
foreach ($name in $vars) { $previous[$name] = [Environment]::GetEnvironmentVariable($name,'Process') }
Push-Location -LiteralPath $PSScriptRoot
try {
    $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot 'target'
    $env:CARGO_BUILD_BUILD_DIR = $env:CARGO_TARGET_DIR
    $env:CARGO_RESOLVER_LOCKFILE_PATH = Join-Path $PSScriptRoot 'Cargo.lock'
    $env:TEMP = Join-Path $env:CARGO_TARGET_DIR 'build-tmp'
    $env:TMP = $env:TEMP
    [void][IO.Directory]::CreateDirectory($env:TEMP)
    if ($Test) {
        cargo fmt --all -- --check
        if ($LASTEXITCODE) { throw 'Format check failed' }
        cargo clippy --workspace --locked --offline --all-targets -- -D warnings
        if ($LASTEXITCODE) { throw 'Clippy failed' }
        cargo test --workspace --locked --offline --quiet
        if ($LASTEXITCODE) { throw 'Tests failed' }
    }
    $features = @(cargo tree --locked --offline --target $target -p usbvault --edges normal --prefix none --format '{p}|{f}')
    if ($LASTEXITCODE) {throw 'Feature check failed'}
    Assert-ProductionFeatures $features
    if (!($features -match '^ratatui v0\.29\.0\|$')) {throw 'Unexpected ratatui feature graph'}
    $flags = @(
        '-Ctarget-feature=+crt-static'
        '-Clink-arg=/DEBUG:NONE'
        '-Cdebuginfo=0'
        "--remap-path-prefix=$env:USERPROFILE=host"
        "--remap-path-prefix=$workspace=workspace"
    )
    if ($env:CARGO_HOME) { $flags += "--remap-path-prefix=$env:CARGO_HOME=cargo" }
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
    cargo build --release --locked --offline --target $target --bin usbvault
    if ($LASTEXITCODE) { throw 'Release failed' }
    $exe = Join-Path $env:CARGO_TARGET_DIR "$target\release\usbvault.exe"
    $tool = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($tool) { $dump = $tool.Source }
    else {
        $dump = (Get-ChildItem 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe' |
            Sort-Object FullName -Descending | Select-Object -First 1).FullName
    }
    if (!$dump) { throw 'Missing VS 2022 dumpbin' }
    $lines = & $dump /dependents $exe
    if ($LASTEXITCODE) { throw 'dumpbin failed' }
    $dlls = @($lines | ForEach-Object {
        if ($_ -match '^\s+(\S+\.dll)\s*$') { $Matches[1] }
    } | Sort-Object -Unique)
    Assert-ReleaseImports $dlls
    $data = [IO.File]::ReadAllBytes($exe)
    Assert-ReleaseImage $data -Workspace $workspace
    if ($data.Length -ge 1572864) { throw ("Release exceeds size budget: " + $data.Length) }
    & $exe --help | Out-Null
    if ($LASTEXITCODE) { throw 'Release smoke test failed' }
    Write-Host ('System DLLs: ' + ($dlls -join ', '))
    Write-Host ('Size: ' + $data.Length)
    Get-FileHash -LiteralPath $exe -Algorithm SHA256 | Format-List
} finally {
    foreach ($name in $vars) {
        if ($null -eq $previous[$name]) { Remove-Item -LiteralPath Env:$name -ErrorAction SilentlyContinue }
        else { [Environment]::SetEnvironmentVariable($name,$previous[$name],'Process') }
    }
    Pop-Location
}
