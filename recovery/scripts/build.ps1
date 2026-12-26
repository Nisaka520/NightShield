[CmdletBinding()]
param([switch]$Offline,[switch]$Test)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/env.ps1"
Push-Location $root
try {
    & "$PSScriptRoot/native.ps1" -Offline:$Offline
    if (!$Offline) {
        & cargo fetch --locked --target x86_64-pc-windows-msvc
        if ($LASTEXITCODE) { throw 'Cargo fetch failed' }
    }
    if ($Test) {
        & cargo fmt --all -- --check
        if ($LASTEXITCODE) { throw 'Format check failed' }
        & cargo clippy --offline --locked --release --all-targets -- -D warnings
        if ($LASTEXITCODE) { throw 'Clippy failed' }
        & cargo test --offline --locked --release -- --test-threads=1
        if ($LASTEXITCODE) { throw 'Tests failed' }
        & "$PSScriptRoot/interop_check.ps1" -SelfTest
    }
    & cargo build --offline --locked --release --bin usbvault-recover
    if ($LASTEXITCODE) { throw 'Build failed' }
    $exe = Join-Path $env:CARGO_TARGET_DIR 'release\usbvault-recover.exe'
    $deps = & dumpbin.exe /nologo /dependents $exe
    if ($LASTEXITCODE) { throw 'Cannot inspect executable imports' }
    $dlls = @($deps | ForEach-Object { if ($_ -match '^\s+(\S+\.dll)\s*$') { $Matches[1] } } | Sort-Object -Unique)
    if (!$dlls.Count) { throw 'Empty import list' }
    foreach ($dll in $dlls) {
        if ($dll -notmatch '^(kernel32|ntdll|advapi32|bcryptprimitives|bcrypt|powrprof|user32|api-ms-win-[a-z0-9-]+)\.dll$') {
            throw "Unexpected DLL $dll"
        }
    }
    Write-Host ($dlls -join ', ')
    Copy-Item -LiteralPath THIRD_PARTY.txt -Destination (Split-Path -Parent $exe) -Force
    Get-FileHash -Algorithm SHA256 -LiteralPath $exe | Format-List
} finally { Pop-Location }
