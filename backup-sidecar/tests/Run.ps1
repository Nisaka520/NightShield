# Run this script in a dedicated PowerShell 7 session. No service is installed.
[CmdletBinding()]
param([switch]$Offline)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lab = Join-Path $root '.lab'
$previous = @{}
foreach ($name in 'TEMP','TMP','CARGO_HOME','CARGO_TARGET_DIR','CARGO_INCREMENTAL','PYTHONDONTWRITEBYTECODE','CARGO_ENCODED_RUSTFLAGS') {
    $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
function Invoke-CheckedBuild([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed ($LASTEXITCODE)" }
}
Push-Location -LiteralPath $root
try {
    foreach ($exe in 'python','pwsh','par2','sha256sum','restic','rest-server','cargo') {
        Get-Command -Name $exe -CommandType Application -ErrorAction Stop | Out-Null
    }
    New-Item -ItemType Directory -Path "$lab\tmp","$lab\cargo" -Force | Out-Null
    $env:TEMP = $env:TMP = "$lab\tmp"
    $env:CARGO_HOME = "$lab\cargo"
    $env:CARGO_TARGET_DIR = "$root\paper-kit\target"
    $env:CARGO_INCREMENTAL = '0'
    $env:PYTHONDONTWRITEBYTECODE = '1'
    Invoke-CheckedBuild 'python' @('-I','-B','-X','utf8','tests/test_sidecar.py')
    Set-Location -LiteralPath "$root\paper-kit"
    $options = @('--locked')
    if ($Offline) { $options += '--offline' }
    Invoke-CheckedBuild 'cargo' @('fmt','--check')
    Invoke-CheckedBuild 'cargo' (@('clippy') + $options + @('--all-targets','--','-D','warnings'))
    Invoke-CheckedBuild 'cargo' (@('test') + $options)
    if ($IsWindows) {
        $env:CARGO_ENCODED_RUSTFLAGS = @(
            '-Ctarget-feature=+crt-static'
            '-Clink-arg=/DEBUG:NONE'
            "--remap-path-prefix=$env:USERPROFILE=host"
            "--remap-path-prefix=$root=sidecar"
        ) -join [char]31
    }
    Invoke-CheckedBuild 'cargo' (@('build','--release') + $options)
    Get-FileHash -LiteralPath 'target\release\uv-paper.exe' -Algorithm SHA256
} finally {
    Pop-Location
    foreach ($name in $previous.Keys) {
        if ($null -eq $previous[$name]) { Remove-Item -LiteralPath Env:$name -ErrorAction SilentlyContinue } else { [Environment]::SetEnvironmentVariable($name,$previous[$name],'Process') }
    }
}
