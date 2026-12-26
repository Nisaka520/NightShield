# Run from PowerShell. This script never fetches dependencies or writes to the parent workspace.
param([switch]$CheckManifest)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$target = Join-Path $PSScriptRoot 'target'
$release = Join-Path $target 'release'
$manifestPath = Join-Path $PSScriptRoot 'BUILD_MANIFEST.json'
$programs = @('cipher-lab.exe', 'lab-read.exe')

function Get-LabProfilePin {
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $bytes = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'profile.toml'))
    $normalized = $utf8.GetString($bytes).Replace("`r`n", "`n")
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes($normalized))).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
    $lines = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'profile.lock') -Encoding UTF8
    $pins = @($lines | Where-Object { $_ -cmatch "^LAB[0-9]{5} $digest$" })
    if ($pins.Count -ne 1) { throw 'PROFILE_FINGERPRINT does not match profile.lock' }
    return $pins[0]
}

function Get-LabHashes {
    $hashes = [ordered]@{}
    foreach ($file in 'Cargo.lock', 'profile.lock') {
        $hashes[$file] = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    foreach ($file in $programs) {
        $hashes[$file] = (Get-FileHash -LiteralPath (Join-Path $release $file) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    return $hashes
}

function Assert-LabManifest([string]$Path) {
    $record = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($record.schema -ne 1 -or "$($record.profile) $($record.PROFILE_FINGERPRINT)" -cne (Get-LabProfilePin)) {
        throw 'Manifest profile or schema mismatch'
    }
    # Use known paths only. Do not execute an unchecked binary or follow paths from JSON.
    $actual = Get-LabHashes
    foreach ($name in $actual.Keys) {
        if ($record.sha256.$name -isnot [string] -or $record.sha256.$name -cne $actual[$name]) {
            throw "SHA-256 mismatch for $name"
        }
    }
}

if ($CheckManifest) {
    Assert-LabManifest $manifestPath
    Write-Output 'BUILD_MANIFEST.json | profile, locks and both binaries | PASS'
    return
}

$cache = Join-Path $PSScriptRoot '.offline'
if (-not (Test-Path -LiteralPath (Join-Path $cache 'config.toml') -PathType Leaf)) {
    throw 'Local Cargo cache missing. See README.md for the offline prerequisites.'
}

$tmp = Join-Path $target 'tmp'
[void][System.IO.Directory]::CreateDirectory($tmp)

$settings = @{
    CARGO_HOME = $cache
    CARGO_TARGET_DIR = $target
    CARGO_NET_OFFLINE = 'true'
    RUSTUP_NO_UPDATE_CHECK = '1'
    CARGO_INCREMENTAL = '0'
    TEMP = $tmp
    TMP = $tmp
    TMPDIR = $tmp
}
$previous = @{}
Push-Location -LiteralPath $PSScriptRoot
try {
    foreach ($name in $settings.Keys) {
        $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $settings[$name], 'Process')
    }
    function Invoke-LabCargo {
        & cargo @args
        if ($LASTEXITCODE -ne 0) { throw "cargo $args failed with code $LASTEXITCODE" }
    }
    $pin = Get-LabProfilePin
    Invoke-LabCargo fmt --check
    Invoke-LabCargo clippy --frozen --all-targets '--' -D warnings
    Invoke-LabCargo test --frozen
    Invoke-LabCargo build --release --frozen --bins
    $hashes = Get-LabHashes
    foreach ($file in $programs) {
        $reported = & (Join-Path $release $file) --profile
        if ($LASTEXITCODE -ne 0 -or ($reported -join ' ') -cne $pin) {
            throw "Embedded profile mismatch for $file"
        }
    }
    foreach ($check in 'analyze', 'cascade-test') {
        & (Join-Path $release 'cipher-lab.exe') $check
        if ($LASTEXITCODE -ne 0) { throw "$check failed" }
    }
    $info = [ordered]@{
        schema = 1
        profile = $pin.Split(' ')[0]
        PROFILE_FINGERPRINT = $pin.Split(' ')[1]
        rustc = (& rustc -V)
        cargo = (Invoke-LabCargo -V)
        sha256 = $hashes
    }
    $pending = Join-Path $tmp ([IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllText($pending, ($info | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
        Assert-LabManifest $pending
        Move-Item -LiteralPath $pending -Destination $manifestPath -Force
    } finally {
        if (Test-Path -LiteralPath $pending -PathType Leaf) { Remove-Item -LiteralPath $pending }
    }
    Assert-LabManifest $manifestPath
    Write-Output 'BUILD_MANIFEST.json | profile, locks and both binaries | PASS'
}
finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
    Pop-Location
}
