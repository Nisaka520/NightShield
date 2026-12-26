#Requires -Version 7.0
# Run in a fresh process after building the independent reader.
$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $workspace
try {
    $env:CARGO_TARGET_DIR = "$workspace/target"
    cargo build --locked --offline --release -p usbvault-core --example usbvault-interop --features interop
    if ($LASTEXITCODE) { throw 'Adapter build failed' }
    & "$workspace/recovery/scripts/interop_check.ps1" -MainAdapter "$workspace/target/release/examples/usbvault-interop.exe"
} finally { Pop-Location }
