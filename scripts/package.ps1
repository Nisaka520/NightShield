#Requires -Version 7.3
# Assemble only previously verified releases. Existing deliveries are never replaced.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $workspace
try {
    if (Test-Path -LiteralPath 'release') { throw 'Archive the existing release directory before packaging.' }
    & "$workspace/cipher-lab/verify.ps1" -CheckManifest
    & python -I -B -X utf8 "$PSScriptRoot/package_release.py"
    if ($LASTEXITCODE) { throw 'Release packaging failed' }
} finally { Pop-Location }
