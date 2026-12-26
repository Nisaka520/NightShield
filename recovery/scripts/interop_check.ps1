[CmdletBinding(DefaultParameterSetName='Cross')]
param(
    [Parameter(ParameterSetName='Cross')][string]$MainAdapter,
    [Parameter(Mandatory,ParameterSetName='Self')][switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/env.ps1"
Push-Location $root
try {
    if (!(Test-Path .build/native/argon2.lib) -or !(Test-Path .build/native/sodium.lib)) {
        & "$PSScriptRoot/native.ps1" -Offline
    }
    if ($SelfTest) {
        $env:USBVAULT_VECTOR_DRIVER = 'SELF'
    } else {
        if (!$MainAdapter) { $MainAdapter = Join-Path $root '..\target\release\examples\usbvault-interop.exe' }
        if (!(Test-Path -LiteralPath $MainAdapter -PathType Leaf)) {
            throw 'Missing M1/M2 test adapter. See README.md. Use -SelfTest only to check this side.'
        }
        $env:USBVAULT_VECTOR_DRIVER = (Resolve-Path -LiteralPath $MainAdapter).Path
    }
    & cargo test --offline --locked --release --test vectors -- --exact interop --ignored --test-threads=1
    if ($LASTEXITCODE) { throw 'Vector exchange failed' }
    if ($SelfTest) { Write-Host 'Recovery-side self-test only. No main program was run.' }
    else { Write-Host 'Both directions passed.' }
} finally {
    Remove-Item Env:USBVAULT_VECTOR_DRIVER -ErrorAction SilentlyContinue
    Pop-Location
}
