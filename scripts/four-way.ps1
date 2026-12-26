#Requires -Version 7.3
# Use a dedicated pwsh process after the three release builds.
$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
function Get-PayloadTest([string]$Package, [switch]$Release) {
    $opts = @('test','--offline','--locked','--lib','--no-run','--message-format=json','-p',$Package)
    if ($Release) { $opts += '--release' }
    $bins = @(cargo @opts | ForEach-Object {
        $msg = $_ | ConvertFrom-Json
        if ($msg.reason -eq 'compiler-artifact' -and $msg.profile.test -and $msg.executable) {
            $msg.executable
        } elseif ($msg.reason -eq 'compiler-message' -and $msg.message.level -eq 'error') {
            Write-Host $msg.message.message
        }
    })
    if ($LASTEXITCODE -or $bins.Count -ne 1) { throw "Test build failed for $Package" }
    $bins[0]
}
Push-Location -LiteralPath $workspace
try {
    $main = Get-PayloadTest usbvault-core
    . "$workspace/recovery/scripts/env.ps1"
    Set-Location -LiteralPath "$workspace/recovery"
    $reader = Get-PayloadTest usbvault-recover -Release
    Set-Location -LiteralPath "$workspace/recovery-c/.build"
    $c = Join-Path $pwd 'compare.exe'
    & cl.exe /nologo /utf-8 /MT /W4 /WX /std:c11 /O2 /DSODIUM_STATIC=1 /Iphc-winner-argon2-20190702/include /Ilibsodium-1.0.23/src/libsodium/include ../../scripts/compare.c argon2.lib sodium.lib ntdll.lib advapi32.lib /Fe:compare.exe /link /IMPLIB:compare.lib
    if ($LASTEXITCODE) { throw 'C99 payload test build failed' }
    Set-Location -LiteralPath $workspace
    & python -I -B -X utf8 recovery-py/tests/four_way.py $main $reader $c
    if ($LASTEXITCODE) { throw 'Four-way validation failed' }
} finally { Pop-Location }
