#Requires -Version 7.0
[CmdletBinding()]
param([switch]$Test, [switch]$Zip)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. "$PSScriptRoot/release-checks.ps1"
Push-Location -LiteralPath $root
try {
    if ((Get-FileHash Cargo.lock).Hash -ne (Get-FileHash crates/app/Cargo.lock).Hash) {
        throw 'Root and app lockfiles differ. Review the dependency change and synchronize both files.'
    }
    if ($Test) {
        & "$PSScriptRoot/test-release.ps1"
        & "$PSScriptRoot/verify-host.ps1" -SelfTest
    }
    & "$root/crates/app/build.ps1" -Test:$Test
    if ($Zip) {
        $files = [ordered]@{
            'usbvault.exe' = "$root/crates/app/target/x86_64-pc-windows-msvc/release/usbvault.exe"
            'FORMAT.md' = "$root/docs/FORMAT.md"
            'USB_GUIDE.md' = "$root/docs/USB_GUIDE.md"
            'WORKFLOW_GUIDE.md' = "$root/docs/WORKFLOW_GUIDE.md"
            'THIRD_PARTY.txt' = "$root/THIRD_PARTY.txt"
            'LICENSE-APACHE' = "$root/LICENSE-APACHE"
            'LICENSE' = "$root/LICENSE"
        }
        $path = "$root/target/USBVault-Windows-x64.zip"
        Publish-ReleaseZip $files $path
        Get-FileHash -LiteralPath $path
    }
} finally { Pop-Location }
