$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'release-checks.ps1')
function Assert-Rejected([scriptblock] $Check) {
    try { & $Check } catch { return }
    throw 'Expected release check to reject the fixture'
}
Assert-ProductionFeatures @('usbvault-core v0.1.0|')
Assert-Rejected { Assert-ProductionFeatures @('usbvault-core v0.1.0|interop') }
Assert-ReleaseImports @('KERNEL32.dll')
Assert-Rejected { Assert-ReleaseImports @('kernel32.dll','unexpected library.dll') }
Assert-Rejected { Assert-ReleaseImports @() }
Assert-ReleaseImports @('kernel32.dll','webauthn.dll','ncrypt.dll','tbs.dll') -Dongle
Assert-Rejected { Assert-ReleaseImports @('kernel32.dll','webauthn.dll') }
Assert-Rejected { Assert-ReleaseImports @('kernel32.dll','unexpected.dll') -Dongle }
Assert-ReleaseImage ([Text.Encoding]::UTF8.GetBytes('clean'))
foreach ($marker in 'check-v1', ('X:' + '\Users\example\sample'), 'example.pdb', $pwd.Path) {
    Assert-Rejected { Assert-ReleaseImage ([Text.Encoding]::UTF8.GetBytes($marker)) }
    Assert-Rejected { Assert-ReleaseImage ([Text.Encoding]::Unicode.GetBytes($marker)) }
}
$dir = Join-Path (Split-Path -Parent $PSScriptRoot) ('target\release-test-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($dir) | Out-Null
$zip = Join-Path $dir 'fixture.zip'
$file = Join-Path $dir 'empty'
try {
    [IO.File]::Create($file).Dispose()
    $files = [ordered]@{'empty'=$file}
    Publish-ReleaseZip $files $zip
    Assert-ReleaseZip $files $zip
    Assert-Rejected { Assert-ReleaseZip @{'other'=$file} $zip }
    [IO.File]::WriteAllBytes($file, [byte[]]@(1))
    Assert-Rejected { Assert-ReleaseZip $files $zip }
    Publish-ReleaseZip $files $zip
    [IO.File]::WriteAllBytes($file, [byte[]]@(2))
    Assert-Rejected { Assert-ReleaseZip $files $zip }
    Assert-Rejected { Publish-ReleaseZip @{'absent'=(Join-Path $dir 'absent')} $zip }
    [IO.File]::WriteAllBytes($file, [byte[]]@(1))
    Assert-ReleaseZip $files $zip
    Write-Host 'Release checks passed'
} finally {
    foreach ($item in $file,$zip,$dir) {
        if (Test-Path -LiteralPath $item) {Remove-Item -LiteralPath $item}
    }
}
