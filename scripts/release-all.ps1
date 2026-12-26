# Windows PowerShell 5.1 and PowerShell 7 compatible unified release builder.
# Builds usbvault, usbvault-dongle, usbvault-proxy, and nightshield-gui,
# syncs the 4 core executables plus scripts/nightshield-harness.ps1 and
# gui/README.md (NIGHTSHIELD_GUI_README.md) into release\, and recomputes +
# verifies release\SHA256SUMS.txt entry by entry.
[CmdletBinding()]
param(
    [switch]$Test
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$releaseRoot = Join-Path $repo 'release'
$mainDeployDir = Join-Path $releaseRoot '01-主力电脑部署'
$portableDir = Join-Path $releaseRoot '02-便携U盘包'
$sumsPath = Join-Path $releaseRoot 'SHA256SUMS.txt'

function Assert-NoReparsePoint([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to operate on reparse point: $Path"
        }
    }
}

function Copy-VerifiedFile([string]$Source, [string]$Destination) {
    if (!(Test-Path -LiteralPath $Source -PathType Leaf)) {
        throw "Release artifact not found: $Source"
    }
    Assert-NoReparsePoint $Source
    $destDir = Split-Path -Parent $Destination
    if (!(Test-Path -LiteralPath $destDir -PathType Container)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }
    Assert-NoReparsePoint $destDir
    Assert-NoReparsePoint $Destination

    $srcHash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash.ToLowerInvariant()
    $stage = Join-Path $destDir ('.release-stage-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::Copy($Source, $stage, $false)
        Move-Item -LiteralPath $stage -Destination $Destination -Force
    } finally {
        if (Test-Path -LiteralPath $stage -PathType Leaf) {
            Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue
        }
    }

    $dstHash = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dstHash -ne $srcHash) {
        throw "SHA-256 mismatch after copying $Source to $Destination"
    }
    Write-Host ("Synced: {0} ({1})" -f $Destination.Substring($repo.Length + 1), $dstHash)
}

function Copy-VerifiedExecutable([string]$Source, [string]$Destination) {
    Copy-VerifiedFile $Source $Destination
}

function Get-ReleaseRelativeFiles([string]$RootDir, [string]$ExcludeSumsFullPath) {
    if (!(Test-Path -LiteralPath $RootDir -PathType Container)) {
        throw "Release directory does not exist: $RootDir"
    }
    Assert-NoReparsePoint $RootDir
    $rootFull = [IO.Path]::GetFullPath($RootDir).TrimEnd('\', '/')
    $rootPrefix = $rootFull + [IO.Path]::DirectorySeparatorChar

    $files = Get-ChildItem -LiteralPath $RootDir -Recurse -File -Force
    $result = New-Object 'System.Collections.Generic.List[object]'
    foreach ($f in $files) {
        Assert-NoReparsePoint $f.FullName
        $full = [IO.Path]::GetFullPath($f.FullName)
        if ([string]::Equals($full, $ExcludeSumsFullPath, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        if ($full.IndexOf($rootPrefix, [StringComparison]::OrdinalIgnoreCase) -ne 0) {
            throw "File escapes release directory: $full"
        }
        $rel = $full.Substring($rootPrefix.Length).Replace('\', '/')
        $result.Add([pscustomobject]@{
            RelativePath = $rel
            FullPath     = $full
        })
    }

    $sorted = $result | Sort-Object -Property @{ Expression = { $_.RelativePath.ToLowerInvariant() } }, @{ Expression = { $_.RelativePath } }
    return @($sorted)
}

function Update-AndVerifyChecksums([string]$RootDir, [string]$ManifestPath) {
    $sumsFull = [IO.Path]::GetFullPath($ManifestPath)
    Assert-NoReparsePoint $ManifestPath

    $entries = Get-ReleaseRelativeFiles $RootDir $sumsFull
    if ($entries.Count -eq 0) {
        throw "No release files found under $RootDir"
    }

    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($entry in $entries) {
        $digest = (Get-FileHash -LiteralPath $entry.FullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines.Add($digest + '  ' + $entry.RelativePath)
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $stageSums = Join-Path $RootDir ('.SHA256SUMS-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($stageSums, (($lines.ToArray() -join "`n") + "`n"), $utf8NoBom)
        Move-Item -LiteralPath $stageSums -Destination $ManifestPath -Force
    } finally {
        if (Test-Path -LiteralPath $stageSums -PathType Leaf) {
            Remove-Item -LiteralPath $stageSums -Force -ErrorAction SilentlyContinue
        }
    }

    # Read back and verify every single line and file bijectively.
    $rawText = [IO.File]::ReadAllText($ManifestPath, $utf8NoBom)
    if ([string]::IsNullOrWhiteSpace($rawText)) {
        throw 'SHA256SUMS.txt is empty after writing.'
    }
    $rawLines = @($rawText -split "`r?`n" | Where-Object { $_ -ne '' })
    if ($rawLines.Count -eq 0) {
        throw 'SHA256SUMS.txt contains no entries.'
    }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $rootFull = [IO.Path]::GetFullPath($RootDir).TrimEnd('\', '/')
    $rootPrefix = $rootFull + [IO.Path]::DirectorySeparatorChar

    for ($i = 0; $i -lt $rawLines.Count; $i++) {
        $line = $rawLines[$i]
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') {
            $errors.Add("Line $($i + 1): invalid format")
            continue
        }
        $expectedHash = $Matches[1]
        $relPath = $Matches[2]
        if ($relPath.StartsWith('/') -or $relPath.IndexOf(':', [StringComparison]::Ordinal) -ge 0 -or $relPath -match '(^|[\\/])\.\.([\\/]|$)') {
            $errors.Add("Line $($i + 1): unsafe path $relPath")
            continue
        }
        if (!$seen.Add($relPath)) {
            $errors.Add("Line $($i + 1): duplicate entry $relPath")
            continue
        }
        $candidate = [IO.Path]::GetFullPath((Join-Path $RootDir ($relPath.Replace('/', [IO.Path]::DirectorySeparatorChar))))
        if ($candidate.IndexOf($rootPrefix, [StringComparison]::OrdinalIgnoreCase) -ne 0) {
            $errors.Add("Line $($i + 1): path escapes release root $relPath")
            continue
        }
        if (!(Test-Path -LiteralPath $candidate -PathType Leaf)) {
            $errors.Add("Missing file for entry: $relPath")
            continue
        }
        $actualHash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            $errors.Add("Hash mismatch for $relPath (expected $expectedHash, actual $actualHash)")
        }
    }

    $actualFiles = Get-ReleaseRelativeFiles $RootDir $sumsFull
    foreach ($af in $actualFiles) {
        if (!$seen.Contains($af.RelativePath)) {
            $errors.Add("Unlisted file in release directory: $($af.RelativePath)")
        }
    }
    if ($rawLines.Count -ne $actualFiles.Count) {
        $errors.Add("Entry count mismatch (manifest: $($rawLines.Count), disk: $($actualFiles.Count))")
    }

    if ($errors.Count -gt 0) {
        foreach ($err in $errors) {
            Write-Error $err -ErrorAction Continue
        }
        throw "SHA256SUMS.txt verification failed with $($errors.Count) error(s)."
    }

    $manifestHash = (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host ("Verified {0} files in release/SHA256SUMS.txt (0 errors)" -f $actualFiles.Count)
    Write-Host ("SHA256SUMS.txt digest: {0}" -f $manifestHash)
}

Push-Location -LiteralPath $repo
try {
    # 1. Verify dual lockfiles and build usbvault.exe
    Write-Host '=== [1/5] Building usbvault ==='
    $rootLock = (Get-FileHash -LiteralPath (Join-Path $repo 'Cargo.lock') -Algorithm SHA256).Hash
    $appLock = (Get-FileHash -LiteralPath (Join-Path $repo 'crates\app\Cargo.lock') -Algorithm SHA256).Hash
    if ($rootLock -ne $appLock) {
        throw 'Root Cargo.lock and crates/app/Cargo.lock differ.'
    }
    & (Join-Path $repo 'crates\app\build.ps1') -Test:$Test
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
        throw "usbvault build failed with exit code $LASTEXITCODE"
    }

    # 2. Build usbvault-dongle.exe
    Write-Host '=== [2/5] Building usbvault-dongle ==='
    & (Join-Path $repo 'dongle\scripts\build.ps1') -Test:$Test
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
        throw "usbvault-dongle build failed with exit code $LASTEXITCODE"
    }

    # 3. Test (optional) and build usbvault-proxy.exe
    Write-Host '=== [3/5] Building usbvault-proxy ==='
    if ($Test) {
        Push-Location -LiteralPath (Join-Path $repo 'proxy')
        try {
            & cargo fmt --check
            if ($LASTEXITCODE -ne 0) { throw 'proxy fmt check failed' }
            & cargo clippy --locked --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { throw 'proxy clippy failed' }
            & cargo test --locked
            if ($LASTEXITCODE -ne 0) { throw 'proxy tests failed' }
        } finally {
            Pop-Location
        }
    }
    & (Join-Path $repo 'proxy\scripts\build.ps1')
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
        throw "usbvault-proxy build failed with exit code $LASTEXITCODE"
    }

    # 4. Build nightshield-gui.exe
    Write-Host '=== [4/5] Building nightshield-gui ==='
    & (Join-Path $repo 'gui\scripts\build.ps1') -Test:$Test
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
        throw "nightshield-gui build failed with exit code $LASTEXITCODE"
    }

    # 5. Sync executables and recompute + verify SHA256SUMS.txt
    Write-Host '=== [5/5] Syncing release executables and verifying SHA256SUMS.txt ==='
    $usbvaultExe = Join-Path $repo 'crates\app\target\x86_64-pc-windows-msvc\release\usbvault.exe'
    $dongleExe = Join-Path $repo 'dongle\target\x86_64-pc-windows-msvc\release\usbvault-dongle.exe'
    $proxyExe = Join-Path $repo 'proxy\target\x86_64-pc-windows-msvc\release\usbvault-proxy.exe'
    $guiExe = Join-Path $repo 'gui\nightshield-gui.exe'
    $harnessScript = Join-Path $repo 'scripts\nightshield-harness.ps1'
    $guiReadme = Join-Path $repo 'gui\README.md'

    Copy-VerifiedExecutable $usbvaultExe (Join-Path $mainDeployDir 'usbvault.exe')
    Copy-VerifiedExecutable $dongleExe (Join-Path $mainDeployDir 'usbvault-dongle.exe')
    Copy-VerifiedExecutable $proxyExe (Join-Path $mainDeployDir 'usbvault-proxy.exe')
    Copy-VerifiedExecutable $guiExe (Join-Path $mainDeployDir 'nightshield-gui.exe')
    Copy-VerifiedFile $harnessScript (Join-Path $mainDeployDir 'nightshield-harness.ps1')
    Copy-VerifiedFile $guiReadme (Join-Path $mainDeployDir 'NIGHTSHIELD_GUI_README.md')
    Copy-VerifiedExecutable $usbvaultExe (Join-Path $portableDir 'usbvault.exe')

    # Generate fail-closed SHA-256 pin files for companion-verified executables (UTF-8 no BOM, LF)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    foreach ($pinPair in @(
        @{ Exe = (Join-Path $mainDeployDir 'nightshield-gui.exe'); Pin = (Join-Path $mainDeployDir 'gui.sha256'); Name = 'nightshield-gui.exe' },
        @{ Exe = (Join-Path $mainDeployDir 'usbvault-proxy.exe'); Pin = (Join-Path $mainDeployDir 'proxy.sha256'); Name = 'usbvault-proxy.exe' }
    )) {
        $pinHash = (Get-FileHash -Algorithm SHA256 -Path $pinPair.Exe).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText($pinPair.Pin, "$pinHash  $($pinPair.Name)`n", $utf8NoBom)
    }

    Update-AndVerifyChecksums $releaseRoot $sumsPath
    Write-Host 'NightShield release-all completed successfully.'
    exit 0
} finally {
    Pop-Location
}
