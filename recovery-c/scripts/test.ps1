#requires -Version 7.3
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root '.build'
$reference = (Resolve-Path -LiteralPath "$root\..\recovery\target\msvc\release\usbvault-recover.exe").Path
$referenceDigest = (Get-FileHash -LiteralPath $reference).Hash
$dir = Join-Path $build ("case-" + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $dir
Push-Location -LiteralPath $dir
try {
    Copy-Item -LiteralPath "$root\uv_recover.exe" -Destination c.exe
    Copy-Item -LiteralPath "$build\checks.exe" -Destination checks.exe
    # The reference always extracts relative to its own executable.
    Copy-Item -LiteralPath $reference -Destination rust.exe
    if ((Get-FileHash rust.exe).Hash -ne $referenceDigest) { throw 'Reference copy mismatch' }
    & "$build\vectors.exe"
    if ($LASTEXITCODE) { throw 'Synthetic writer failed' }
    & .\checks.exe
    if ($LASTEXITCODE) { throw 'Unit checks failed' }
    function New-Mutation([string]$From,[string]$To,[int]$Offset) {
        $buf = [IO.File]::ReadAllBytes((Join-Path $dir $From))
        $buf[$Offset] = $buf[$Offset] -bxor 1
        [IO.File]::WriteAllBytes((Join-Path $dir $To),$buf)
    }
    New-Mutation history.vault changed.bin 80
    New-Mutation history.vault aad.bin 32
    New-Mutation history.vault version.bin 8
    New-Mutation plus.uvenc final.bin 92
    New-Mutation plus.uvenc index.bin 1048688
    New-Mutation plus.uvenc reserved.bin 93
    New-Mutation plus.uvenc length.bin 88
    New-Mutation plus.uvenc tag.bin 1048720
    $buf = [IO.File]::ReadAllBytes("$dir\plus.uvenc")
    if ($buf.Length -ne 1048721 -or $buf[48] -ne 255) { throw 'Boundary vector layout' }
    [IO.File]::WriteAllBytes("$dir\over.bin",($buf + [byte]0))
    $f = [IO.File]::Open("$dir\cut.bin",'CreateNew','Write')
    try { $f.Write($buf,0,$buf.Length-1) } finally { $f.Dispose() }
    for ($i=48;$i -lt 72;$i++) { $buf[$i]=255 }
    [IO.File]::WriteAllBytes("$dir\overflow.bin",$buf)
    $before = @{}
    Get-ChildItem -File | ForEach-Object { $before[$_.Name]=(Get-FileHash -LiteralPath $_.FullName).Hash }
    $script:total=0
    function Invoke-Case([string]$Tool,[string]$Action,[string]$Item,[bool]$Accept,
                         [string]$Target='',[string]$Aux='',[bool]$BeforeInput=$false) {
        $program = if ($Tool -eq 'rust' -and $Action -ne 'extract') { $reference } else { "$dir\$Tool.exe" }
        $factorPath = if ($Aux) { Join-Path $dir $Aux } else { '' }
        & "$build\console.exe" $program $Action "$dir\$Item" $Target $factorPath
        $result=$LASTEXITCODE
        $allowed = if ($Accept) { 0 } elseif ($BeforeInput) { 2 } else { 1,2 }
        if ($result -notin $allowed) { throw "$Tool $Action $Item expected success $Accept, driver status $result" }
        if (!$Accept -and $Target -and $Target -ne 'existing') {
            $path = if ($Tool -eq 'rust') {"out\$Target"} else {$Target}
            if (Test-Path -LiteralPath $path) { throw "Rejected output left by $Tool" }
        }
        $script:total++
    }
    foreach ($tool in 'c','rust') {
        Invoke-Case $tool verify empty.vault $true '' factor.bin
        Invoke-Case $tool verify history.vault $true
        Invoke-Case $tool verify dual.vault $true '' factor.bin
        Invoke-Case $tool verify large.vault $true
        Invoke-Case $tool view history.vault $true
        Invoke-Case $tool verify tree.uvenc $true '' factor.bin
        Invoke-Case $tool wrong history.vault $false
        Invoke-Case $tool verify empty.vault $false '' other.bin
        Invoke-Case $tool verify empty.vault $false '' short.bin
        Invoke-Case $tool verify empty.vault $false '' '' $true
        Invoke-Case $tool verify history.vault $false '' factor.bin $true
        foreach ($item in 'changed.bin','aad.bin','badseed.vault','badutf.vault','extra.vault') {
            Invoke-Case $tool verify $item $false
        }
        foreach ($item in 'overflow.bin','cut.bin','over.bin','version.bin') {
            Invoke-Case $tool verify $item $false '' '' $true
        }
        foreach ($item in 'final.bin','index.bin','reserved.bin','length.bin','tag.bin','device.bin',
                           'lpt.bin','escape.bin','missing.bin','case.bin','nfd.bin','tail.bin') {
            Invoke-Case $tool extract $item $false rejected
        }
        Invoke-Case $tool extract zero.bin $true zero
        Invoke-Case $tool extract emptydir.bin $true onlydir
        Invoke-Case $tool extract exact.uvenc $true exact
        Invoke-Case $tool extract plus.uvenc $true plus
        Invoke-Case $tool extract split.uvenc $true split
        Invoke-Case $tool extract tree.uvenc $true tree factor.bin
        $existing = if ($tool -eq 'c') {'existing'} else {'out\existing'}
        $null=New-Item -ItemType Directory -Path $existing
        Invoke-Case $tool extract zero.bin $false existing
        if (!(Test-Path -LiteralPath $existing) -or (Get-ChildItem -LiteralPath $existing)) { throw 'Existing output changed' }
        Write-Host "$tool CLI positive and negative vectors passed"
    }
    function Compare-Bytes([string]$Relative,[int]$Size) {
        $one=[IO.File]::ReadAllBytes("$dir\$Relative")
        $two=[IO.File]::ReadAllBytes("$dir\out\$Relative")
        try {
            if ($one.Length -ne $Size -or $two.Length -ne $Size) {throw "Wrong output length $Relative"}
            for ($j=0;$j -lt $Size;$j++) {
                if ($one[$j] -ne $two[$j] -or $one[$j] -ne ($j % 251)) {throw "Byte mismatch $Relative at $j"}
            }
        } finally { [Array]::Clear($one,0,$one.Length); [Array]::Clear($two,0,$two.Length) }
    }
    Compare-Bytes 'zero\a' 0
    Compare-Bytes 'exact\a' (1MB-25)
    Compare-Bytes 'plus\a' (1MB-24)
    Compare-Bytes 'split\x\a' (1MB-55)
    Compare-Bytes 'split\x\猫' 25
    Compare-Bytes 'tree\资料\a.bin' (1MB+1)
    foreach ($empty in 'tree\资料\空','out\tree\资料\空','onlydir\only','out\onlydir\only') {
        if (!(Test-Path -LiteralPath $empty -PathType Container) -or (Get-ChildItem -LiteralPath $empty)) {
            throw 'Missing or nonempty leaf directory'
        }
    }
    $null=New-Item -ItemType HardLink -Path hard.bin -Target "$dir\history.vault"
    try {
        Invoke-Case c verify hard.bin $false '' '' $true
        Invoke-Case rust verify hard.bin $false '' '' $true
    } finally { Remove-Item -LiteralPath "$dir\hard.bin" }
    $null=New-Item -ItemType Directory -Path linkdest
    Copy-Item history.vault linkdest\copy.bin
    $null=New-Item -ItemType Junction -Path junction -Target "$dir\linkdest"
    try {
        Invoke-Case c verify 'junction\copy.bin' $false '' '' $true
        Invoke-Case rust verify 'junction\copy.bin' $false '' '' $true
    } finally { Remove-Item -LiteralPath "$dir\junction" }
    foreach ($name in $before.Keys) {
        if ((Get-FileHash -LiteralPath $name).Hash -ne $before[$name]) { throw "Input changed $name" }
    }
    if ((Get-FileHash -LiteralPath $reference).Hash -ne $referenceDigest) { throw 'Reference changed' }
    Write-Host "$script:total CLI checks, 6 byte comparisons, empty directories and unchanged input hashes OK"
} finally {
    Pop-Location
    $resolved = (Resolve-Path -LiteralPath $dir).Path
    if ((Split-Path -Parent $resolved) -eq $build -and (Split-Path -Leaf $resolved) -match '^case-[0-9a-f]{32}$' -and
        !((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $resolved -Force -Recurse
    } else { throw 'Refusing unexpected test directory' }
}
