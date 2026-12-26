#requires -Version 7.3
[CmdletBinding()]
param([switch]$Offline, [switch]$BuildOnly, [switch]$NativeOnly,
      [switch]$DeveloperShell)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root '.build'
$oldTemp = $env:TEMP
$oldTmp = $env:TMP
Push-Location -LiteralPath $root
try {
    foreach ($sub in '.build','.build\tmp','.build\downloads') {
        $item = New-Item -ItemType Directory -Path $sub -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe build directory' }
    }
    $env:TEMP = $env:TMP = "$build\tmp"
    if (!(Get-Command cl.exe -ErrorAction SilentlyContinue) -or $env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
        if ($DeveloperShell) { throw 'Missing x64 compiler' }
        $vc = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
        if (!(Test-Path -LiteralPath $vc)) { throw 'Use VS 2022 x64 Developer PowerShell' }
        $opts = '-DeveloperShell'
        if ($Offline) { $opts += ' -Offline' }
        if ($BuildOnly) { $opts += ' -BuildOnly' }
        if ($NativeOnly) { $opts += ' -NativeOnly' }
        # Run the build in a child inheriting the toolchain. Never dump the environment.
        $run = 'call "'+$vc+'" >nul && "'+$PSHOME+'\pwsh.exe" -NoProfile -File scripts\build_and_test.ps1 '+$opts
        & cmd.exe /d /c $run
        if ($LASTEXITCODE) { throw 'Child build failed' }
        return
    }
    function Get-VerifiedArchive($Name,$Sha,$Uri) {
        $p = "$build\downloads\$Name"
        if (!(Test-Path -LiteralPath $p)) {
            $cached = "$root\..\recovery\.build\downloads\$Name"
            if (Test-Path -LiteralPath $cached) {
                Copy-Item -LiteralPath $cached -Destination $p
            } elseif ($Offline) { throw "Missing $Name" }
            else {
                & curl.exe --proto '=https' --proto-redir '=https' -fsSL --retry 2 $Uri -o $p
                if ($LASTEXITCODE) { throw "Download failed $Name" }
            }
        }
        if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne $Sha) { throw "SHA-256 mismatch $Name" }
        & tar.exe -xf $p -C $build
        if ($LASTEXITCODE) { throw "Cannot unpack $Name" }
    }
    Get-VerifiedArchive phc.tar.gz daf972a89577f8772602bf2eb38b6a3dd3d922bf5724d45e7f9589b5e830442c 'https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/refs/tags/20190702'
    Get-VerifiedArchive sodium.tar.gz 7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4 'https://download.libsodium.org/libsodium/releases/libsodium-1.0.23.tar.gz'
    Set-Location -LiteralPath $build
    $null = New-Item -ItemType Directory -Force -Path obj-phc,obj-sodium
    $common = '/nologo','/MT','/O2','/GS','/DNDEBUG','/D_CRT_SECURE_NO_WARNINGS'
    $phc = 'phc-winner-argon2-20190702'
    $sod = 'libsodium-1.0.23/src/libsodium'
    $renames = 'blake2b','blake2b_init','blake2b_init_key','blake2b_init_param','blake2b_update','blake2b_final','blake2b_long',
        'argon2_ctx','argon2_hash','argon2_verify','argon2i_hash_encoded','argon2i_hash_raw','argon2i_verify',
        'argon2id_hash_encoded','argon2id_hash_raw','argon2id_verify' | ForEach-Object { "/D$_=phc_$_" }
    $inputs = 'argon2.c','core.c','ref.c','encoding.c','blake2/blake2b.c' | ForEach-Object { "$phc/src/$_" }
    & cl.exe @common /c /MP4 @renames /DARGON2_NO_THREADS=1 "/I$phc/include" "/I$phc/src" '/Foobj-phc\' @inputs > phc.log
    if ($LASTEXITCODE) { throw 'See .build/phc.log' }
    $obj = $inputs | ForEach-Object { "obj-phc/$([IO.Path]::GetFileNameWithoutExtension($_)).obj" }
    & lib.exe /nologo /OUT:argon2.lib @obj
    if ($LASTEXITCODE) { throw 'PHC archive failed' }
    Copy-Item -LiteralPath libsodium-1.0.23/builds/msvc/version.h -Destination "$sod/include/sodium/version.h" -Force
    $files = Get-ChildItem -LiteralPath $sod -Recurse -File -Filter '*.c' |
        ForEach-Object { $_.FullName.Substring($build.Length+1).Replace('\','/') } | Sort-Object
    $files | Set-Content sodium.rsp -Encoding ascii
    & cl.exe @common /c /MP4 /DSODIUM_STATIC=1 /DWIN32 /DWIN64 /DUNICODE /D_UNICODE "/I$sod/include" "/I$sod/include/sodium" '/Foobj-sodium\' '@sodium.rsp' > sodium.log
    if ($LASTEXITCODE) { throw 'See .build/sodium.log' }
    $obj = $files | ForEach-Object { "obj-sodium/$([IO.Path]::GetFileNameWithoutExtension($_)).obj" }
    & lib.exe /nologo /OUT:sodium.lib @obj
    if ($LASTEXITCODE) { throw 'Sodium archive failed' }
    Write-Host 'Verified and built PHC 20190702 and libsodium 1.0.23'
    if ($NativeOnly) { return }
    $flags = $common + @('/W4','/WX','/std:c11','/utf-8','/DSODIUM_STATIC=1',"/I$phc/include","/I$sod/include")
    & cl.exe @flags ../uv_recover.c argon2.lib sodium.lib ntdll.lib advapi32.lib /Fe:../uv_recover.exe /link /IMPLIB:uv_recover.lib
    if ($LASTEXITCODE) { throw 'C build failed' }
    $deps = & dumpbin.exe /nologo /dependents ../uv_recover.exe
    $dlls = @($deps | ForEach-Object { if ($_ -match '^\s+(\S+\.dll)\s*$') { $Matches[1] } })
    if ($LASTEXITCODE -or !$dlls.Count -or ($dlls -notmatch '^(kernel32|ntdll|advapi32|bcrypt(primitives)?|user32|api-ms-win-[a-z0-9-]+)\.dll$')) { throw 'Check imports' }
    Write-Host ($dlls -join ', ')
    Write-Host ('EXE SHA-256 ' + (Get-FileHash ../uv_recover.exe).Hash)
    if (!$BuildOnly) {
        foreach ($test in 'vectors','console','checks') {
            & cl.exe @flags "../tests/$test.c" argon2.lib sodium.lib ntdll.lib advapi32.lib "/Fe:$test.exe"
            if ($LASTEXITCODE) { throw "Build failed $test" }
        }
        & "$PSScriptRoot/test.ps1"
    }
} finally {
    Pop-Location
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
}
