param([switch]$Offline)
. "$PSScriptRoot/env.ps1"
function Get-CheckedSource([string]$Name,[string]$Uri,[string]$Hash) {
    $package = Join-Path "$build/downloads" $Name
    if (!(Test-Path -LiteralPath $package)) {
        if ($Offline) { throw "Offline cache missing $Name" }
        & curl.exe -fsSL --proto '=https' --retry 3 $Uri -o $package
        if ($LASTEXITCODE) { throw "Download failed $Name" }
    }
    if ((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash -ne $Hash) {
        throw "SHA-256 mismatch $Name"
    }
    & tar.exe -xf $package -C $build
    if ($LASTEXITCODE) { throw "Extraction failed $Name" }
}
Get-CheckedSource 'phc.tar.gz' 'https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/refs/tags/20190702' 'daf972a89577f8772602bf2eb38b6a3dd3d922bf5724d45e7f9589b5e830442c'
Get-CheckedSource 'sodium.tar.gz' 'https://download.libsodium.org/libsodium/releases/libsodium-1.0.23.tar.gz' '7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4'

Push-Location $build
try {
    $common = @('/nologo','/c','/MT','/O2','/GS','/MP4','/DNDEBUG','/D_CRT_SECURE_NO_WARNINGS')
    $phc = 'phc-winner-argon2-20190702'
    $inputs = @('argon2.c','core.c','blake2/blake2b.c','ref.c','encoding.c') | ForEach-Object { "$phc/src/$_" }
    $sodium = 'libsodium-1.0.23'
    $src = "$sodium/src/libsodium"
    $null = New-Item -ItemType Directory -Force -Path 'obj-phc','obj-sodium'
    # Keep the two upstreams' internal functions separate. Do not rename argon2id_ctx.
    $symbols = @('blake2b','blake2b_init','blake2b_init_key','blake2b_init_param','blake2b_update','blake2b_final','blake2b_long',
        'argon2_ctx','argon2_hash','argon2_verify','argon2i_hash_encoded','argon2i_hash_raw','argon2i_verify',
        'argon2id_hash_encoded','argon2id_hash_raw','argon2id_verify')
    $prefix = $symbols | ForEach-Object { "/D$_=phc_$_" }
    & cl.exe @common @prefix /DARGON2_NO_THREADS=1 "/I$phc/include" "/I$phc/src" '/Foobj-phc\' @inputs > native/phc.log
    if ($LASTEXITCODE) { throw 'See .build/native/phc.log' }
    $objects = $inputs | ForEach-Object { "obj-phc/$([IO.Path]::GetFileNameWithoutExtension($_)).obj" }
    & lib.exe /nologo '/OUT:native/argon2.lib' @objects
    if ($LASTEXITCODE) { throw 'PHC archive failed' }
    Copy-Item "$sodium/builds/msvc/version.h" -Destination "$src/include/sodium/version.h" -Force
    $files = Get-ChildItem -LiteralPath $src -Recurse -File -Filter '*.c' |
        ForEach-Object { $_.FullName.Substring($build.Length+1).Replace('\','/') } | Sort-Object
    $files | Set-Content 'native/sodium.rsp' -Encoding ascii
    & cl.exe @common /DSODIUM_STATIC=1 /DWIN32 /DWIN64 /DUNICODE /D_UNICODE "/I$src/include" "/I$src/include/sodium" '/Foobj-sodium\' '@native/sodium.rsp' > native/sodium.log
    if ($LASTEXITCODE) { throw 'See .build/native/sodium.log' }
    $objects = $files | ForEach-Object { "obj-sodium/$([IO.Path]::GetFileNameWithoutExtension($_)).obj" }
    & lib.exe /nologo '/OUT:native/sodium.lib' @objects
    if ($LASTEXITCODE) { throw 'libsodium archive failed' }
} finally { Pop-Location }
