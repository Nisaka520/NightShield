$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root '.build'
$null = New-Item -ItemType Directory -Force -Path "$build/downloads","$build/tmp","$build/native"
if (!(Get-Command cl.exe -ErrorAction SilentlyContinue) -or $env:VSCMD_ARG_TGT_ARCH -ne 'x64') {
    $locator = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vs = & $locator -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (!$vs) { throw 'Open a VS x64 developer shell' }
    Import-Module (Join-Path $vs 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
    Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64' | Out-Null
}
# Set workspace paths after VS initialization so non-ASCII paths survive.
$env:TEMP = $env:TMP = "$build\tmp"
$env:CARGO_HOME = "$build\cargo"
$env:CARGO_TARGET_DIR = "$root\target\msvc"
$env:RUSTUP_AUTO_INSTALL = '0'
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
if (!(Get-Command cl.exe) -or !((rustc -Vv) -contains 'host: x86_64-pc-windows-msvc') -or
    !((rustc -Vv) -contains 'release: 1.101.0')) { throw 'Use x64 MSVC and Rust 1.101.0' }

$env:CARGO_ENCODED_RUSTFLAGS = @(
    '-Ctarget-feature=+crt-static'
    '-Clink-arg=/DEBUG:NONE'
    "--remap-path-prefix=$env:USERPROFILE=host"
    "--remap-path-prefix=$root=recovery"
) -join [char]31
