#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination,
    [string]$Python = 'python',
    [switch]$WithWheels,
    [switch]$Par2Notes
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$dest = [IO.Path]::GetFullPath($Destination, (Get-Location).ProviderPath)
$parent = [IO.Path]::GetDirectoryName($dest)
$utf8 = [Text.UTF8Encoding]::new($false)
$plan = [ordered]@{}
$manifest = [Collections.Generic.List[string]]::new()

function Confirm-PlainPath([string]$Path, [bool]$BuiltProgram = $false) {
    $cursor = $Path
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force
        # Cargo may hard-link a release EXE to its own artifact. Copy bytes only.
        $cargo = $BuiltProgram -and $cursor -eq $Path -and $item.LinkType -eq 'HardLink'
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item.LinkType -and !$cargo)) {
            throw 'Linked paths are not accepted.'
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}
function Add-CapsuleFile([string]$From, [string]$As) {
    Confirm-PlainPath $From ($As -in 'bin/usbvault.exe','bin/usbvault-recover.exe')
    if (![IO.File]::Exists($From)) { throw "Missing required file for $As" }
    $plan[$As] = $From
}
function Get-Digest([string]$File) {
    (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Add-Checksum([string]$Name) {
    $file = Join-Path $dest $Name
    Confirm-PlainPath $file
    $manifest.Add("$(Get-Digest $file)  $Name")
}

# An external destination is normal. Tests may use a private subtree here.
if (!$parent -or $dest.StartsWith('\\')) {
    throw 'Choose a new directory on a local drive.'
}
if ($IsWindows -and ($dest -notmatch '^[A-Za-z]:\\' -or $dest.Substring(2).Contains(':'))) {
    throw 'Choose a normal drive path.'
}
$relative = [IO.Path]::GetRelativePath($root, $dest)
if (![IO.Path]::IsPathRooted($relative) -and $relative -notmatch '^\.\.[\\/]' -and
        $relative -notmatch '^recovery-py[\\/]case-[^\\/]+[\\/]') {
    throw 'Keep the capsule outside the repository.'
}
Confirm-PlainPath $parent
if (Test-Path -LiteralPath $dest) { throw 'Destination already exists.' }
foreach ($name in 'LICENSE','LICENSE-APACHE','docs/FORMAT.md','docs/USB_GUIDE.md','THIRD_PARTY.txt','recovery/THIRD_PARTY.txt') {
    Add-CapsuleFile (Join-Path $root $name) $name
}
foreach ($name in 'README.md','uv_recover.py','requirements-win312.txt') {
    Add-CapsuleFile (Join-Path $PSScriptRoot $name) $name
}
$programs = [ordered]@{
    'usbvault-recover.exe' = @('recovery/target/msvc/release/usbvault-recover.exe')
    'usbvault.exe' = @('crates/app/target/x86_64-pc-windows-msvc/release/usbvault.exe')
}
foreach ($name in $programs.Keys) {
    foreach ($candidate in $programs[$name]) {
        $file = Join-Path $root $candidate
        if ([IO.File]::Exists($file)) {
            Add-CapsuleFile $file "bin/$name"
            break
        }
    }
    if (!$plan.Contains("bin/$name")) { Write-Warning "Missing binary $name" }
}
if ($WithWheels) {
    $allowed = Get-Content -LiteralPath $plan['requirements-win312.txt'] |
        Where-Object { $_ -match '--hash=sha256:([a-f0-9]{64})$' } |
        ForEach-Object { ($_ -split 'sha256:')[-1] }
    $wheels = @('cryptography-50.0.1-cp311-abi3-win_amd64.whl',
                'pycryptodome-3.17-cp35-abi3-win_amd64.whl',
                'cffi-2.1.1-cp312-cp312-win_amd64.whl','pycparser-3.0-py3-none-any.whl',
                'argon2_cffi_bindings-26.2.0-cp310-abi3-win_amd64.whl',
                'pynacl-1.6.2-cp38-abi3-win_amd64.whl')
    for ($i=0; $i -lt $wheels.Count; $i++) {
        $file = Join-Path $PSScriptRoot ".local/wheels/$($wheels[$i])"
        Add-CapsuleFile $file "wheels/$($wheels[$i])"
        if ((Get-Digest $file) -ne $allowed[$i]) { throw 'Unexpected wheel digest.' }
    }
}
$writer = Join-Path $PSScriptRoot 'tests/vectors.py'
Confirm-PlainPath $writer
New-Item -ItemType Directory -Path $dest | Out-Null
# Never merge, traverse the repository for data, or remove an existing tree on failure.
foreach ($name in $plan.Keys) {
    $target = Join-Path $dest $name
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
    [IO.File]::Copy($plan[$name], $target, $false)
    Add-Checksum $name
    if ((Get-Digest $plan[$name]) -ne (Get-Digest $target)) { throw 'Source changed during copy.' }
}
# Five self-contained A4 sheets with the script digest, no active content.
$source = Join-Path $dest 'uv_recover.py'
$lines = [IO.File]::ReadAllLines($source, $utf8)
$sha = Get-Digest $source
$pages = [Math]::Ceiling($lines.Length / 90)
$html = [Text.StringBuilder]::new()
[void]$html.AppendLine(@"
<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>USBVault v1 · uv_recover.py</title>
<style>
@page { size:A4 portrait; margin:10mm }
body { margin:0; color:#102034 }
section { break-after:page; width:190mm }
section:last-child { break-after:auto }
header { font: bold 8pt/12pt monospace; border-bottom:1px solid; margin-bottom:5pt }
pre { font:7.45pt/8.35pt Consolas,monospace; margin:0; white-space:pre }
@media screen { section { padding:10mm; border-bottom:solid 1px #aaa } }
</style><body>
"@)
for ($i = 0; $i -lt $pages; $i++) {
    $start = $i*90
    $end = [Math]::Min($lines.Length, $start+90)
    $code = [Net.WebUtility]::HtmlEncode(($lines[$start..($end-1)] -join [char]10))
    [void]$html.AppendLine("<section><header>uv_recover.py &nbsp; $($i+1)/$pages &nbsp; L$($start+1)-$end &nbsp; SHA256 $sha</header><pre><span>$code</span></pre></section>")
}
[IO.File]::WriteAllText((Join-Path $dest 'uv_recover.print.html'), $html.Append('</body></html>').ToString(), $utf8)
Add-Checksum 'uv_recover.print.html'
& $Python -I -B -X utf8 $writer (Join-Path $dest 'vectors')
if ($LASTEXITCODE -ne 0) { throw 'Synthetic vector generation failed.' }
foreach ($name in 'PUBLIC.md','test.key','empty.vault','history.vault','tree.uvenc',
                  'corrupt.vault','corrupt.uvenc','unsafe.uvenc') {
    Add-Checksum "vectors/$name"
}
if ($Par2Notes) {
    [IO.File]::WriteAllText((Join-Path $dest 'PAR2.md'), @"
# Optional PAR2 redundancy

After verifying SHA256SUMS.txt, use a trusted offline PAR2 tool to create
10 to 20 percent recovery data for every listed file plus the manifest.
Keep the PAR2 set on separate media. Rehearse repair on a disposable copy.
Verify the independently stored SHA-256 of the manifest before trusting it.
"@, $utf8)
    Add-Checksum 'PAR2.md'
}
$sum = Join-Path $dest 'SHA256SUMS.txt'
[IO.File]::WriteAllText($sum, (($manifest | Sort-Object) -join [char]10) + [char]10, $utf8)
Write-Output "Files checked $($manifest.Count). Store this SHA256SUMS.txt digest separately."
Write-Output (Get-Digest $sum)
