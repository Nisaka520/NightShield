function Assert-ProductionFeatures([string[]] $Features) {
    $core = @($Features | Where-Object {$_ -match '^usbvault-core '})
    if (!$core.Count -or ($core -match '\|.*\binterop\b')) {throw 'Unexpected core feature graph'}
}

function Assert-ReleaseImports([string[]] $Imports, [switch] $Dongle) {
    $allowed = @('kernel32.dll','user32.dll','powrprof.dll','advapi32.dll','ntdll.dll',
        'bcryptprimitives.dll','api-ms-win-core-synch-l1-2-0.dll')
    $allowed += @('bcrypt.dll')
    if ($Dongle) {$allowed += @('crypt32.dll','wtsapi32.dll','shell32.dll','gdi32.dll','ncrypt.dll','tbs.dll','webauthn.dll')}
    if (!$Imports.Count -or ($Imports | Where-Object {$_ -notin $allowed})) {
        throw 'Review release import table'
    }
}

function Assert-ReleaseImage([byte[]] $Bytes, [string] $Workspace = $pwd.Path) {
    foreach ($image in @(
        [Text.Encoding]::UTF8.GetString($Bytes)
        [Text.Encoding]::Unicode.GetString($Bytes)
        [Text.Encoding]::Unicode.GetString($Bytes, 1, $Bytes.Length - 1)
    )) {
        if ($image -match 'usbvault-interop|carry_vector|emit-v1|check-v1|synthetic_receiver') {
            throw 'Adapter marker in release image'
        }
        if ($image -match '[a-z]:[\\/]Users[\\/]|\.pdb\b' -or
            $image.IndexOf($Workspace, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw 'Local build path or debug reference in release image'
        }
    }
}

function Assert-ReleaseZip($Files, [string] $Path) {
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($zip.Entries.Count -ne $Files.Count) {throw 'Wrong release entry count'}
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName
            if ($name -cnotin $Files.Keys -or !$seen.Add($name)) {throw 'Unexpected release entry'}
            $source = Get-Item -LiteralPath $Files[$name]
            if ($entry.Length -ne $source.Length) {throw 'Wrong release entry length'}
            $stream = $entry.Open()
            try {
                $actual = (Get-FileHash -Algorithm SHA256 -InputStream $stream).Hash
            } finally { $stream.Dispose() }
            if ($actual -ne (Get-FileHash -Algorithm SHA256 -LiteralPath $source.FullName).Hash) {
                throw 'Release entry digest mismatch'
            }
        }
    } finally { $zip.Dispose() }
}

function Publish-ReleaseZip($Files, [string] $Path) {
    $folder = [IO.Path]::GetDirectoryName($Path)
    [IO.Directory]::CreateDirectory($folder) | Out-Null
    $tmp = Join-Path $folder ([guid]::NewGuid().ToString('N') + '.zip')
    $zip = [IO.Compression.ZipFile]::Open($tmp, [IO.Compression.ZipArchiveMode]::Create)
    try {
        try {
            foreach ($name in $Files.Keys) {
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $Files[$name], $name) | Out-Null
            }
        } finally { $zip.Dispose() }
        Assert-ReleaseZip $Files $tmp
        Move-Item -LiteralPath $tmp -Destination $Path -Force
    } finally {
        if ([IO.File]::Exists($tmp)) {Remove-Item -LiteralPath $tmp}
    }
}
