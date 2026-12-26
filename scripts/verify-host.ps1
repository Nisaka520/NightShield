#Requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('USB2-Safe','USB2-Hot','USB3-Safe','USB3-Hot')]
    [string] $Case,
    [double[]] $Milliseconds,
    [string] $ProcmonCsv,
    [switch] $SyntheticOnly,
    [switch] $SelfTest
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Measure-Revocation([double[]]$Samples) {
    if (!$Samples.Count -or @($Samples | Where-Object { ![double]::IsFinite($_) -or $_ -lt 0 }).Count) {
        throw 'Missing or invalid latency'
    }
    $sorted = @($Samples | Sort-Object)
    [pscustomobject]@{Case=$Case; N=$sorted.Count
        P50ms=$sorted[[math]::Ceiling($sorted.Count * .50)-1]
        P95ms=$sorted[[math]::Ceiling($sorted.Count * .95)-1]
        Maxms=$sorted[-1]}
}
function Test-HostEvents {
    begin { $seen=@{}; $bad=0 }
    process {
        $row=$_
        if (!$row.'Process Name' -or !$row.Operation -or !$row.Path -or !$row.Result) { throw 'Invalid ProcMon schema' }
        $proc=$row.'Process Name'
        if ($proc -in 'usbvault.exe','usbvault-dongle.exe','WerFault.exe','WerFaultSecure.exe') {
            $seen[$proc]=1
            $op=$row.Operation
            $change=$op -match '^(WriteFile|Set.*File|SetSecurityFile|FlushBuffersFile)' -or
                ($op -eq 'CreateFile' -and $row.Detail -match 'Write|Append|Delete|Disposition: (Create|OpenIf|Overwrite|Supersede)')
            if ($op -match '^(TCP|UDP|Reg(Set|Create|Delete|Rename|Restore|Replace|Load|Save))' -or
                ($change -and $row.Path -match '(?i)(^|[\\/])(Temp|Tmp|AppData|CrashDumps|\.config)([\\/]|$)|\.dmp$') -or
                ($change -and $row.Path -match '^[a-z]:\\Users\\')) { $bad++ }
        }
    }
    end {
        if (!$seen['usbvault.exe'] -or !$seen['usbvault-dongle.exe']) { throw 'Incomplete capture' }
        if ($bad) { throw "Review required, suspect operations = $bad" }
        'No flagged operations in supplied capture'
    }
}
if ($SelfTest) {
    $stats=Measure-Revocation (1..20)
    if ($stats.P50ms -ne 10 -or $stats.P95ms -ne 19 -or $stats.Maxms -ne 20) {throw 'Percentile regression'}
    $rows=@('usbvault.exe','usbvault-dongle.exe') | ForEach-Object {
        [pscustomobject]@{'Process Name'=$_;Operation='ReadFile';Path='X:\fixture';Result='SUCCESS';Detail=''}
    }
    $rows | Test-HostEvents | Out-Null
    foreach ($op in 'RegSetValue','TCP Connect','WriteFile') {
        $rows[0].Operation=$op
        $rows[0].Path='X:\Temp\fixture'
        try {$rows | Test-HostEvents | Out-Null; throw 'Missed violation'} catch {
            if ($_.Exception.Message -notlike 'Review required*') {throw}
        }
    }
    'Self-test passed. No physical tests performed.'
    return
}
if (!$SyntheticOnly -or (!$ProcmonCsv -and !$Case)) {throw 'Use -SyntheticOnly on a dedicated test host. See docs/HOST_CHECKLIST.md'}
if ($Case) {
    if ($Milliseconds.Count -lt 20) {throw 'At least 20 observations per case'}
    Measure-Revocation $Milliseconds
}
if ($ProcmonCsv) {
    if ($ProcmonCsv -notmatch '^[a-zA-Z0-9_-]+\.csv$') {throw 'Use a file name in the script directory'}
    $item=Get-Item -LiteralPath (Join-Path $PSScriptRoot $ProcmonCsv)
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Links not allowed'}
    Import-Csv -LiteralPath $item.FullName | Test-HostEvents
}
