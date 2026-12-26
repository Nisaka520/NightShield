[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Store,
    [Parameter(Mandatory)][string]$Target,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$Snapshot,
    [switch]$Repair
)
$ErrorActionPreference = 'Stop'
$arguments = @('-I', '-B', (Join-Path $PSScriptRoot 'uvside.py'), 'checkout', '--store', $Store, '--target', $Target)
if ($Snapshot) { $arguments += @('--snapshot', $Snapshot) }
if ($Repair) { $arguments += '--repair' }
& python @arguments
if ($LASTEXITCODE -ne 0) { throw 'Checkout halted. Check integrity and disk space.' }
