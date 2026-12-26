[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Store,
    [Parameter(Mandatory)][string]$Data,
    [string]$Archives,
    [string]$SshAlias
)
$ErrorActionPreference = 'Stop'
$arguments = @('-I', '-B', (Join-Path $PSScriptRoot 'uvside.py'), 'sync', '--store', $Store, '--data', $Data)
if ($Archives) { $arguments += @('--archives', $Archives) }
if ($SshAlias) { $arguments += @('--host', $SshAlias) }
& python @arguments
if ($LASTEXITCODE -ne 0) { throw 'Sidecar sync halted. Do not reset the ledger.' }
