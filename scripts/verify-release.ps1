#Requires -Version 7.0
[CmdletBinding()]
param([switch]$Test)
$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/build.ps1" -Test:$Test
& "$PSScriptRoot/../dongle/scripts/build.ps1" -Test:$Test
