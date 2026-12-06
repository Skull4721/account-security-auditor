#Requires -Version 5.1
<#
.SYNOPSIS
    Exports AD users and runs account-security-auditor. Suitable for a scheduled task.

.DESCRIPTION
    1. Runs Export-ADUsers.ps1 into a dated folder under -OutputRoot.
    2. Runs "asa audit" on the export (plus the HR roster and Entra export if given).
    3. Exits with asa's exit code: 0 = nothing at or above -FailOn, 1 = findings, 2 = input error.

    Nothing in Active Directory is changed. The dated folder holds account data;
    restrict access to -OutputRoot.

.PARAMETER OutputRoot
    Folder that receives one sub-folder per run (yyyy-MM-dd).

.PARAMETER AsaPath
    Path to the asa executable, for example C:\Tools\asa\.venv\Scripts\asa.exe

.PARAMETER HrRoster
    Optional HR roster CSV.

.PARAMETER EntraExport
    Optional Entra ID registration details CSV (see Export-EntraMfa.ps1).

.PARAMETER FailOn
    Severity that makes the run fail: critical, high, medium, low or never.

.EXAMPLE
    .\Run-Audit.ps1 -OutputRoot D:\Audits -AsaPath C:\Tools\asa\.venv\Scripts\asa.exe -HrRoster D:\HR\roster.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputRoot,

    [Parameter(Mandatory)]
    [string]$AsaPath,

    [Parameter()]
    [string]$HrRoster,

    [Parameter()]
    [string]$EntraExport,

    [Parameter()]
    [ValidateSet('critical', 'high', 'medium', 'low', 'never')]
    [string]$FailOn = 'critical'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$runFolder = Join-Path -Path $OutputRoot -ChildPath (Get-Date -Format 'yyyy-MM-dd')
New-Item -ItemType Directory -Path $runFolder -Force | Out-Null

$adExport = Join-Path -Path $runFolder -ChildPath 'ad_users.csv'
& (Join-Path -Path $PSScriptRoot -ChildPath 'Export-ADUsers.ps1') -Path $adExport

$arguments = @(
    'audit',
    '--ad', $adExport,
    '--out', (Join-Path -Path $runFolder -ChildPath 'report.html'),
    '--json', (Join-Path -Path $runFolder -ChildPath 'findings.json'),
    '--csv', (Join-Path -Path $runFolder -ChildPath 'findings.csv'),
    '--fail-on', $FailOn
)
if ($HrRoster) { $arguments += @('--hr', $HrRoster) }
if ($EntraExport) { $arguments += @('--entra', $EntraExport) }

& $AsaPath @arguments
$code = $LASTEXITCODE
Write-Output "asa exited with code $code. Report: $(Join-Path -Path $runFolder -ChildPath 'report.html')"
exit $code
