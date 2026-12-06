#Requires -Version 5.1
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Reports
<#
.SYNOPSIS
    Exports Entra ID user MFA registration details for account-security-auditor.

.DESCRIPTION
    Read-only. Uses Microsoft Graph PowerShell to read the "User registration
    details" report (GET /reports/authenticationMethods/userRegistrationDetails)
    and writes one row per user with isAdmin, isMfaRegistered and the registered
    methods.

    Permissions: the AuditLog.Read.All Graph scope, and a signed-in user with
    one of the Reports Reader, Security Reader, Security Administrator or Global
    Reader roles. Depending on your tenant, the report may need Microsoft Entra
    ID P1 or P2 licences.

    With -IncludeAccountEnabled it also reads each user's accountEnabled flag
    (needs the User.Read.All scope) so disabled users can be left out.

.PARAMETER Path
    Output CSV path. Defaults to .\entra_mfa.csv

.PARAMETER IncludeAccountEnabled
    Add an accountEnabled column by reading users through Get-MgUser.

.EXAMPLE
    Install-Module Microsoft.Graph.Reports -Scope CurrentUser
    .\Export-EntraMfa.ps1 -Path .\entra_mfa.csv -IncludeAccountEnabled
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Path = (Join-Path -Path (Get-Location) -ChildPath 'entra_mfa.csv'),

    [Parameter()]
    [switch]$IncludeAccountEnabled
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scopes = @('AuditLog.Read.All')
if ($IncludeAccountEnabled) { $scopes += 'User.Read.All' }
Connect-MgGraph -Scopes $scopes -NoWelcome

$enabledByUpn = @{}
if ($IncludeAccountEnabled) {
    Import-Module Microsoft.Graph.Users
    Get-MgUser -All -Property 'userPrincipalName,accountEnabled' | ForEach-Object {
        $enabledByUpn[$_.UserPrincipalName.ToLowerInvariant()] = $_.AccountEnabled
    }
}

$details = Get-MgReportAuthenticationMethodUserRegistrationDetail -All

$rows = foreach ($d in $details) {
    $row = [ordered]@{
        userPrincipalName = $d.UserPrincipalName
        userDisplayName   = $d.UserDisplayName
        userType          = $d.UserType
        isAdmin           = $d.IsAdmin
        isMfaRegistered   = $d.IsMfaRegistered
        isMfaCapable      = $d.IsMfaCapable
        methodsRegistered = (@($d.MethodsRegistered) -join ';')
    }
    if ($IncludeAccountEnabled) {
        $key = ([string]$d.UserPrincipalName).ToLowerInvariant()
        $row['accountEnabled'] = if ($enabledByUpn.ContainsKey($key)) { $enabledByUpn[$key] } else { '' }
    }
    [pscustomobject]$row
}

$rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
Write-Output ("Exported {0} users to {1}" -f @($rows).Count, (Resolve-Path -Path $Path))
Disconnect-MgGraph | Out-Null
