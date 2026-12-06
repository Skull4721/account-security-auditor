#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Exports Active Directory user accounts to a CSV file for account-security-auditor.

.DESCRIPTION
    Read-only. Runs Get-ADUser -Filter * with the properties the auditor needs and
    writes one row per user. It changes nothing in Active Directory.

    Dates are written in ISO 8601 ("o" format) so the file parses the same way on
    any machine regardless of regional settings. Multi-valued attributes
    (MemberOf, ServicePrincipalName) are joined with semicolons.

    The PrivilegedGroups column lists the privileged groups each user belongs to
    INCLUDING nested membership. It is computed with the LDAP "in chain" matching
    rule (1.2.840.113556.1.4.1941), which avoids the 5,000-member limit and the
    cross-domain errors of Get-ADGroupMember -Recursive.

    Needs: the ActiveDirectory module (RSAT) and an account that can read user
    objects. A normal domain user can read all of these attributes.

.PARAMETER Path
    Output CSV path. Defaults to .\ad_users.csv

.PARAMETER SearchBase
    Optional OU distinguished name to limit the export to.

.PARAMETER Server
    Optional domain controller or domain name to query.

.PARAMETER PrivilegedGroup
    Names of the groups to treat as privileged. Use the names from your domain
    if they are localised (for example the German "Domaenen-Admins").

.EXAMPLE
    .\Export-ADUsers.ps1 -Path .\ad_users.csv

.EXAMPLE
    .\Export-ADUsers.ps1 -SearchBase 'OU=Staff,DC=corp,DC=example,DC=com' -Server dc01.corp.example.com
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Path = (Join-Path -Path (Get-Location) -ChildPath 'ad_users.csv'),

    [Parameter()]
    [string]$SearchBase,

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [string[]]$PrivilegedGroup = @(
        'Domain Admins', 'Enterprise Admins', 'Administrators',
        'Schema Admins', 'Account Operators', 'Backup Operators'
    )
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module ActiveDirectory

$adParams = @{}
if ($Server) { $adParams['Server'] = $Server }

function ConvertTo-IsoDate {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    return ([datetime]$Value).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Join-MultiValue {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    return (@($Value) | ForEach-Object { [string]$_ }) -join ';'
}

# --- Privileged membership, including nested groups -----------------------------
$privileged = @{}   # user DN -> List[string] of privileged group names
foreach ($groupName in $PrivilegedGroup) {
    try {
        $group = Get-ADGroup -Identity $groupName @adParams
    }
    catch {
        # Enterprise Admins and Schema Admins only exist in the forest root domain.
        Write-Warning "Group '$groupName' was not found in this domain; skipping it."
        continue
    }
    $filter = "(memberOf:1.2.840.113556.1.4.1941:=$($group.DistinguishedName))"
    $members = Get-ADUser -LDAPFilter $filter @adParams
    foreach ($member in $members) {
        $key = $member.DistinguishedName
        if (-not $privileged.ContainsKey($key)) {
            $privileged[$key] = New-Object 'System.Collections.Generic.List[string]'
        }
        if (-not $privileged[$key].Contains($group.Name)) {
            $privileged[$key].Add($group.Name)
        }
    }
}

# --- Users -------------------------------------------------------------------------
$properties = @(
    'SamAccountName', 'DisplayName', 'UserPrincipalName', 'mail', 'EmployeeID',
    'Enabled', 'LastLogonDate', 'PasswordLastSet', 'PasswordNeverExpires',
    'PasswordNotRequired', 'MemberOf', 'Description', 'Manager', 'whenCreated',
    'AdminCount', 'ServicePrincipalName', 'TrustedForDelegation', 'AccountExpirationDate'
)
$userParams = @{ Filter = '*'; Properties = $properties } + $adParams
if ($SearchBase) { $userParams['SearchBase'] = $SearchBase }

Write-Verbose 'Reading user accounts...'
$users = Get-ADUser @userParams

$rows = foreach ($user in $users) {
    $privilegedGroups = ''
    if ($privileged.ContainsKey($user.DistinguishedName)) {
        $privilegedGroups = $privileged[$user.DistinguishedName] -join ';'
    }
    [pscustomobject][ordered]@{
        SamAccountName        = $user.SamAccountName
        DisplayName           = $user.DisplayName
        UserPrincipalName     = $user.UserPrincipalName
        mail                  = $user.mail
        EmployeeID            = $user.EmployeeID
        Enabled               = $user.Enabled
        LastLogonDate         = ConvertTo-IsoDate -Value $user.LastLogonDate
        PasswordLastSet       = ConvertTo-IsoDate -Value $user.PasswordLastSet
        PasswordNeverExpires  = $user.PasswordNeverExpires
        PasswordNotRequired   = $user.PasswordNotRequired
        MemberOf              = Join-MultiValue -Value $user.MemberOf
        PrivilegedGroups      = $privilegedGroups
        Description           = $user.Description
        Manager               = $user.Manager
        whenCreated           = ConvertTo-IsoDate -Value $user.whenCreated
        AdminCount            = $user.AdminCount
        ServicePrincipalName  = Join-MultiValue -Value $user.ServicePrincipalName
        TrustedForDelegation  = $user.TrustedForDelegation
        AccountExpirationDate = ConvertTo-IsoDate -Value $user.AccountExpirationDate
    }
}

$rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
Write-Output ("Exported {0} accounts to {1}" -f @($rows).Count, (Resolve-Path -Path $Path))
Write-Output 'This file contains account metadata. Store it securely and delete it after the audit.'
