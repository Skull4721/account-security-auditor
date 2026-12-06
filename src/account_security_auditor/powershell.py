"""Build PowerShell remediation commands as text.

The auditor never runs these. They are printed in the report for an admin to
read, adjust and run. Commands that change state include ``-WhatIf`` so a
copy-paste does a dry run first.
"""

from __future__ import annotations


def ps_quote(value: str) -> str:
    """Quote a value as a PowerShell single-quoted string literal.

    Inside single quotes PowerShell only treats ``'`` (and its typographic
    variants) specially, and doubling it escapes it. No variable expansion or
    subexpressions happen, so account names cannot inject code.
    """
    escaped = value
    for quote in ("'", "‘", "’", "‚", "‛"):
        escaped = escaped.replace(quote, quote * 2)
    return f"'{escaped}'"


def disable_account(sam: str) -> str:
    return f"Disable-ADAccount -Identity {ps_quote(sam)} -WhatIf"


def show_account(sam: str, *properties: str) -> str:
    props = ",".join(properties) if properties else "*"
    return f"Get-ADUser -Identity {ps_quote(sam)} -Properties {props}"


def set_password_expires(sam: str) -> str:
    return f"Set-ADUser -Identity {ps_quote(sam)} -PasswordNeverExpires $false -WhatIf"


def require_password(sam: str) -> str:
    return f"Set-ADUser -Identity {ps_quote(sam)} -PasswordNotRequired $false -WhatIf"


def force_password_change(sam: str) -> str:
    return f"Set-ADUser -Identity {ps_quote(sam)} -ChangePasswordAtLogon $true -WhatIf"


def remove_from_group(group: str, sam: str) -> str:
    return f"Remove-ADGroupMember -Identity {ps_quote(group)} -Members {ps_quote(sam)} -WhatIf"


def list_group_members(group: str) -> str:
    return f"Get-ADGroupMember -Identity {ps_quote(group)} -Recursive | Select-Object Name,SamAccountName,objectClass"


def clear_description(sam: str) -> str:
    return f"Set-ADUser -Identity {ps_quote(sam)} -Clear description -WhatIf"


def remove_unconstrained_delegation(sam: str) -> str:
    return f"Set-ADAccountControl -Identity {ps_quote(sam)} -TrustedForDelegation $false -WhatIf"


def show_spns(sam: str) -> str:
    return f"setspn -L {ps_quote(sam)}"


def entra_require_mfa_registration(upn: str) -> str:
    # Read-only lookup: MFA is enforced through Conditional Access policy, not per user.
    return (
        "Get-MgUserAuthenticationMethod -UserId "
        f"{ps_quote(upn)} | Select-Object Id,@{{n='Type';e={{$_.AdditionalProperties['@odata.type']}}}}"
    )
