"""The audit checks.

Each check is a pure function ``(AuditContext) -> list[Finding]`` registered
with its metadata: plain-English explanation, fix, severity and the CIS
Controls v8 safeguard it supports. Adding a check means writing one function
and one ``@check(...)`` decorator.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, time

from . import powershell as ps
from .config import AuditConfig
from .models import ADAccount, CheckInfo, CisSafeguard, EntraUser, Finding, HRRecord, Severity
from .redact import contains_secret, redact

# CIS Critical Security Controls v8 safeguards used below (IDs and titles as published by CIS).
CIS_3_3 = CisSafeguard("3.3", "Configure Data Access Control Lists")
CIS_4_1 = CisSafeguard("4.1", "Establish and Maintain a Secure Configuration Process")
CIS_4_7 = CisSafeguard("4.7", "Manage Default Accounts on Enterprise Assets and Software")
CIS_5_2 = CisSafeguard("5.2", "Use Unique Passwords")
CIS_5_3 = CisSafeguard("5.3", "Disable Dormant Accounts")
CIS_5_4 = CisSafeguard("5.4", "Restrict Administrator Privileges to Dedicated Administrator Accounts")
CIS_5_5 = CisSafeguard("5.5", "Establish and Maintain an Inventory of Service Accounts")
CIS_6_2 = CisSafeguard("6.2", "Establish an Access Revoking Process")
CIS_6_3 = CisSafeguard("6.3", "Require MFA for Externally-Exposed Applications")
CIS_6_5 = CisSafeguard("6.5", "Require MFA for Administrative Access")


@dataclass
class AuditContext:
    config: AuditConfig
    accounts: list[ADAccount]
    ad_fields: set[str]
    entra_users: list[EntraUser] | None = None
    hr_records: list[HRRecord] | None = None
    entra_fields: set[str] = field(default_factory=set)
    _generic_cache: dict[str, bool] = field(default_factory=dict, repr=False)

    @property
    def as_of(self) -> date:
        return self.config.as_of

    def enabled(self) -> Iterable[ADAccount]:
        return (a for a in self.accounts if a.enabled)

    def is_builtin(self, account: ADAccount) -> bool:
        return account.sam.lower() in {b.lower() for b in self.config.builtin_accounts}

    def is_service_account(self, account: ADAccount) -> bool:
        if account.spns:
            return True
        name = account.sam.lower()
        return any(name.startswith(p.lower()) for p in self.config.service_account_prefixes)

    def is_generic(self, account: ADAccount) -> bool:
        key = account.sam.lower()
        if key not in self._generic_cache:
            self._generic_cache[key] = is_generic_name(account.sam, self.config.generic_names)
        return self._generic_cache[key]


@dataclass(frozen=True)
class RegisteredCheck:
    info: CheckInfo
    func: Callable[[AuditContext], list[Finding]]
    requires_ad_fields: tuple[str, ...] = ()
    requires_hr: bool = False
    requires_entra: bool = False
    requires_entra_fields: tuple[str, ...] = ()

    def skip_reason(self, ctx: AuditContext) -> str | None:
        if self.requires_hr and ctx.hr_records is None:
            return "no HR roster supplied (--hr)"
        if self.requires_entra and ctx.entra_users is None:
            return "no Entra ID export supplied (--entra)"
        missing = [f for f in self.requires_ad_fields if f not in ctx.ad_fields]
        if missing:
            return f"AD export has no column for: {', '.join(missing)}"
        missing = [f for f in self.requires_entra_fields if f not in ctx.entra_fields]
        if missing:
            return f"Entra export has no column for: {', '.join(missing)}"
        return None


REGISTRY: dict[str, RegisteredCheck] = {}


def check(
    *,
    id: str,
    title: str,
    category: str,
    severity: Severity,
    cis: CisSafeguard,
    explanation: str,
    fix: str,
    requires_ad_fields: tuple[str, ...] = (),
    requires_hr: bool = False,
    requires_entra: bool = False,
    requires_entra_fields: tuple[str, ...] = (),
) -> Callable[[Callable[[AuditContext], list[Finding]]], Callable[[AuditContext], list[Finding]]]:
    def decorator(func: Callable[[AuditContext], list[Finding]]) -> Callable[[AuditContext], list[Finding]]:
        if id in REGISTRY:
            raise ValueError(f"duplicate check id {id}")
        info = CheckInfo(
            id=id,
            title=title,
            category=category,
            explanation=explanation.strip(),
            fix=fix.strip(),
            cis=cis,
            default_severity=severity,
        )
        REGISTRY[id] = RegisteredCheck(
            info, func, requires_ad_fields, requires_hr, requires_entra, requires_entra_fields
        )
        return func

    return decorator


# --------------------------------------------------------------------------- helpers


def days_since(moment: datetime | None, as_of: date) -> int | None:
    if moment is None:
        return None
    return (as_of - moment.date()).days


def fmt_date(moment: datetime | None) -> str:
    return moment.strftime("%Y-%m-%d") if moment else "never"


_TOKEN_SPLIT = re.compile(r"[^a-z]+")
_FILLER_TOKENS = {"to", "email", "mail", "account", "acct", "room", "desk", "front", "station", "pc"}


def is_generic_name(sam: str, generic_names: Iterable[str]) -> bool:
    """True when every meaningful part of the name is a generic word.

    ``frontdesk2``, ``test.user``, ``scan-to-email`` are generic.
    ``admin.jsmith`` (a dedicated admin account) and ``templeton`` are not.
    """
    generic = {g.lower() for g in generic_names}
    lowered = sam.lower()
    if lowered in generic:
        return True
    tokens = [t for t in _TOKEN_SPLIT.split(lowered) if len(t) > 2]
    if not tokens:
        return False
    if not any(t in generic for t in tokens):
        return False
    return all(t in generic or t in _FILLER_TOKENS for t in tokens)


def admin_account_owner(sam: str, prefixes: Iterable[str], suffixes: Iterable[str]) -> str | None:
    """Return the owner's username for a separate admin account, else ``None``.

    ``adm-jsmith`` -> ``jsmith``; ``jsmith.admin`` -> ``jsmith``; ``jsmith`` -> ``None``.
    """
    lowered = sam.lower()
    for prefix in prefixes:
        if lowered.startswith(prefix.lower()) and len(lowered) > len(prefix):
            return lowered[len(prefix) :]
    for suffix in suffixes:
        if lowered.endswith(suffix.lower()) and len(lowered) > len(suffix):
            return lowered[: -len(suffix)]
    return None


def _days(n: int) -> str:
    return f"{n} day" if n == 1 else f"{n} days"


def _ago(n: int) -> str:
    """``0`` -> ``today``, ``1`` -> ``1 day ago``, ``-3`` -> ``in 3 days``."""
    if n == 0:
        return "today"
    if n < 0:
        return f"in {_days(-n)}"
    return f"{_days(n)} ago"


def _bump(base: Severity, account: ADAccount, to: Severity) -> Severity:
    return to if account.is_privileged else base


def _priv_note(account: ADAccount) -> str:
    return f" Member of {', '.join(account.privileged_groups)}." if account.is_privileged else ""


# --------------------------------------------------------------------------- dormant accounts


@check(
    id="stale-logon",
    title="Enabled accounts with no logon in 90+ days",
    category="Dormant accounts",
    severity=Severity.MEDIUM,
    cis=CIS_5_3,
    explanation="""
These accounts are switched on but nobody has signed in with them for a long time.
Unused accounts are a favourite target: if the password leaks, nobody notices the
login because nobody is using the account. LastLogonDate comes from the replicated
lastLogonTimestamp attribute, which can lag the real last logon by up to about 14 days.
""",
    fix="""
Confirm with the account's manager that it is no longer needed, then disable it and
move it to a "Disabled Users" OU. Delete it after your retention period. Review the
list monthly, or use Search-ADAccount -AccountInactive in a scheduled report.
""",
)
def check_stale_logon(ctx: AuditContext) -> list[Finding]:
    out = []
    for a in ctx.enabled():
        if ctx.is_builtin(a):
            continue
        age = days_since(a.last_logon, ctx.as_of)
        if age is not None and age >= ctx.config.stale_days:
            out.append(
                Finding(
                    "stale-logon",
                    _bump(Severity.MEDIUM, a, Severity.HIGH),
                    a.sam,
                    f"Last logon {fmt_date(a.last_logon)} ({_ago(age)}).{_priv_note(a)}",
                    ps.disable_account(a.sam),
                )
            )
    return out


@check(
    id="never-logged-on",
    title="Accounts never logged on and older than 30 days",
    category="Dormant accounts",
    severity=Severity.MEDIUM,
    cis=CIS_5_3,
    explanation="""
These accounts were created weeks ago and have never been used. Often they are
pre-staged for a hire who never started, or set up for a project that was cancelled.
They usually still have the initial password someone typed or emailed.
""",
    fix="""
Check with HR or the requester whether the account is still needed. If not, disable it.
If it is, reset the password and set "User must change password at next logon".
""",
)
def check_never_logged_on(ctx: AuditContext) -> list[Finding]:
    out = []
    for a in ctx.enabled():
        if ctx.is_builtin(a) or a.last_logon is not None:
            continue
        age = days_since(a.created, ctx.as_of)
        if age is not None and age > ctx.config.never_logon_grace_days:
            out.append(
                Finding(
                    "never-logged-on",
                    _bump(Severity.MEDIUM, a, Severity.HIGH),
                    a.sam,
                    f"Created {fmt_date(a.created)} ({_ago(age)}), never logged on.{_priv_note(a)}",
                    ps.disable_account(a.sam),
                )
            )
    return out


@check(
    id="expired-enabled",
    title="Expired accounts that are still enabled",
    category="Dormant accounts",
    severity=Severity.MEDIUM,
    cis=CIS_6_2,
    explanation="""
The account's expiration date has passed, so Windows blocks interactive logons, but the
account is still enabled. That usually means an offboarding step was missed. Some
services and tools do not honour the expiry date, and anyone can re-enable access by
extending the date instead of going through an approval.
""",
    fix="""
Disable the account and, if the person or contract has ended, remove its group
memberships. Make "disable" part of the contractor offboarding checklist, not just
the expiry date.
""",
    requires_ad_fields=("account_expires",),
)
def check_expired_enabled(ctx: AuditContext) -> list[Finding]:
    cutoff = datetime.combine(ctx.as_of, time.min)
    out = []
    for a in ctx.enabled():
        if a.account_expires is not None and a.account_expires <= cutoff:
            ago = days_since(a.account_expires, ctx.as_of)
            out.append(
                Finding(
                    "expired-enabled",
                    _bump(Severity.MEDIUM, a, Severity.HIGH),
                    a.sam,
                    f"Expired {fmt_date(a.account_expires)} ({_ago(ago)}) but still enabled.{_priv_note(a)}",
                    ps.disable_account(a.sam),
                )
            )
    return out


# --------------------------------------------------------------------------- passwords


@check(
    id="password-never-expires",
    title="Passwords set to never expire",
    category="Passwords",
    severity=Severity.MEDIUM,
    cis=CIS_5_2,
    explanation="""
These accounts are exempt from the password expiry policy, so a password set years ago
(and possibly shared, written down or leaked) still works. On service accounts this is
common, but those passwords are rarely rotated and are often weak.
""",
    fix="""
For people, turn the flag off so the normal policy applies. For service accounts, move
to a group Managed Service Account (gMSA), which rotates a long random password
automatically. If that is not possible, use a 25+ character random password stored in
a password vault and record an owner and rotation date.
""",
    requires_ad_fields=("password_never_expires",),
)
def check_password_never_expires(ctx: AuditContext) -> list[Finding]:
    out = []
    for a in ctx.enabled():
        if not a.password_never_expires:
            continue
        kind = "Service account; consider a gMSA." if ctx.is_service_account(a) else "User account."
        age = days_since(a.password_last_set, ctx.as_of)
        age_text = f" Password last set {fmt_date(a.password_last_set)}" + (
            f" ({_ago(age)})." if age is not None else "."
        )
        out.append(
            Finding(
                "password-never-expires",
                _bump(Severity.MEDIUM, a, Severity.HIGH),
                a.sam,
                f"{kind}{age_text}{_priv_note(a)}",
                ps.set_password_expires(a.sam),
            )
        )
    return out


@check(
    id="password-not-required",
    title="Accounts allowed to have an empty password",
    category="Passwords",
    severity=Severity.HIGH,
    cis=CIS_5_2,
    explanation="""
PASSWD_NOTREQD lets the account's password be set to blank regardless of the domain
password policy. The account may already have an empty password, which means anyone
who knows the username can sign in. The flag is often left behind by migrations or
provisioning scripts.
""",
    fix="""
Clear the flag, then reset the password so it meets policy. Search for the flag regularly:
Get-ADUser -Filter 'PasswordNotRequired -eq $true'.
""",
    requires_ad_fields=("password_not_required",),
)
def check_password_not_required(ctx: AuditContext) -> list[Finding]:
    return [
        Finding(
            "password-not-required",
            _bump(Severity.HIGH, a, Severity.CRITICAL),
            a.sam,
            f"PasswordNotRequired is set.{_priv_note(a)}",
            "\n".join((ps.require_password(a.sam), ps.force_password_change(a.sam))),
        )
        for a in ctx.enabled()
        if a.password_not_required
    ]


@check(
    id="password-too-old",
    title="Passwords older than the policy allows",
    category="Passwords",
    severity=Severity.LOW,
    cis=CIS_5_2,
    explanation="""
These passwords have not changed within the configured maximum age. The longer a
password lives, the more chances it has to be reused elsewhere, phished or cracked from
an old breach. (Privileged accounts are reported separately with a stricter limit.)
""",
    fix="""
Require a password change at next logon. Check that the domain or fine-grained password
policy actually enforces the maximum age you expect, and look for accounts exempted
from it.
""",
)
def check_password_too_old(ctx: AuditContext) -> list[Finding]:
    limit = ctx.config.max_password_age_days
    out = []
    for a in ctx.enabled():
        if a.is_privileged or ctx.is_builtin(a):
            continue
        age = days_since(a.password_last_set, ctx.as_of)
        if age is not None and age > limit:
            out.append(
                Finding(
                    "password-too-old",
                    Severity.LOW,
                    a.sam,
                    f"Password last set {fmt_date(a.password_last_set)} ({_ago(age)}, limit {limit}).",
                    ps.force_password_change(a.sam),
                )
            )
    return out


@check(
    id="description-secret",
    title="Passwords or secrets written in the Description field",
    category="Passwords",
    severity=Severity.CRITICAL,
    cis=CIS_3_3,
    explanation="""
The Description attribute can be read by every authenticated user in the domain, so a
password typed there is effectively published to the whole company and to any attacker
with a foothold. The values are redacted in this report.
""",
    fix="""
Clear the Description, then treat the password as compromised: reset it (and anything
else that shared it). Store credentials in a password manager or vault, never in
directory attributes.
""",
    requires_ad_fields=("description",),
)
def check_description_secret(ctx: AuditContext) -> list[Finding]:
    out = []
    for a in ctx.accounts:
        if a.description and contains_secret(a.description):
            state = "" if a.enabled else " Account is disabled, but the secret may be reused elsewhere."
            out.append(
                Finding(
                    "description-secret",
                    Severity.CRITICAL,
                    a.sam,
                    f"Description: “{redact(a.description)}”.{state}",
                    "\n".join((ps.clear_description(a.sam), ps.force_password_change(a.sam))),
                )
            )
    return out


# --------------------------------------------------------------------------- privileged access


def _admin_members(ctx: AuditContext) -> list[ADAccount]:
    admin_groups = {g.lower() for g in ctx.config.admin_groups}
    return [a for a in ctx.enabled() if any(g.lower() in admin_groups for g in a.privileged_groups)]


@check(
    id="too-many-admins",
    title="Too many accounts with domain admin rights",
    category="Privileged access",
    severity=Severity.MEDIUM,
    cis=CIS_5_4,
    explanation="""
Every member of Domain Admins, Enterprise Admins, Schema Admins or the built-in
Administrators group can take over the whole domain. Each extra member is another
password that, if stolen, ends the game. Most small and mid-size organisations need
only a handful.
""",
    fix="""
Review each member with its owner. Remove people who do not need domain-wide rights
day to day and delegate narrower permissions instead. Give admins a separate admin
account (for example adm-jsmith) used only for admin work. Keep Enterprise Admins and
Schema Admins empty except during planned changes.
""",
)
def check_too_many_admins(ctx: AuditContext) -> list[Finding]:
    members = _admin_members(ctx)
    limit = ctx.config.max_admins
    if len(members) <= limit:
        return []
    severity = Severity.HIGH if len(members) > 2 * limit else Severity.MEDIUM
    names = ", ".join(sorted((a.sam for a in members), key=str.lower))
    commands = "\n".join(ps.list_group_members(g) for g in ctx.config.admin_groups)
    return [
        Finding(
            "too-many-admins",
            severity,
            "Domain admin groups",
            f"{len(members)} enabled accounts have domain admin rights (limit {limit}): {names}.",
            commands,
        )
    ]


@check(
    id="admin-old-password",
    title="Privileged accounts with old passwords",
    category="Privileged access",
    severity=Severity.HIGH,
    cis=CIS_5_2,
    explanation="""
Privileged accounts should change passwords more often than regular users because a
single leaked admin password exposes the whole domain. Old admin passwords also tend
to be ones that were shared during an outage or handed over by someone who left.
""",
    fix="""
Reset the password to a long unique passphrase and store it in a vault. Use a
fine-grained password policy for admin accounts with a shorter maximum age, and
consider Microsoft LAPS for local admin passwords.
""",
)
def check_admin_old_password(ctx: AuditContext) -> list[Finding]:
    limit = ctx.config.admin_max_password_age_days
    out = []
    for a in ctx.enabled():
        if not a.is_privileged:
            continue
        age = days_since(a.password_last_set, ctx.as_of)
        if age is None:
            detail = "Password has never been set (or must change at next logon)."
        elif age > limit:
            detail = f"Password last set {fmt_date(a.password_last_set)} ({_ago(age)}, admin limit {limit})."
        else:
            continue
        out.append(
            Finding(
                "admin-old-password",
                Severity.HIGH,
                a.sam,
                f"{detail}{_priv_note(a)}",
                ps.force_password_change(a.sam),
            )
        )
    return out


@check(
    id="disabled-privileged",
    title="Disabled accounts still in privileged groups",
    category="Privileged access",
    severity=Severity.MEDIUM,
    cis=CIS_6_2,
    explanation="""
A disabled account cannot sign in, but if anyone re-enables it (by mistake, or an
attacker with account-operator rights) it comes back with full admin rights and no
review. It also means the offboarding process removed the login but not the access.
""",
    fix="""
Remove the account from every privileged group. Add "remove group memberships" to the
offboarding checklist so it happens when the account is disabled.
""",
)
def check_disabled_privileged(ctx: AuditContext) -> list[Finding]:
    return [
        Finding(
            "disabled-privileged",
            Severity.MEDIUM,
            a.sam,
            f"Disabled, but still a member of {', '.join(a.privileged_groups)}.",
            "\n".join(ps.remove_from_group(g, a.sam) for g in a.privileged_groups),
        )
        for a in ctx.accounts
        if not a.enabled and a.is_privileged
    ]


@check(
    id="kerberoastable",
    title="Kerberoastable accounts (user accounts with an SPN)",
    category="Privileged access",
    severity=Severity.HIGH,
    cis=CIS_5_5,
    explanation="""
Any domain user can request a Kerberos service ticket for an account that has a Service
Principal Name, and that ticket is encrypted with the account's password. An attacker
can take it offline and guess the password at billions of tries per second
("Kerberoasting"). Human-chosen service passwords often fall in minutes. If the account
is also an admin, cracking it gives the attacker the domain.
""",
    fix="""
Inventory every service account with an owner. Move to group Managed Service Accounts
(gMSA), which use 120-character random passwords. Otherwise use a 25+ character random
password, enable AES encryption for the account, and remove it from admin groups;
services almost never need Domain Admin. Remove SPNs that are no longer used.
""",
    requires_ad_fields=("spns",),
)
def check_kerberoastable(ctx: AuditContext) -> list[Finding]:
    out = []
    for a in ctx.enabled():
        if not a.spns or a.sam.lower() == "krbtgt":
            continue
        age = days_since(a.password_last_set, ctx.as_of)
        age_text = f" Password age {age} days." if age is not None else ""
        spn_text = ", ".join(a.spns[:3]) + (f" (+{len(a.spns) - 3} more)" if len(a.spns) > 3 else "")
        out.append(
            Finding(
                "kerberoastable",
                _bump(Severity.HIGH, a, Severity.CRITICAL),
                a.sam,
                f"SPN: {spn_text}.{age_text}{_priv_note(a)}",
                ps.show_spns(a.sam),
            )
        )
    return out


@check(
    id="unconstrained-delegation",
    title="User accounts trusted for unconstrained delegation",
    category="Privileged access",
    severity=Severity.HIGH,
    cis=CIS_4_1,
    explanation="""
With unconstrained delegation, any user who authenticates to a service running as this
account hands over a reusable copy of their Kerberos ticket. If the account or its
server is compromised, the attacker can impersonate everyone who connected, including
domain admins. Outside domain controllers this setting is almost never needed.
""",
    fix="""
Turn off "Trust this user for delegation to any service". If the application needs
delegation, use constrained or resource-based constrained delegation to the specific
services. Add admin accounts to the Protected Users group or mark them "Account is
sensitive and cannot be delegated".
""",
    requires_ad_fields=("trusted_for_delegation",),
)
def check_unconstrained_delegation(ctx: AuditContext) -> list[Finding]:
    return [
        Finding(
            "unconstrained-delegation",
            _bump(Severity.HIGH, a, Severity.CRITICAL),
            a.sam,
            f"TrustedForDelegation is set.{_priv_note(a)}",
            ps.remove_unconstrained_delegation(a.sam),
        )
        for a in ctx.enabled()
        if a.trusted_for_delegation
    ]


# --------------------------------------------------------------------------- account inventory


@check(
    id="generic-account",
    title="Generic or shared account names",
    category="Account inventory",
    severity=Severity.MEDIUM,
    cis=CIS_4_7,
    explanation="""
Accounts like "frontdesk", "scanner" or "test" are usually shared by several people or
were created for a one-off job. Nobody owns them, their passwords get passed around, and
the logs cannot tell you which person did what. Default names like "Administrator"
are also the first ones attackers try.
""",
    fix="""
Give each person their own account. For devices such as scanners, use a dedicated
service account with only the rights it needs and a strong vaulted password. Disable
test and temp accounts when the work is done. Rename and disable the built-in
Administrator and keep a separate, named break-glass account.
""",
)
def check_generic_account(ctx: AuditContext) -> list[Finding]:
    out = []
    for a in ctx.enabled():
        if ctx.is_builtin(a) or not ctx.is_generic(a):
            continue
        last = days_since(a.last_logon, ctx.as_of)
        last_text = f"last logon {fmt_date(a.last_logon)}" + (f" ({_ago(last)})" if last is not None else "")
        out.append(
            Finding(
                "generic-account",
                _bump(Severity.MEDIUM, a, Severity.HIGH),
                a.sam,
                f"Name looks generic or shared; {last_text}.{_priv_note(a)}",
                ps.show_account(a.sam, "LastLogonDate", "Description", "MemberOf", "Manager"),
            )
        )
    return out


@check(
    id="not-on-hr-roster",
    title="Enabled accounts with no active employee on the HR roster",
    category="Account inventory",
    severity=Severity.HIGH,
    cis=CIS_6_2,
    explanation="""
These enabled accounts do not match an active person on the HR roster by employee ID,
username or email. Most often they belong to people who left and were never offboarded,
which means a former employee may still be able to sign in. Separate admin accounts
(adm-jsmith, jsmith.admin) are matched through their owner's username. Service,
built-in and generic accounts are covered by other checks and are left out here.
""",
    fix="""
Send the list to HR and each account's manager to confirm. Disable accounts for people
who have left. Fix the joiner/mover/leaver process so HR terminations trigger account
disablement the same day, and fill in employeeID in AD so future matches are exact.
""",
    requires_hr=True,
)
def check_not_on_hr_roster(ctx: AuditContext) -> list[Finding]:
    if ctx.hr_records is None:
        return []
    by_id: dict[str, HRRecord] = {}
    by_sam: dict[str, HRRecord] = {}
    by_email: dict[str, HRRecord] = {}
    for r in ctx.hr_records:
        # An active record wins over an inactive one for the same key (rehires).
        for index, raw_key in ((by_id, r.employee_id), (by_sam, r.sam), (by_email, r.email)):
            key = raw_key.lower()
            if key and (key not in index or r.active):
                index[key] = r

    def hr_match(account: ADAccount) -> HRRecord | None:
        return (
            (by_id.get(account.employee_id.lower()) if account.employee_id else None)
            or by_sam.get(account.sam.lower())
            or (by_email.get(account.mail) if account.mail else None)
            or (by_email.get(account.upn) if account.upn else None)
        )

    accounts_by_sam = {a.sam.lower(): a for a in ctx.accounts}
    out = []
    for a in ctx.enabled():
        if ctx.is_builtin(a) or ctx.is_service_account(a) or ctx.is_generic(a):
            continue
        owner = admin_account_owner(a.sam, ctx.config.admin_account_prefixes, ctx.config.admin_account_suffixes)
        match = hr_match(a)
        if match is None and owner:
            # A separate admin account belongs to whoever owns the everyday account it is named after.
            owner_account = accounts_by_sam.get(owner)
            match = hr_match(owner_account) if owner_account else by_sam.get(owner)
        if match is not None and match.active:
            continue
        last = days_since(a.last_logon, ctx.as_of)
        last_text = f"Last logon {fmt_date(a.last_logon)}" + (f" ({_ago(last)})" if last is not None else "")
        prefix = f"Admin account of {owner!r}. " if owner else ""
        if match is not None:
            reason = f"{prefix}HR roster lists {match.name or match.sam or 'this person'} as no longer active."
        else:
            reason = f"{prefix}No match on the HR roster."
        manager = f" Manager: {a.manager}." if a.manager else ""
        out.append(
            Finding(
                "not-on-hr-roster",
                _bump(Severity.HIGH, a, Severity.CRITICAL),
                a.sam,
                f"{reason} {last_text}.{manager}{_priv_note(a)}",
                ps.disable_account(a.sam),
            )
        )
    return out


# --------------------------------------------------------------------------- Entra ID


@check(
    id="entra-admin-no-mfa",
    title="Entra ID admins without MFA registered",
    category="Multi-factor authentication",
    severity=Severity.CRITICAL,
    cis=CIS_6_5,
    explanation="""
These accounts hold an Entra ID admin role but have no multi-factor method registered,
so a phished or guessed password is enough to take over the tenant: mailboxes, users,
and often the on-premises domain through sync.
""",
    fix="""
Have each admin register a phishing-resistant method (FIDO2 key, Windows Hello for
Business or Microsoft Authenticator passkey) today. Enforce it with a Conditional Access
policy that requires MFA for all directory roles, and keep two excluded, monitored
break-glass accounts.
""",
    requires_entra=True,
    requires_entra_fields=("is_admin",),
)
def check_entra_admin_no_mfa(ctx: AuditContext) -> list[Finding]:
    if ctx.entra_users is None:
        return []
    return [
        Finding(
            "entra-admin-no-mfa",
            Severity.CRITICAL,
            u.upn,
            f"Admin role holder with no MFA method registered ({u.display_name or 'no display name'}).",
            ps.entra_require_mfa_registration(u.upn),
            source="Entra ID",
        )
        for u in ctx.entra_users
        if u.enabled and u.is_admin and not u.mfa_registered
    ]


@check(
    id="entra-user-no-mfa",
    title="Entra ID users without MFA registered",
    category="Multi-factor authentication",
    severity=Severity.HIGH,
    cis=CIS_6_3,
    explanation="""
These member accounts have no multi-factor method registered. If MFA is required by
policy they will be prompted to register at next sign-in, and whoever signs in first
(possibly an attacker with the password) gets to register their own device.
""",
    fix="""
Run a registration campaign (Entra admin center > Protection > Authentication methods >
Registration campaign) and require MFA for all users through Conditional Access or
Security Defaults. Block sign-in for accounts that should not be in use.
""",
    requires_entra=True,
)
def check_entra_user_no_mfa(ctx: AuditContext) -> list[Finding]:
    if ctx.entra_users is None:
        return []
    return [
        Finding(
            "entra-user-no-mfa",
            Severity.HIGH,
            u.upn,
            f"No MFA method registered ({u.display_name or 'no display name'}).",
            ps.entra_require_mfa_registration(u.upn),
            source="Entra ID",
        )
        for u in ctx.entra_users
        if u.enabled and not u.is_admin and not u.mfa_registered and u.user_type.lower() != "guest"
    ]
