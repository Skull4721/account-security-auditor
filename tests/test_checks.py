from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from account_security_auditor import checks as c
from account_security_auditor.config import AuditConfig
from account_security_auditor.models import EntraUser, HRRecord, Severity
from tests.conftest import AS_OF, days_before, make_account

DA = ("Domain Admins",)


def subjects(findings) -> list[str]:
    return [f.subject for f in findings]


# --------------------------------------------------------------------------- helpers


def test_days_since_and_fmt_date() -> None:
    assert c.days_since(None, AS_OF) is None
    assert c.days_since(days_before(10, hour=23), AS_OF) == 10
    assert c.fmt_date(None) == "never"
    assert c.fmt_date(datetime(2024, 1, 2, 3, 4)) == "2024-01-02"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("frontdesk", True), ("FrontDesk2", True), ("test.user", True), ("temp01", True),
        ("scan-to-email", True), ("kiosk-lobby", True), ("Administrator", True), ("scanner", True),
        ("admin.jsmith", False), ("adm-jsmith", False), ("templeton", False), ("jtest", False),
        ("jdoe", False), ("12345", False), ("testa.nguyen", False),
    ],
)  # fmt: skip
def test_is_generic_name(name: str, expected: bool) -> None:
    assert c.is_generic_name(name, AuditConfig().generic_names) is expected


@pytest.mark.parametrize(
    ("sam", "owner"),
    [("adm-jsmith", "jsmith"), ("ADMIN.JSmith", "jsmith"), ("jsmith.admin", "jsmith"), ("jsmith-adm", "jsmith"),
     ("jsmith", None), ("adm-", None), ("admin", None)],
)  # fmt: skip
def test_admin_account_owner(sam: str, owner: str | None) -> None:
    cfg = AuditConfig()
    assert c.admin_account_owner(sam, cfg.admin_account_prefixes, cfg.admin_account_suffixes) == owner


def test_registry_ids_are_unique_and_documented() -> None:
    assert len(c.REGISTRY) == 16
    for check_id, registered in c.REGISTRY.items():
        info = registered.info
        assert info.id == check_id
        assert info.explanation
        assert info.fix
        assert info.cis.id
        assert info.cis.title


def test_duplicate_check_id_is_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        c.check(
            id="stale-logon", title="x", category="x", severity=Severity.LOW,
            cis=c.CIS_5_3, explanation="x", fix="x",
        )(lambda ctx: [])  # fmt: skip


# --------------------------------------------------------------------------- dormant accounts


def test_stale_logon_threshold_is_inclusive(make_ctx) -> None:
    accounts = [
        make_account("exactly90", last_logon=days_before(90)),
        make_account("day89", last_logon=days_before(89)),
        make_account("disabled", enabled=False, last_logon=days_before(400)),
        make_account("never", last_logon=None),
        make_account("krbtgt", last_logon=days_before(400)),
        make_account("adm-old", last_logon=days_before(200), privileged_groups=DA),
    ]
    findings = c.check_stale_logon(make_ctx(accounts))
    assert subjects(findings) == ["exactly90", "adm-old"]
    assert findings[0].severity is Severity.MEDIUM
    assert findings[1].severity is Severity.HIGH  # privileged bump
    assert "90 days ago" in findings[0].detail
    assert findings[0].remediation == "Disable-ADAccount -Identity 'exactly90' -WhatIf"


def test_stale_logon_respects_configured_threshold(make_ctx) -> None:
    cfg = AuditConfig(as_of=AS_OF, stale_days=30)
    findings = c.check_stale_logon(make_ctx([make_account("a", last_logon=days_before(45))], cfg=cfg))
    assert subjects(findings) == ["a"]


def test_never_logged_on_grace_period(make_ctx) -> None:
    accounts = [
        make_account("day30", last_logon=None, created=days_before(30)),
        make_account("day31", last_logon=None, created=days_before(31)),
        make_account("unknown-created", last_logon=None, created=None),
        make_account("used", last_logon=days_before(1), created=days_before(500)),
        make_account("Guest", last_logon=None, created=days_before(500)),
    ]
    assert subjects(c.check_never_logged_on(make_ctx(accounts))) == ["day31"]


def test_expired_enabled_boundary_is_start_of_today(make_ctx) -> None:
    midnight = datetime.combine(AS_OF, datetime.min.time())
    accounts = [
        make_account("expired-midnight", account_expires=midnight),
        make_account("expires-later-today", account_expires=midnight + timedelta(hours=17)),
        make_account("expired-last-year", account_expires=midnight - timedelta(days=365)),
        make_account("no-expiry", account_expires=None),
        make_account("disabled", enabled=False, account_expires=midnight - timedelta(days=3)),
    ]
    findings = c.check_expired_enabled(make_ctx(accounts))
    assert subjects(findings) == ["expired-midnight", "expired-last-year"]
    assert "(today)" in findings[0].detail
    assert "365 days ago" in findings[1].detail


def test_singular_day_wording(make_ctx) -> None:
    midnight = datetime.combine(AS_OF, datetime.min.time())
    (f,) = c.check_expired_enabled(make_ctx([make_account("a", account_expires=midnight - timedelta(days=1))]))
    assert "(1 day ago)" in f.detail


# --------------------------------------------------------------------------- passwords


def test_password_never_expires_distinguishes_service_accounts(make_ctx) -> None:
    accounts = [
        make_account("svc_sql", password_never_expires=True, spns=("MSSQLSvc/sql01",)),
        make_account("svc_backup", password_never_expires=True),
        make_account("jdoe", password_never_expires=True, password_last_set=None),
        make_account("boss", password_never_expires=True, privileged_groups=DA),
        make_account("normal"),
        make_account("off", enabled=False, password_never_expires=True),
    ]
    findings = {f.subject: f for f in c.check_password_never_expires(make_ctx(accounts))}
    assert set(findings) == {"svc_sql", "svc_backup", "jdoe", "boss"}
    assert "gMSA" in findings["svc_sql"].detail
    assert "gMSA" in findings["svc_backup"].detail  # matched by name prefix
    assert findings["jdoe"].detail.startswith("User account.")
    assert "never." in findings["jdoe"].detail
    assert findings["boss"].severity is Severity.HIGH
    assert "-PasswordNeverExpires $false -WhatIf" in findings["jdoe"].remediation


def test_password_not_required(make_ctx) -> None:
    accounts = [
        make_account("a", password_not_required=True),
        make_account("b", password_not_required=True, privileged_groups=DA),
        make_account("c", password_not_required=True, enabled=False),
    ]
    findings = c.check_password_not_required(make_ctx(accounts))
    assert [(f.subject, f.severity) for f in findings] == [("a", Severity.HIGH), ("b", Severity.CRITICAL)]
    assert "-PasswordNotRequired $false" in findings[0].remediation


def test_password_too_old_boundary_and_exclusions(make_ctx) -> None:
    accounts = [
        make_account("day365", password_last_set=days_before(365)),
        make_account("day366", password_last_set=days_before(366)),
        make_account("unset", password_last_set=None),
        make_account("admin", password_last_set=days_before(900), privileged_groups=DA),
        make_account("krbtgt", password_last_set=days_before(3000)),
    ]
    findings = c.check_password_too_old(make_ctx(accounts))
    assert subjects(findings) == ["day366"]
    assert findings[0].severity is Severity.LOW


def test_description_secret_is_redacted_and_includes_disabled_accounts(make_ctx) -> None:
    accounts = [
        make_account("svc", description="SQL svc - pw: Spr1ng2019!"),
        make_account("gone", enabled=False, description="temp password Welcome1"),
        make_account("ok", description="Password never expires per vendor"),
        make_account("blank", description=""),
    ]
    findings = c.check_description_secret(make_ctx(accounts))
    assert subjects(findings) == ["svc", "gone"]
    assert all(f.severity is Severity.CRITICAL for f in findings)
    assert "Spr1ng2019" not in findings[0].detail
    assert "[REDACTED]" in findings[0].detail
    assert "Welcome1" not in findings[1].detail
    assert "disabled" in findings[1].detail
    assert "-Clear description" in findings[0].remediation


# --------------------------------------------------------------------------- privileged access


def test_too_many_admins(make_ctx) -> None:
    admins = [make_account(f"adm{i}", privileged_groups=DA) for i in range(6)]
    others = [
        make_account("backup", privileged_groups=("Backup Operators",)),  # not a domain-admin group
        make_account("off", enabled=False, privileged_groups=DA),
    ]
    (finding,) = c.check_too_many_admins(make_ctx(admins + others))
    assert finding.severity is Severity.MEDIUM
    assert finding.subject == "Domain admin groups"
    assert "6 enabled accounts" in finding.detail
    assert "limit 5" in finding.detail
    assert "backup" not in finding.detail
    assert "Get-ADGroupMember -Identity 'Domain Admins' -Recursive" in finding.remediation


def test_too_many_admins_at_limit_and_high_severity(make_ctx) -> None:
    five = [make_account(f"adm{i}", privileged_groups=DA) for i in range(5)]
    assert c.check_too_many_admins(make_ctx(five)) == []
    eleven = [make_account(f"adm{i}", privileged_groups=DA) for i in range(11)]
    (finding,) = c.check_too_many_admins(make_ctx(eleven))
    assert finding.severity is Severity.HIGH


def test_admin_old_password(make_ctx) -> None:
    accounts = [
        make_account("adm-180", privileged_groups=DA, password_last_set=days_before(180)),
        make_account("adm-181", privileged_groups=DA, password_last_set=days_before(181)),
        make_account("adm-unset", privileged_groups=("Account Operators",), password_last_set=None),
        make_account("user-old", password_last_set=days_before(900)),
        make_account("adm-off", enabled=False, privileged_groups=DA, password_last_set=days_before(900)),
    ]
    findings = c.check_admin_old_password(make_ctx(accounts))
    assert subjects(findings) == ["adm-181", "adm-unset"]
    assert "never been set" in findings[1].detail


def test_disabled_privileged_removes_from_each_group(make_ctx) -> None:
    accounts = [
        make_account("gone", enabled=False, privileged_groups=("Domain Admins", "Enterprise Admins")),
        make_account("gone-user", enabled=False),
        make_account("active", privileged_groups=DA),
    ]
    (finding,) = c.check_disabled_privileged(make_ctx(accounts))
    assert finding.subject == "gone"
    assert finding.remediation.splitlines() == [
        "Remove-ADGroupMember -Identity 'Domain Admins' -Members 'gone' -WhatIf",
        "Remove-ADGroupMember -Identity 'Enterprise Admins' -Members 'gone' -WhatIf",
    ]


def test_kerberoastable(make_ctx) -> None:
    accounts = [
        make_account("svc_web", spns=("HTTP/a", "HTTP/b", "HTTP/c", "HTTP/d")),
        make_account("svc_da", spns=("HTTP/x",), privileged_groups=DA, password_last_set=None),
        make_account("krbtgt", spns=("kadmin/changepw",)),
        make_account("svc_off", enabled=False, spns=("HTTP/y",)),
        make_account("nospn"),
    ]
    findings = {f.subject: f for f in c.check_kerberoastable(make_ctx(accounts))}
    assert set(findings) == {"svc_web", "svc_da"}
    assert findings["svc_da"].severity is Severity.CRITICAL
    assert findings["svc_web"].severity is Severity.HIGH
    assert "(+1 more)" in findings["svc_web"].detail
    assert "Password age 30 days" in findings["svc_web"].detail
    assert "Password age" not in findings["svc_da"].detail
    assert findings["svc_web"].remediation == "setspn -L 'svc_web'"


def test_unconstrained_delegation(make_ctx) -> None:
    accounts = [
        make_account("svc_web", trusted_for_delegation=True),
        make_account("svc_da", trusted_for_delegation=True, privileged_groups=DA),
        make_account("off", enabled=False, trusted_for_delegation=True),
    ]
    findings = c.check_unconstrained_delegation(make_ctx(accounts))
    assert [(f.subject, f.severity) for f in findings] == [("svc_web", Severity.HIGH), ("svc_da", Severity.CRITICAL)]
    assert "-TrustedForDelegation $false -WhatIf" in findings[0].remediation


# --------------------------------------------------------------------------- inventory


def test_generic_accounts(make_ctx) -> None:
    accounts = [
        make_account("frontdesk"),
        make_account("test", last_logon=None),
        make_account("Administrator", privileged_groups=DA),
        make_account("Guest"),  # built-in, excluded
        make_account("scanner", enabled=False),
        make_account("adm-jsmith", privileged_groups=DA),
    ]
    findings = {f.subject: f for f in c.check_generic_account(make_ctx(accounts))}
    assert set(findings) == {"frontdesk", "test", "Administrator"}
    assert findings["Administrator"].severity is Severity.HIGH
    assert "last logon never" in findings["test"].detail


def test_not_on_hr_roster_matching_rules(make_ctx) -> None:
    hr = [
        HRRecord(employee_id="E1", name="By Id"),
        HRRecord(email="mail.match@example.com", name="By Mail"),
        HRRecord(email="upn.match@example.com", name="By UPN"),
        HRRecord(sam="samuser", name="By Sam"),
        HRRecord(employee_id="E9", email="left@example.com", name="Left Person", active=False),
        HRRecord(sam="rehire", name="Old Record", active=False),
        HRRecord(sam="rehire", name="New Record", active=True),
        HRRecord(sam="REHIRE2", name="New Record 2", active=True),
        HRRecord(sam="rehire2", name="Old Record 2", active=False),
        HRRecord(employee_id="E5", name="Owner"),
    ]
    accounts = [
        make_account("x1", employee_id="e1", mail="", upn=""),
        make_account("x2", mail="mail.match@example.com", upn=""),
        make_account("x3", mail="", upn="upn.match@example.com"),
        make_account("SamUser", mail="", upn=""),
        make_account("left", employee_id="E9"),
        make_account("rehire", mail="", upn=""),
        make_account("rehire2", mail="", upn=""),
        make_account("ghost", manager="Big Boss"),
        make_account("ghost-off", enabled=False),
        make_account("svc_app"),
        make_account("frontdesk"),
        make_account("krbtgt"),
        # Admin accounts are matched through the owner's everyday account.
        make_account("jowner", employee_id="E5"),
        make_account("adm-jowner", privileged_groups=DA, mail="", upn=""),
        make_account("adm-nobody", privileged_groups=DA, mail="", upn=""),
        make_account("adm-samuser", privileged_groups=DA, mail="", upn=""),
    ]
    findings = {f.subject: f for f in c.check_not_on_hr_roster(make_ctx(accounts, hr=hr))}
    assert set(findings) == {"left", "ghost", "adm-nobody"}
    assert "Left Person as no longer active" in findings["left"].detail
    assert findings["ghost"].detail.startswith("No match on the HR roster.")
    assert "Manager: Big Boss." in findings["ghost"].detail
    assert findings["adm-nobody"].detail.startswith("Admin account of 'nobody'.")
    assert findings["adm-nobody"].severity is Severity.CRITICAL
    assert findings["ghost"].severity is Severity.HIGH


def test_not_on_hr_roster_skipped_without_roster(make_ctx) -> None:
    ctx = make_ctx([make_account("a")])
    assert c.REGISTRY["not-on-hr-roster"].skip_reason(ctx) == "no HR roster supplied (--hr)"
    assert c.check_not_on_hr_roster(ctx) == []


# --------------------------------------------------------------------------- Entra


def test_entra_checks(make_ctx) -> None:
    entra = [
        EntraUser("admin-ok@example.com", is_admin=True, mfa_registered=True),
        EntraUser("admin-bad@example.com", display_name="Bad Admin", is_admin=True),
        EntraUser("admin-disabled@example.com", is_admin=True, enabled=False),
        EntraUser("user-bad@example.com"),
        EntraUser("user-ok@example.com", mfa_registered=True),
        EntraUser("guest#EXT#@example.com", user_type="Guest"),
        EntraUser("user-off@example.com", enabled=False),
    ]
    ctx = make_ctx(entra=entra)
    admins = c.check_entra_admin_no_mfa(ctx)
    users = c.check_entra_user_no_mfa(ctx)
    assert [(f.subject, f.severity, f.source) for f in admins] == [
        ("admin-bad@example.com", Severity.CRITICAL, "Entra ID")
    ]
    assert "Bad Admin" in admins[0].detail
    assert subjects(users) == ["user-bad@example.com"]
    assert "no display name" in users[0].detail
    assert "Get-MgUserAuthenticationMethod -UserId 'user-bad@example.com'" in users[0].remediation


def test_entra_checks_skip_without_export(make_ctx) -> None:
    ctx = make_ctx([make_account()])
    assert c.REGISTRY["entra-user-no-mfa"].skip_reason(ctx) == "no Entra ID export supplied (--entra)"
    assert c.check_entra_user_no_mfa(ctx) == []
    assert c.check_entra_admin_no_mfa(ctx) == []


def test_skip_reason_for_missing_ad_column(make_ctx) -> None:
    ctx = make_ctx([make_account()], fields={"sam", "enabled", "last_logon", "password_last_set", "created"})
    assert c.REGISTRY["kerberoastable"].skip_reason(ctx) == "AD export has no column for: spns"
    assert c.REGISTRY["stale-logon"].skip_reason(ctx) is None


@pytest.mark.parametrize(("n", "text"), [(0, "today"), (1, "1 day ago"), (2, "2 days ago"), (-1, "in 1 day")])
def test_ago_wording(n: int, text: str) -> None:
    assert c._ago(n) == text


def test_entra_admin_check_skipped_without_admin_column(make_ctx) -> None:
    ctx = make_ctx(entra=[EntraUser("a@example.com")])
    ctx.entra_fields = {"upn", "mfa_capable"}
    assert c.REGISTRY["entra-admin-no-mfa"].skip_reason(ctx) == "Entra export has no column for: is_admin"
    assert c.REGISTRY["entra-user-no-mfa"].skip_reason(ctx) is None
