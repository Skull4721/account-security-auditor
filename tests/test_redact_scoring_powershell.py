from __future__ import annotations

import pytest

from account_security_auditor import powershell as ps
from account_security_auditor.models import Finding, Severity
from account_security_auditor.redact import REDACTED, contains_secret, find_secrets, redact
from account_security_auditor.scoring import risk_points, risk_rating, risk_score

# --------------------------------------------------------------------------- redaction


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("SQL service - pw: Spr1ng2019!", "SQL service - pw: [REDACTED]"),
        ("Temp password: Welcome1!", "Temp password: [REDACTED]"),
        ("password=hunter2; owner IT", "password=[REDACTED]; owner IT"),
        ("Front desk shared login - password Clinic2023", "Front desk shared login - password [REDACTED]"),
        ("initial pwd is Summer#24 change asap", "initial pwd is [REDACTED] change asap"),
        ("password set to Spring#1", "password set to [REDACTED]"),
        ("PIN 4432 for the door", "PIN [REDACTED] for the door"),
        ("Kennwort: Sommer2024", "Kennwort: [REDACTED]"),
        ("api key = abcd-1234-efgh", "api key = [REDACTED]"),
        ("pw: one, PWD: two", "pw: [REDACTED], PWD: [REDACTED]"),
        ("Pass: plainword", "Pass: [REDACTED]"),  # explicit separator: redact even without digits
    ],
)
def test_redact_detects_and_masks(text: str, expected: str) -> None:
    assert contains_secret(text)
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Password never expires per IT policy",
        "Password reset 2024-03-02 per ticket #4411",
        "password changed 3/14/2024",
        "Built-in account for administering the computer/domain",
        "Token ring printer in lab",
        "Bypass proxy for scanner",
        "Passed audit 2023",
        "Pinto Street clinic",
        "Password stored in vault",
        "pw is ok",
        "",
    ],
)
def test_redact_leaves_harmless_descriptions_alone(text: str) -> None:
    assert not contains_secret(text)
    assert redact(text) == text


def test_find_secrets_spans() -> None:
    (match,) = find_secrets("pw: abc123")
    assert match.keyword == "pw"
    assert "pw: abc123"[match.start : match.end] == "abc123"
    assert REDACTED == "[REDACTED]"


# --------------------------------------------------------------------------- scoring


def _f(check: str, severity: Severity, n: int = 1) -> list[Finding]:
    return [Finding(check, severity, f"u{i}", "") for i in range(n)]


def test_score_is_zero_with_no_findings() -> None:
    assert risk_score([]) == 0
    assert risk_rating(0) == "Low"


def test_score_uses_log_scaling_per_check() -> None:
    one = risk_points(_f("stale-logon", Severity.MEDIUM, 1))
    forty = risk_points(_f("stale-logon", Severity.MEDIUM, 40))
    assert one == pytest.approx(2.0)
    assert one < forty < 40 * one
    # The same number of findings spread over two checks counts for more than one check.
    split = risk_points(_f("a", Severity.MEDIUM, 2) + _f("b", Severity.MEDIUM, 2))
    assert split > risk_points(_f("a", Severity.MEDIUM, 4))


def test_score_is_monotonic_and_bounded() -> None:
    previous = 0
    findings: list[Finding] = []
    for i in range(30):
        findings += _f(f"check{i}", Severity.HIGH, 10)
        score = risk_score(findings)
        assert previous <= score <= 100
        previous = score
    assert previous >= 99


def test_critical_floor() -> None:
    assert risk_score(_f("x", Severity.CRITICAL)) == 50
    assert risk_rating(50) == "High"
    assert risk_score(_f("x", Severity.LOW)) < 25


@pytest.mark.parametrize(
    ("score", "rating"),
    [
        (0, "Low"),
        (24, "Low"),
        (25, "Moderate"),
        (49, "Moderate"),
        (50, "High"),
        (74, "High"),
        (75, "Severe"),
        (100, "Severe"),
    ],
)
def test_rating_bands(score: int, rating: str) -> None:
    assert risk_rating(score) == rating


def test_severity_parse_and_label() -> None:
    assert Severity.parse(" High ") is Severity.HIGH
    assert Severity.CRITICAL.label == "Critical"
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("urgent")


# --------------------------------------------------------------------------- PowerShell builders


@pytest.mark.parametrize(
    ("value", "quoted"),
    [
        ("jdoe", "'jdoe'"),
        ("o'brien", "'o''brien'"),
        ("o\u2019brien", "'o\u2019\u2019brien'"),
        ("$(Remove-Item C:\\ -Recurse)", "'$(Remove-Item C:\\ -Recurse)'"),
        ("a`b;c", "'a`b;c'"),
    ],
)
def test_ps_quote_neutralises_injection(value: str, quoted: str) -> None:
    assert ps.ps_quote(value) == quoted


def test_state_changing_commands_are_dry_runs() -> None:
    for command in (
        ps.disable_account("a"), ps.set_password_expires("a"), ps.require_password("a"),
        ps.force_password_change("a"), ps.remove_from_group("Domain Admins", "a"), ps.clear_description("a"),
        ps.remove_unconstrained_delegation("a"),
    ):  # fmt: skip
        assert command.endswith("-WhatIf"), command


def test_read_only_commands() -> None:
    assert ps.show_account("a") == "Get-ADUser -Identity 'a' -Properties *"
    assert (
        ps.show_account("a", "LastLogonDate", "Manager") == "Get-ADUser -Identity 'a' -Properties LastLogonDate,Manager"
    )
    assert ps.show_spns("svc") == "setspn -L 'svc'"
    assert ps.list_group_members("Domain Admins").startswith("Get-ADGroupMember -Identity 'Domain Admins' -Recursive")
