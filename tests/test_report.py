from __future__ import annotations

import csv
import io
import json
from datetime import datetime

import pytest

from account_security_auditor.audit import EXIT_FINDINGS, EXIT_OK, exit_code_for, run_audit
from account_security_auditor.models import EntraUser, HRRecord, Severity
from account_security_auditor.report import (
    CSV_COLUMNS,
    check_summaries,
    csv_safe,
    passed_checks,
    to_csv,
    to_html,
    to_json,
)
from tests.conftest import ALL_AD_FIELDS, days_before, make_account

SECRET = "Sup3rS3cret!"


@pytest.fixture
def result(config):
    accounts = [
        make_account("svc_sql", description=f"pw: {SECRET}", spns=("MSSQLSvc/sql01",), password_never_expires=True),
        make_account("<script>alert(1)</script>", last_logon=days_before(200)),
        make_account('=HYPERLINK("http://evil")', last_logon=days_before(120)),
        make_account("healthy"),
    ]
    return run_audit(
        accounts,
        config=config,
        ad_fields=ALL_AD_FIELDS,
        entra_users=[EntraUser("boss@example.com", is_admin=True)],
        hr_records=[HRRecord(sam="healthy")],
        warnings=["AD row 9: something odd"],
    )


def test_run_audit_orders_by_severity_then_check(result) -> None:
    severities = [f.severity for f in result.findings]
    assert severities == sorted(severities, reverse=True)
    assert result.findings[0].severity is Severity.CRITICAL
    assert result.skipped_checks == {}
    assert result.account_count == 4
    assert result.enabled_count == 4
    assert result.entra_count == 1
    assert result.hr_count == 1
    assert result.risk_score >= 50
    assert result.risk_rating in {"High", "Severe"}


def test_run_audit_records_skipped_checks(config) -> None:
    res = run_audit(
        [make_account()], config=config, ad_fields={"sam", "enabled", "last_logon", "password_last_set", "created"}
    )
    assert set(res.skipped_checks) >= {"not-on-hr-roster", "entra-user-no-mfa", "kerberoastable", "description-secret"}
    assert res.findings == []
    assert res.risk_score == 0
    assert res.worst_severity() is None


def test_exit_codes(result, config) -> None:
    assert exit_code_for(result, Severity.CRITICAL) == EXIT_FINDINGS
    assert exit_code_for(result, None) == EXIT_OK
    clean = run_audit([make_account()], config=config, ad_fields=ALL_AD_FIELDS)
    assert exit_code_for(clean, Severity.LOW) == EXIT_OK
    medium_only = run_audit([make_account("x", last_logon=days_before(100))], config=config, ad_fields=ALL_AD_FIELDS)
    assert exit_code_for(medium_only, Severity.CRITICAL) == EXIT_OK
    assert exit_code_for(medium_only, Severity.HIGH) == EXIT_OK
    assert exit_code_for(medium_only, Severity.MEDIUM) == EXIT_FINDINGS


def test_secret_never_appears_in_any_output(result) -> None:
    for output in (to_html(result), to_json(result), to_csv(result)):
        assert SECRET not in output
        assert "[REDACTED]" in output


def test_html_escapes_untrusted_account_names(result) -> None:
    html = to_html(result, inputs={"AD export": "users<1>.csv"}, generated_at=datetime(2026, 6, 1, 8, 30))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "users&lt;1&gt;.csv" in html
    assert "Generated 2026-06-01 08:30" in html
    assert "June 1, 2026" in html
    # Self-contained: no external stylesheets, scripts or fonts.
    assert "<link " not in html
    assert 'src="http' not in html
    assert "CIS v8 5.3" in html
    assert "Disable Dormant Accounts" in html
    assert "-WhatIf" in html
    assert "AD row 9: something odd" in html


def test_html_for_clean_result(config) -> None:
    clean = run_audit([make_account()], config=config, ad_fields=ALL_AD_FIELDS)
    html = to_html(clean)
    assert "No issues found" in html
    assert "Findings</h2>" not in html


def test_html_truncates_long_warning_lists(config) -> None:
    res = run_audit([make_account()], config=config, ad_fields=ALL_AD_FIELDS, warnings=[f"w{i}" for i in range(60)])
    assert "and 10 more" in to_html(res)


def test_json_structure(result) -> None:
    data = json.loads(to_json(result, generated_at=datetime(2026, 6, 1, 8, 30)))
    assert data["as_of"] == "2026-06-01"
    assert data["generated_at"] == "2026-06-01T08:30:00"
    assert data["summary"]["total_findings"] == len(result.findings)
    assert data["summary"]["findings_by_severity"]["critical"] >= 2
    statuses = {c["id"]: c["status"] for c in data["checks"]}
    assert statuses["description-secret"] == "failed"
    assert statuses["unconstrained-delegation"] == "passed"
    first = data["findings"][0]
    assert set(first) >= {"check_id", "severity", "subject", "detail", "remediation", "cis_safeguard", "cis_title"}
    assert json.loads(to_json(result))["generated_at"] is None


def test_csv_output_and_formula_injection(result) -> None:
    rows = list(csv.DictReader(io.StringIO(to_csv(result))))
    assert tuple(rows[0]) == CSV_COLUMNS
    assert len(rows) == len(result.findings)
    evil = [r for r in rows if "HYPERLINK" in r["subject"]]
    assert evil
    assert all(r["subject"].startswith("'=") for r in evil)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("=1+1", "'=1+1"), ("+1", "'+1"), ("-1", "'-1"), ("@x", "'@x"), ("\tx", "'\tx"), ("jdoe", "jdoe"), ("", "")],
)
def test_csv_safe(value: str, expected: str) -> None:
    assert csv_safe(value) == expected


def test_check_summaries_and_passed(result) -> None:
    summaries = check_summaries(result)
    assert summaries[0]["severity"] is Severity.CRITICAL
    assert all(s["count"] == len(s["findings"]) for s in summaries)
    failed_ids = {s["info"].id for s in summaries}
    passed_ids = {i.id for i in passed_checks(result)}
    assert failed_ids.isdisjoint(passed_ids)
    assert failed_ids | passed_ids == set(result.checks)
