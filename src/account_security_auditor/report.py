"""Write the audit result as HTML, JSON and CSV."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .models import AuditResult, CheckInfo, Finding, Severity

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection (CWE-1236).

    Account names and descriptions come from the directory, where anyone who can
    create an account controls them. A value like ``=HYPERLINK(...)`` would run
    as a formula when the CSV is opened in Excel, so prefix it with a quote.
    """
    return "'" + value if value.startswith(_FORMULA_PREFIXES) else value


def check_summaries(result: AuditResult) -> list[dict[str, Any]]:
    """One entry per check that produced findings, worst first."""
    summaries = []
    for check_id, info in result.checks.items():
        findings = result.findings_for(check_id)
        if not findings:
            continue
        summaries.append(
            {
                "info": info,
                "findings": findings,
                "severity": max(f.severity for f in findings),
                "count": len(findings),
                "commands": "\n".join(f.remediation for f in findings if f.remediation),
            }
        )
    order = list(result.checks)
    summaries.sort(key=lambda s: (-s["severity"], -s["count"], order.index(s["info"].id)))
    return summaries


def passed_checks(result: AuditResult) -> list[CheckInfo]:
    return [
        info for cid, info in result.checks.items() if cid not in result.skipped_checks and not result.findings_for(cid)
    ]


def _finding_dict(finding: Finding, info: CheckInfo) -> dict[str, Any]:
    return {
        "check_id": finding.check_id,
        "check_title": info.title,
        "category": info.category,
        "severity": finding.severity.name.lower(),
        "subject": finding.subject,
        "source": finding.source,
        "detail": finding.detail,
        "remediation": finding.remediation,
        "cis_safeguard": info.cis.id,
        "cis_title": info.cis.title,
    }


def to_json(result: AuditResult, *, generated_at: datetime | None = None) -> str:
    counts = result.counts_by_severity()
    payload = {
        "tool": "account-security-auditor",
        "version": __version__,
        "generated_at": generated_at.isoformat(timespec="seconds") if generated_at else None,
        "as_of": result.as_of.isoformat(),
        "summary": {
            "risk_score": result.risk_score,
            "risk_rating": result.risk_rating,
            "findings_by_severity": {s.name.lower(): n for s, n in counts.items()},
            "total_findings": len(result.findings),
            "ad_accounts": result.account_count,
            "ad_enabled_accounts": result.enabled_count,
            "entra_users": result.entra_count,
            "hr_roster_entries": result.hr_count,
        },
        "checks": [
            {
                "id": info.id,
                "title": info.title,
                "category": info.category,
                "cis_safeguard": info.cis.id,
                "cis_title": info.cis.title,
                "finding_count": len(result.findings_for(cid)),
                "status": "skipped"
                if cid in result.skipped_checks
                else ("failed" if result.findings_for(cid) else "passed"),
                "skip_reason": result.skipped_checks.get(cid),
            }
            for cid, info in result.checks.items()
        ],
        "findings": [_finding_dict(f, result.checks[f.check_id]) for f in result.findings],
        "warnings": result.warnings,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


CSV_COLUMNS = (
    "severity",
    "check_id",
    "check_title",
    "subject",
    "source",
    "detail",
    "remediation",
    "cis_safeguard",
    "cis_title",
)


def to_csv(result: AuditResult) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for finding in result.findings:
        row = _finding_dict(finding, result.checks[finding.check_id])
        writer.writerow({k: csv_safe(str(row[k])) for k in CSV_COLUMNS})
    return buffer.getvalue()


_env = Environment(
    loader=PackageLoader("account_security_auditor", "templates"),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def to_html(
    result: AuditResult,
    *,
    inputs: dict[str, str] | None = None,
    generated_at: datetime | None = None,
) -> str:
    template = _env.get_template("report.html.j2")
    counts = result.counts_by_severity()
    return template.render(
        result=result,
        counts=counts,
        severities=list(counts),
        summaries=check_summaries(result),
        passed=passed_checks(result),
        inputs=inputs or {},
        generated_at=generated_at.strftime("%Y-%m-%d %H:%M") if generated_at else None,
        version=__version__,
        Severity=Severity,
    )
