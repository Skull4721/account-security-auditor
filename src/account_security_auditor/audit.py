"""Run every registered check and assemble the result."""

from __future__ import annotations

from .checks import REGISTRY, AuditContext
from .config import AuditConfig
from .models import ADAccount, AuditResult, EntraUser, Finding, HRRecord, Severity
from .scoring import risk_rating, risk_score

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INPUT_ERROR = 2


def run_audit(
    accounts: list[ADAccount],
    *,
    config: AuditConfig,
    ad_fields: set[str],
    entra_users: list[EntraUser] | None = None,
    hr_records: list[HRRecord] | None = None,
    entra_fields: set[str] | None = None,
    warnings: list[str] | None = None,
) -> AuditResult:
    ctx = AuditContext(
        config=config,
        accounts=accounts,
        ad_fields=ad_fields,
        entra_users=entra_users,
        hr_records=hr_records,
        entra_fields=entra_fields if entra_fields is not None else {"upn", "mfa_registered", "is_admin"},
    )
    findings: list[Finding] = []
    skipped: dict[str, str] = {}
    for check_id, registered in REGISTRY.items():
        reason = registered.skip_reason(ctx)
        if reason:
            skipped[check_id] = reason
            continue
        findings.extend(registered.func(ctx))

    order = {cid: i for i, cid in enumerate(REGISTRY)}
    findings.sort(key=lambda f: (-f.severity, order[f.check_id], f.subject.lower()))
    score = risk_score(findings)
    return AuditResult(
        as_of=config.as_of,
        findings=findings,
        checks={cid: rc.info for cid, rc in REGISTRY.items()},
        account_count=len(accounts),
        enabled_count=sum(1 for a in accounts if a.enabled),
        entra_count=len(entra_users) if entra_users is not None else None,
        hr_count=len(hr_records) if hr_records is not None else None,
        risk_score=score,
        risk_rating=risk_rating(score),
        warnings=list(warnings or []),
        skipped_checks=skipped,
    )


def exit_code_for(result: AuditResult, fail_on: Severity | None) -> int:
    """Non-zero when any finding is at or above ``fail_on`` (``None`` never fails)."""
    if fail_on is None:
        return EXIT_OK
    worst = result.worst_severity()
    return EXIT_FINDINGS if worst is not None and worst >= fail_on else EXIT_OK
