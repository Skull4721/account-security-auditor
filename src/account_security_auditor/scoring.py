"""Risk score: one 0-100 number for the executive summary. Higher is worse.

How it works:

1. Findings are grouped by (check, severity). Each group adds
   ``weight[severity] * (1 + ln(count))`` points. The log means 40 stale
   accounts count for more than 4, but not ten times more: they are usually one
   broken process (offboarding), not forty separate problems.
2. Points map onto 0-100 with ``100 * (1 - e^(-points / SCALE))``, which rises
   quickly for the first serious problems and flattens near 100.
3. Any critical finding lifts the score to at least 50 ("High"), because one
   critical issue (an admin with no MFA, a password in a description) is enough
   for a compromise.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable

from .models import Finding, Severity

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 12.0,
    Severity.HIGH: 5.0,
    Severity.MEDIUM: 2.0,
    Severity.LOW: 0.5,
}
SCALE = 100.0
CRITICAL_FLOOR = 50

RATING_BANDS: tuple[tuple[int, str], ...] = ((75, "Severe"), (50, "High"), (25, "Moderate"), (0, "Low"))


def risk_points(findings: Iterable[Finding]) -> float:
    groups = Counter((f.check_id, f.severity) for f in findings)
    return sum(SEVERITY_WEIGHTS[severity] * (1 + math.log(count)) for (_, severity), count in groups.items())


def risk_score(findings: Iterable[Finding]) -> int:
    findings = list(findings)
    score = round(100 * (1 - math.exp(-risk_points(findings) / SCALE)))
    if any(f.severity is Severity.CRITICAL for f in findings):
        score = max(score, CRITICAL_FLOOR)
    return min(100, max(0, score))


def risk_rating(score: int) -> str:
    for threshold, label in RATING_BANDS:
        if score >= threshold:
            return label
    return "Low"  # pragma: no cover - bands start at 0
