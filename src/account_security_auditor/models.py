"""Plain data types shared by the parser, the checks and the reporters.

Nothing in this module does I/O. Every check works on these objects, which keeps
the audit logic testable with hand-built fixtures.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from enum import IntEnum


class Severity(IntEnum):
    """Finding severity. Ordered so that ``max()`` returns the worst one."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            allowed = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {allowed})") from exc


@dataclass(frozen=True)
class ADAccount:
    """One row of the Active Directory user export, already normalised."""

    sam: str
    enabled: bool
    last_logon: datetime | None = None
    password_last_set: datetime | None = None
    password_never_expires: bool = False
    password_not_required: bool = False
    member_of: tuple[str, ...] = ()
    """Group common names (CN) taken from the MemberOf distinguished names."""
    privileged_groups: tuple[str, ...] = ()
    """Privileged groups this account belongs to, directly or through nesting."""
    description: str = ""
    manager: str = ""
    created: datetime | None = None
    admin_count: bool = False
    spns: tuple[str, ...] = ()
    trusted_for_delegation: bool = False
    account_expires: datetime | None = None
    display_name: str = ""
    upn: str = ""
    mail: str = ""
    employee_id: str = ""

    @property
    def is_privileged(self) -> bool:
        return bool(self.privileged_groups)


@dataclass(frozen=True)
class EntraUser:
    """One row of the Entra ID user registration details export."""

    upn: str
    display_name: str = ""
    is_admin: bool = False
    mfa_registered: bool = False
    methods: tuple[str, ...] = ()
    enabled: bool = True
    user_type: str = "Member"


@dataclass(frozen=True)
class HRRecord:
    """One active (or inactive) person on the HR roster."""

    employee_id: str = ""
    sam: str = ""
    email: str = ""
    name: str = ""
    active: bool = True


@dataclass(frozen=True)
class CisSafeguard:
    """A CIS Critical Security Controls v8 safeguard."""

    id: str
    title: str


@dataclass(frozen=True)
class CheckInfo:
    """Static description of one check: what it means and how to fix it."""

    id: str
    title: str
    category: str
    explanation: str
    fix: str
    cis: CisSafeguard
    default_severity: Severity


@dataclass(frozen=True)
class Finding:
    """One problem found by one check.

    ``subject`` is usually an account name. Checks that describe the domain as a
    whole (for example "too many admins") use a descriptive subject instead.
    ``remediation`` is a PowerShell command for a human to review; the tool never
    runs it.
    """

    check_id: str
    severity: Severity
    subject: str
    detail: str
    remediation: str = ""
    source: str = "AD"


@dataclass
class AuditResult:
    """Everything a reporter needs."""

    as_of: date
    findings: list[Finding]
    checks: dict[str, CheckInfo]
    account_count: int
    enabled_count: int
    entra_count: int | None
    hr_count: int | None
    risk_score: int
    risk_rating: str
    warnings: list[str] = field(default_factory=list)
    skipped_checks: dict[str, str] = field(default_factory=dict)
    """Check id -> reason it did not run (for example: no HR roster supplied)."""

    def counts_by_severity(self) -> dict[Severity, int]:
        counts = dict.fromkeys(sorted(Severity, reverse=True), 0)
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def findings_for(self, check_id: str) -> list[Finding]:
        return [f for f in self.findings if f.check_id == check_id]

    def worst_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)
