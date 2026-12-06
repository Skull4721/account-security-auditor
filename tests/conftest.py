from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime, timedelta
from typing import Any

import pytest

from account_security_auditor.checks import AuditContext
from account_security_auditor.config import AuditConfig
from account_security_auditor.models import ADAccount, EntraUser, HRRecord

# Every date-sensitive test uses this fixed "today".
AS_OF = date(2026, 6, 1)
ALL_AD_FIELDS = {
    "sam", "enabled", "last_logon", "password_last_set", "password_never_expires", "password_not_required",
    "member_of", "description", "manager", "created", "admin_count", "spns", "trusted_for_delegation",
    "account_expires", "display_name", "upn", "mail", "employee_id", "privileged_groups",
}  # fmt: skip


def days_before(n: int, hour: int = 9) -> datetime:
    """A datetime ``n`` days before AS_OF."""
    return datetime.combine(AS_OF, datetime.min.time()).replace(hour=hour) - timedelta(days=n)


def make_account(sam: str = "jdoe", **overrides: Any) -> ADAccount:
    """A healthy, enabled account; override only what the test cares about."""
    values: dict[str, Any] = {
        "sam": sam,
        "enabled": True,
        "last_logon": days_before(2),
        "password_last_set": days_before(30),
        "created": days_before(800),
        "upn": f"{sam}@example.com",
        "mail": f"{sam}@example.com",
    }
    values.update(overrides)
    return ADAccount(**values)


@pytest.fixture
def config() -> AuditConfig:
    return AuditConfig(as_of=AS_OF)


@pytest.fixture
def make_ctx(config: AuditConfig) -> Callable[..., AuditContext]:
    def factory(
        accounts: list[ADAccount] | None = None,
        *,
        entra: list[EntraUser] | None = None,
        hr: list[HRRecord] | None = None,
        fields: set[str] | None = None,
        cfg: AuditConfig | None = None,
    ) -> AuditContext:
        return AuditContext(
            config=cfg or config,
            accounts=accounts or [],
            ad_fields=ALL_AD_FIELDS if fields is None else fields,
            entra_users=entra,
            hr_records=hr,
        )

    return factory
