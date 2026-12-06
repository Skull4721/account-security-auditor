"""Audit thresholds and lists, with defaults and an optional TOML override file."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields, replace
from datetime import date
from pathlib import Path
from typing import Any

DEFAULT_PRIVILEGED_GROUPS = (
    "Domain Admins",
    "Enterprise Admins",
    "Administrators",
    "Schema Admins",
    "Account Operators",
    "Backup Operators",
)
# Groups that give full control of the domain. These are counted for "too many admins".
DEFAULT_ADMIN_GROUPS = ("Domain Admins", "Enterprise Admins", "Administrators", "Schema Admins")

DEFAULT_GENERIC_NAMES = (
    "admin",
    "administrator",
    "test",
    "testing",
    "temp",
    "tmp",
    "guest",
    "scanner",
    "scan",
    "frontdesk",
    "reception",
    "receptionist",
    "kiosk",
    "shared",
    "training",
    "trainer",
    "demo",
    "user",
    "office",
    "helpdesk",
    "lab",
    "nurse",
    "pharmacy",
    "lobby",
    "public",
    "student",
    "intern",
    "conference",
    "breakroom",
    "warehouse",
    "shipping",
    "dispatch",
    "print",
    "printer",
)
DEFAULT_SERVICE_PREFIXES = ("svc", "sa-", "sa_", "srv-", "srv_", "service", "app-", "app_", "gmsa")
DEFAULT_BUILTIN_ACCOUNTS = ("krbtgt", "Guest", "DefaultAccount", "WDAGUtilityAccount")
# Naming conventions for a person's separate admin account, e.g. adm-jsmith or jsmith.admin.
DEFAULT_ADMIN_PREFIXES = ("adm-", "adm_", "adm.", "admin-", "admin_", "admin.", "a-", "da-")
DEFAULT_ADMIN_SUFFIXES = ("-adm", "_adm", ".adm", "-admin", "_admin", ".admin", "-da")


@dataclass(frozen=True)
class AuditConfig:
    as_of: date = field(default_factory=date.today)
    stale_days: int = 90
    never_logon_grace_days: int = 30
    max_password_age_days: int = 365
    admin_max_password_age_days: int = 180
    max_admins: int = 5
    day_first_dates: bool = False
    privileged_groups: tuple[str, ...] = DEFAULT_PRIVILEGED_GROUPS
    admin_groups: tuple[str, ...] = DEFAULT_ADMIN_GROUPS
    generic_names: tuple[str, ...] = DEFAULT_GENERIC_NAMES
    service_account_prefixes: tuple[str, ...] = DEFAULT_SERVICE_PREFIXES
    builtin_accounts: tuple[str, ...] = DEFAULT_BUILTIN_ACCOUNTS
    """Accounts excluded from staleness and HR checks (they are not people)."""
    admin_account_prefixes: tuple[str, ...] = DEFAULT_ADMIN_PREFIXES
    admin_account_suffixes: tuple[str, ...] = DEFAULT_ADMIN_SUFFIXES
    """Used to find the owner of a separate admin account on the HR roster."""

    def __post_init__(self) -> None:
        for name in (
            "stale_days",
            "never_logon_grace_days",
            "max_password_age_days",
            "admin_max_password_age_days",
            "max_admins",
        ):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must not be negative")

    def with_overrides(self, **overrides: Any) -> AuditConfig:
        """Return a copy with the non-``None`` overrides applied."""
        clean = {k: v for k, v in overrides.items() if v is not None}
        return replace(self, **clean)


def load_config(path: Path | None) -> AuditConfig:
    """Load ``[audit]`` settings from a TOML file. ``None`` means defaults."""
    if path is None:
        return AuditConfig()
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    section = data.get("audit", data)
    known = {f.name for f in fields(AuditConfig)}
    unknown = sorted(set(section) - known)
    if unknown:
        raise ValueError(f"unknown setting(s) in {path.name}: {', '.join(unknown)}")
    values: dict[str, Any] = {}
    for key, value in section.items():
        if isinstance(value, list):
            value = tuple(str(v) for v in value)
        values[key] = value
    if "as_of" in values and isinstance(values["as_of"], str):
        values["as_of"] = date.fromisoformat(values["as_of"])
    return AuditConfig(**values)
