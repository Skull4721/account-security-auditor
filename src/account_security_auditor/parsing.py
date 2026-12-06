"""Turn raw CSV exports into model objects.

The value parsers (dates, booleans, distinguished names) are pure functions. The
loaders take already-decoded text so tests can feed them strings; only
``read_text`` touches the file system.

Real exports are messy, so the parsers accept:

* ISO 8601 (what ``scripts/Export-ADUsers.ps1`` writes), including the 7-digit
  fractional seconds of .NET's ``"o"`` format and ``Z``/offset suffixes
* US and European short dates as written by ``Export-Csv`` without formatting
  (``3/14/2024 9:15:02 AM``, ``14.03.2024 09:15``)
* LDAP generalized time (``20240314091502.0Z``) from csvde/ldifde
* raw Windows FILETIME integers (``lastLogonTimestamp``, ``pwdLastSet``,
  ``accountExpires``), where 0 and 0x7FFFFFFFFFFFFFFF mean "never"
* empty cells, ``Never`` and ``(none)``
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .models import ADAccount, EntraUser, HRRecord

# --------------------------------------------------------------------------- values

_EMPTY_DATE_MARKERS = {"", "never", "(never)", "none", "(none)", "null", "n/a", "0"}
_FILETIME_NEVER = {0, 9223372036854775807}
_FILETIME_EPOCH = datetime(1601, 1, 1)

_SHORT_DATE_RE = re.compile(
    r"^(?P<a>\d{1,2})(?P<sep>[/.\-])(?P<b>\d{1,2})(?P=sep)(?P<year>\d{4})"
    r"(?:[ T]+(?P<h>\d{1,2}):(?P<m>\d{2})(?::(?P<s>\d{2}))?\s*(?P<ampm>[AaPp]\.?[Mm]\.?)?)?$"
)
_GENERALIZED_TIME_RE = re.compile(r"^(\d{14})(?:\.\d+)?Z$")


class ParseError(ValueError):
    """Raised for a value that cannot be interpreted."""


def parse_ad_date(value: str | None, *, day_first: bool = False) -> datetime | None:
    """Parse a date from any of the formats AD tooling produces.

    Returns a naive datetime in UTC (when the input carried an offset) or as
    written (when it did not). Returns ``None`` for empty or "never" values.
    ``day_first`` decides ambiguous short dates like ``03/04/2024``; a first
    number above 12 or a dotted date is always read day-first.
    """
    if value is None:
        return None
    text = value.strip().strip('"').strip()
    if text.lower() in _EMPTY_DATE_MARKERS:
        return None

    if text.isdigit() and len(text) >= 15:
        number = int(text)
        if number in _FILETIME_NEVER:
            return None
        try:
            return _FILETIME_EPOCH + timedelta(microseconds=number // 10)
        except OverflowError as exc:
            raise ParseError(f"FILETIME out of range: {text}") from exc

    match = _GENERALIZED_TIME_RE.match(text)
    if match:
        return datetime.strptime(match.group(1), "%Y%m%d%H%M%S")

    match = _SHORT_DATE_RE.match(text)
    if match:
        return _parse_short_date(match, day_first=day_first, original=text)

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ParseError(f"unrecognised date: {text!r}") from exc
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def _parse_short_date(match: re.Match[str], *, day_first: bool, original: str) -> datetime:
    a, b, year = int(match["a"]), int(match["b"]), int(match["year"])
    use_day_first = day_first or match["sep"] == "." or a > 12
    day, month = (a, b) if use_day_first else (b, a)
    hour = int(match["h"] or 0)
    minute = int(match["m"] or 0)
    second = int(match["s"] or 0)
    ampm = (match["ampm"] or "").replace(".", "").lower()
    if ampm:
        if not 1 <= hour <= 12:
            raise ParseError(f"invalid 12-hour time in {original!r}")
        if ampm == "pm" and hour != 12:
            hour += 12
        elif ampm == "am" and hour == 12:
            hour = 0
    try:
        return datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        raise ParseError(f"invalid date {original!r}: {exc}") from exc


# The Entra admin center writes "Registered"/"Not Registered" and "Capable"/"Not Capable".
_TRUE = {"true", "yes", "y", "1", "$true", "enabled", "registered", "capable"}
_FALSE = {"false", "no", "n", "0", "$false", "disabled", "", "not registered", "not capable", "not enabled"}


def parse_bool(value: str | None, *, default: bool = False) -> bool:
    """Parse PowerShell/CSV booleans. Empty means ``default``."""
    if value is None:
        return default
    text = value.strip().lower()
    if text == "":
        return default
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ParseError(f"unrecognised boolean: {value!r}")


def split_multi_value(value: str | None, separators: str = ";\n") -> tuple[str, ...]:
    """Split a multi-valued cell on unescaped separators, dropping empty parts.

    A backslash escapes the next character, so ``CN=A\\;B`` stays one value.
    """
    if not value:
        return ()
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for ch in value:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            current.append(ch)
            escaped = True
        elif ch in separators:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return tuple(p.strip() for p in parts if p.strip())


_HEX_ESCAPE_RE = re.compile(r"\\([0-9A-Fa-f]{2})")


def dn_common_name(dn: str) -> str:
    """Return the value of the first RDN of a distinguished name.

    ``CN=Smith\\, John,OU=Staff,DC=example,DC=com`` -> ``Smith, John``.
    A value without ``=`` is returned unchanged (some exports list plain names).
    """
    text = dn.strip()
    if "=" not in text:
        return text
    _, _, rest = text.partition("=")
    value: list[str] = []
    i = 0
    while i < len(rest):
        ch = rest[i]
        if ch == "\\" and i + 1 < len(rest):
            hex_match = _HEX_ESCAPE_RE.match(rest, i)
            if hex_match:
                value.append(chr(int(hex_match.group(1), 16)))
                i += 3
                continue
            value.append(rest[i + 1])
            i += 2
            continue
        if ch in ",+":
            break
        value.append(ch)
        i += 1
    return "".join(value).strip()


# --------------------------------------------------------------------------- CSV


def normalize_header(name: str) -> str:
    """``"Password Last Set"`` / ``"passwordLastSet"`` / ``"password_last_set"`` -> ``passwordlastset``."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def read_text(path: Path) -> str:
    """Read a CSV export, handling the encodings PowerShell produces.

    Windows PowerShell 5.1 can write UTF-8 with BOM, UTF-16 LE (``-Encoding
    Unicode``) or the ANSI code page; PowerShell 7 writes UTF-8 without BOM.
    """
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252")


def parse_csv(text: str) -> tuple[list[str], list[dict[str, str]]]:
    """Parse CSV text into (normalised headers, rows keyed by normalised header).

    Skips the ``#TYPE ...`` line Windows PowerShell 5.1 writes without
    ``-NoTypeInformation`` and ignores blank lines.
    """
    text = text.lstrip("﻿")
    lines = text.splitlines(keepends=True)
    while lines and (lines[0].startswith("#TYPE") or not lines[0].strip()):
        lines.pop(0)
    reader = csv.reader(io.StringIO("".join(lines)))
    try:
        header_row = next(reader)
    except StopIteration:
        return [], []
    headers = [normalize_header(h) for h in header_row]
    rows: list[dict[str, str]] = []
    for raw_row in reader:
        if not any(cell.strip() for cell in raw_row):
            continue
        padded = list(raw_row) + [""] * (len(headers) - len(raw_row))
        rows.append({h: padded[i] for i, h in enumerate(headers) if h})
    return headers, rows


def _pick(row: Mapping[str, str], aliases: Iterable[str]) -> str:
    for alias in aliases:
        if alias in row:
            return row[alias].strip()
    return ""


def _has(headers: Iterable[str], aliases: Iterable[str]) -> bool:
    header_set = set(headers)
    return any(a in header_set for a in aliases)


# --------------------------------------------------------------------------- AD

AD_COLUMNS: dict[str, tuple[str, ...]] = {
    "sam": ("samaccountname", "sam", "username"),
    "enabled": ("enabled",),
    "last_logon": ("lastlogondate", "lastlogontimestamp", "lastlogon"),
    "password_last_set": ("passwordlastset", "pwdlastset"),
    "password_never_expires": ("passwordneverexpires",),
    "password_not_required": ("passwordnotrequired",),
    "member_of": ("memberof",),
    "description": ("description",),
    "manager": ("manager",),
    "created": ("whencreated", "created"),
    "admin_count": ("admincount",),
    "spns": ("serviceprincipalname", "serviceprincipalnames"),
    "trusted_for_delegation": ("trustedfordelegation",),
    "account_expires": ("accountexpirationdate", "accountexpires"),
    "display_name": ("displayname", "name"),
    "upn": ("userprincipalname",),
    "mail": ("mail", "emailaddress"),
    "employee_id": ("employeeid",),
    "privileged_groups": ("privilegedgroups",),
}
AD_REQUIRED = ("sam", "enabled", "last_logon", "password_last_set", "created")


class InputError(ValueError):
    """The input file is unusable (missing required columns, empty, ...)."""


@dataclass
class LoadResult:
    """Parsed records plus anything the user should know about the input."""

    records: list
    fields: set[str]
    """Logical field names (keys of AD_COLUMNS etc.) present in the file."""
    warnings: list[str] = field(default_factory=list)


def load_ad_accounts(
    text: str,
    *,
    privileged_group_names: Iterable[str],
    day_first: bool = False,
) -> LoadResult:
    """Parse the AD user export produced by ``Export-ADUsers.ps1``."""
    headers, rows = parse_csv(text)
    if not headers:
        raise InputError("AD export is empty")
    present = {key for key, aliases in AD_COLUMNS.items() if _has(headers, aliases)}
    missing = [key for key in AD_REQUIRED if key not in present]
    if missing:
        names = ", ".join(AD_COLUMNS[k][0] for k in missing)
        raise InputError(f"AD export is missing required column(s): {names}")

    privileged_lookup = {g.lower(): g for g in privileged_group_names}
    warnings: list[str] = []
    accounts: list[ADAccount] = []
    seen: set[str] = set()

    for line_no, row in enumerate(rows, start=2):
        sam = _pick(row, AD_COLUMNS["sam"])
        if not sam:
            warnings.append(f"AD row {line_no}: empty SamAccountName, row skipped")
            continue
        if sam.lower() in seen:
            warnings.append(f"AD row {line_no}: duplicate account {sam!r}, later row skipped")
            continue
        seen.add(sam.lower())

        def date_field(
            key: str, *, _row: Mapping[str, str] = row, _ln: int = line_no, _sam: str = sam
        ) -> datetime | None:
            raw = _pick(_row, AD_COLUMNS[key])
            try:
                return parse_ad_date(raw, day_first=day_first)
            except ParseError as exc:
                warnings.append(f"AD row {_ln} ({_sam}): {AD_COLUMNS[key][0]}: {exc}; treated as empty")
                return None

        def bool_field(
            key: str, default: bool = False, *, _row: Mapping[str, str] = row, _ln: int = line_no, _sam: str = sam
        ) -> bool:
            raw = _pick(_row, AD_COLUMNS[key])
            try:
                return parse_bool(raw, default=default)
            except ParseError as exc:
                warnings.append(f"AD row {_ln} ({_sam}): {AD_COLUMNS[key][0]}: {exc}; treated as {default}")
                return default

        member_of = tuple(dn_common_name(dn) for dn in split_multi_value(_pick(row, AD_COLUMNS["member_of"])))
        privileged: dict[str, str] = {}
        for group in member_of:
            canonical = privileged_lookup.get(group.lower())
            if canonical:
                privileged[canonical.lower()] = canonical
        for group in split_multi_value(_pick(row, AD_COLUMNS["privileged_groups"])):
            name = dn_common_name(group)
            canonical = privileged_lookup.get(name.lower(), name)
            privileged[canonical.lower()] = canonical

        admin_count_raw = _pick(row, AD_COLUMNS["admin_count"])
        accounts.append(
            ADAccount(
                sam=sam,
                enabled=bool_field("enabled", default=True),
                last_logon=date_field("last_logon"),
                password_last_set=date_field("password_last_set"),
                password_never_expires=bool_field("password_never_expires"),
                password_not_required=bool_field("password_not_required"),
                member_of=member_of,
                privileged_groups=tuple(sorted(privileged.values(), key=str.lower)),
                description=_pick(row, AD_COLUMNS["description"]),
                manager=dn_common_name(_pick(row, AD_COLUMNS["manager"])),
                created=date_field("created"),
                admin_count=admin_count_raw.strip() == "1",
                spns=split_multi_value(_pick(row, AD_COLUMNS["spns"])),
                trusted_for_delegation=bool_field("trusted_for_delegation"),
                account_expires=date_field("account_expires"),
                display_name=_pick(row, AD_COLUMNS["display_name"]),
                upn=_pick(row, AD_COLUMNS["upn"]).lower(),
                mail=_pick(row, AD_COLUMNS["mail"]).lower(),
                employee_id=_pick(row, AD_COLUMNS["employee_id"]),
            )
        )
    if not accounts:
        raise InputError("AD export contains no accounts")
    return LoadResult(records=accounts, fields=present, warnings=warnings)


# --------------------------------------------------------------------------- Entra

ENTRA_COLUMNS: dict[str, tuple[str, ...]] = {
    "upn": ("userprincipalname", "upn"),
    "display_name": ("userdisplayname", "displayname", "name"),
    "is_admin": ("isadmin", "admin"),
    "mfa_registered": ("ismfaregistered", "mfaregistered"),
    "mfa_capable": ("ismfacapable", "mfacapable"),
    "methods": ("methodsregistered", "methods"),
    "enabled": ("accountenabled", "enabled"),
    "user_type": ("usertype",),
}


def load_entra_users(text: str) -> LoadResult:
    """Parse an Entra ID "User registration details" export.

    Works with the CSV downloaded from the Entra admin center and with
    ``Get-MgReportAuthenticationMethodUserRegistrationDetail`` exported by
    ``scripts/Export-EntraMfa.ps1``.
    """
    headers, rows = parse_csv(text)
    if not headers:
        raise InputError("Entra export is empty")
    present = {key for key, aliases in ENTRA_COLUMNS.items() if _has(headers, aliases)}
    if "upn" not in present:
        raise InputError("Entra export is missing required column(s): userprincipalname")
    if not present & {"mfa_registered", "mfa_capable"}:
        raise InputError("Entra export is missing required column(s): ismfaregistered (or ismfacapable)")

    warnings: list[str] = []
    mfa_key = "mfa_registered"
    if "mfa_registered" not in present:
        mfa_key = "mfa_capable"
        warnings.append("Entra export has no 'MFA registered' column; using 'MFA capable' instead")
    if "is_admin" not in present:
        warnings.append("Entra export has no 'isAdmin' column; the admin MFA check cannot run")
    users: list[EntraUser] = []
    for line_no, row in enumerate(rows, start=2):
        upn = _pick(row, ENTRA_COLUMNS["upn"]).lower()
        if not upn:
            warnings.append(f"Entra row {line_no}: empty userPrincipalName, row skipped")
            continue
        flags: dict[str, bool] = {}
        for key, column, default in (
            ("is_admin", "is_admin", False),
            ("mfa_registered", mfa_key, False),
            ("enabled", "enabled", True),
        ):
            raw = _pick(row, ENTRA_COLUMNS[column])
            try:
                flags[key] = parse_bool(raw, default=default)
            except ParseError as exc:
                warnings.append(f"Entra row {line_no} ({upn}): {exc}; treated as {default}")
                flags[key] = default
        users.append(
            EntraUser(
                upn=upn,
                display_name=_pick(row, ENTRA_COLUMNS["display_name"]),
                is_admin=flags["is_admin"],
                mfa_registered=flags["mfa_registered"],
                methods=split_multi_value(_pick(row, ENTRA_COLUMNS["methods"]), separators=";,\n"),
                enabled=flags["enabled"],
                user_type=_pick(row, ENTRA_COLUMNS["user_type"]) or "Member",
            )
        )
    return LoadResult(records=users, fields=present, warnings=warnings)


# --------------------------------------------------------------------------- HR

HR_COLUMNS: dict[str, tuple[str, ...]] = {
    "employee_id": ("employeeid", "empid", "employeenumber", "id"),
    "sam": ("samaccountname", "username", "adusername", "sam", "login"),
    "email": ("email", "workemail", "mail", "emailaddress"),
    "name": ("name", "fullname", "displayname"),
    "first_name": ("firstname", "givenname"),
    "last_name": ("lastname", "surname"),
    "status": ("status", "employmentstatus"),
}
HR_INACTIVE_STATUSES = {"terminated", "inactive", "separated", "resigned", "retired", "former", "ended"}


def load_hr_roster(text: str) -> LoadResult:
    """Parse an HR roster. Needs at least one of employee ID, username or email."""
    headers, rows = parse_csv(text)
    if not headers:
        raise InputError("HR roster is empty")
    present = {key for key, aliases in HR_COLUMNS.items() if _has(headers, aliases)}
    if not present & {"employee_id", "sam", "email"}:
        raise InputError("HR roster needs an EmployeeID, SamAccountName/Username or Email column to match on")

    warnings: list[str] = []
    records: list[HRRecord] = []
    for line_no, row in enumerate(rows, start=2):
        name = _pick(row, HR_COLUMNS["name"]) or " ".join(
            p for p in (_pick(row, HR_COLUMNS["first_name"]), _pick(row, HR_COLUMNS["last_name"])) if p
        )
        record = HRRecord(
            employee_id=_pick(row, HR_COLUMNS["employee_id"]),
            sam=_pick(row, HR_COLUMNS["sam"]).lower(),
            email=_pick(row, HR_COLUMNS["email"]).lower(),
            name=name,
            active=_pick(row, HR_COLUMNS["status"]).lower() not in HR_INACTIVE_STATUSES,
        )
        if not (record.employee_id or record.sam or record.email):
            warnings.append(f"HR row {line_no}: no ID, username or email, row skipped")
            continue
        records.append(record)
    return LoadResult(records=records, fields=present, warnings=warnings)
