from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from account_security_auditor.config import DEFAULT_PRIVILEGED_GROUPS
from account_security_auditor.parsing import (
    InputError,
    ParseError,
    dn_common_name,
    load_ad_accounts,
    load_entra_users,
    load_hr_roster,
    normalize_header,
    parse_ad_date,
    parse_bool,
    parse_csv,
    read_text,
    split_multi_value,
)

# --------------------------------------------------------------------------- dates


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # .NET "o" format with 7 fractional digits and an offset -> converted to UTC
        ("2024-03-14T09:15:02.1234567-06:00", datetime(2024, 3, 14, 15, 15, 2, 123456)),
        ("2024-03-14T23:30:00Z", datetime(2024, 3, 14, 23, 30)),
        ("2024-03-14T22:00:00-06:00", datetime(2024, 3, 15, 4, 0)),  # crosses midnight in UTC
        ("2024-03-14 09:15:02", datetime(2024, 3, 14, 9, 15, 2)),
        ("2024-03-14", datetime(2024, 3, 14)),
        # Export-Csv on an en-US machine without formatting
        ("3/14/2024 9:15:02 AM", datetime(2024, 3, 14, 9, 15, 2)),
        ("3/14/2024 9:15:02 PM", datetime(2024, 3, 14, 21, 15, 2)),
        ("3/14/2024 12:05:00 AM", datetime(2024, 3, 14, 0, 5)),
        ("3/14/2024 12:05:00 PM", datetime(2024, 3, 14, 12, 5)),
        ("3/14/2024", datetime(2024, 3, 14)),
        ("03/04/2024 13:00", datetime(2024, 3, 4, 13, 0)),  # month-first by default
        ("14/03/2024 09:15:02", datetime(2024, 3, 14, 9, 15, 2)),  # first number > 12 -> day-first
        ("14.03.2024 09:15:02", datetime(2024, 3, 14, 9, 15, 2)),  # German format
        ("01.02.2024", datetime(2024, 2, 1)),  # dotted dates are always day-first
        # LDAP generalized time (csvde / ldifde)
        ("20240314091502.0Z", datetime(2024, 3, 14, 9, 15, 2)),
        # Raw FILETIME (lastLogonTimestamp / pwdLastSet)
        ("133548813020000000", datetime(2024, 3, 14, 9, 15, 2)),
    ],
)
def test_parse_ad_date_formats(raw: str, expected: datetime) -> None:
    assert parse_ad_date(raw) == expected


@pytest.mark.parametrize(
    "raw", [None, "", "   ", "Never", "(never)", "(none)", "null", "0", "9223372036854775807", '""']
)
def test_parse_ad_date_empty_and_never_values(raw: str | None) -> None:
    assert parse_ad_date(raw) is None


def test_parse_ad_date_day_first_option() -> None:
    assert parse_ad_date("03/04/2024", day_first=True) == datetime(2024, 4, 3)
    assert parse_ad_date("03/04/2024", day_first=False) == datetime(2024, 3, 4)


@pytest.mark.parametrize("raw", ["yesterday", "2024-13-45", "13/13/2024", "3/14/2024 13:00 PM", "31/02/2024"])
def test_parse_ad_date_rejects_garbage(raw: str) -> None:
    with pytest.raises(ParseError):
        parse_ad_date(raw)


def test_parse_ad_date_filetime_overflow() -> None:
    with pytest.raises(ParseError):
        parse_ad_date("9223372036854775806" + "0")


# --------------------------------------------------------------------------- booleans and lists


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("True", True), ("TRUE", True), ("yes", True), ("1", True), ("$true", True),
     ("False", False), ("no", False), ("0", False), (" false ", False)],
)  # fmt: skip
def test_parse_bool(raw: str, expected: bool) -> None:
    assert parse_bool(raw) is expected


def test_parse_bool_empty_uses_default_and_garbage_raises() -> None:
    assert parse_bool("", default=True) is True
    assert parse_bool(None) is False
    with pytest.raises(ParseError):
        parse_bool("maybe")


def test_split_multi_value_respects_escapes_and_drops_blanks() -> None:
    assert split_multi_value("a; b;;c\n d ") == ("a", "b", "c", "d")
    assert split_multi_value(r"CN=A\;B,DC=x;CN=C,DC=x") == (r"CN=A\;B,DC=x", "CN=C,DC=x")
    assert split_multi_value("") == ()
    assert split_multi_value(None) == ()


@pytest.mark.parametrize(
    ("dn", "cn"),
    [
        ("CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com", "Domain Admins"),
        (r"CN=Smith\, John,OU=Staff,DC=example,DC=com", "Smith, John"),
        (r"CN=Smith\2C Jane,OU=Staff,DC=example,DC=com", "Smith, Jane"),
        (r"CN=R\+D Team,OU=Groups,DC=example,DC=com", "R+D Team"),
        ("CN=Multi+UID=jdoe,OU=Staff,DC=example,DC=com", "Multi"),
        ("Backup Operators", "Backup Operators"),
        ("  CN=Spaces  ,DC=x", "Spaces"),
    ],
)
def test_dn_common_name(dn: str, cn: str) -> None:
    assert dn_common_name(dn) == cn


# --------------------------------------------------------------------------- CSV plumbing


def test_normalize_header() -> None:
    assert normalize_header("Password Last Set") == "passwordlastset"
    assert normalize_header("user_Principal-Name") == "userprincipalname"


def test_parse_csv_handles_bom_type_line_blank_rows_and_short_rows() -> None:
    text = '﻿#TYPE Selected.Microsoft.ActiveDirectory.Management.ADUser\n"Sam","Enabled","X"\n\n"a","True"\n,,\n'
    headers, rows = parse_csv(text)
    assert headers == ["sam", "enabled", "x"]
    assert rows == [{"sam": "a", "enabled": "True", "x": ""}]


def test_parse_csv_empty() -> None:
    assert parse_csv("") == ([], [])


def test_read_text_encodings(tmp_path: Path) -> None:
    content = "SamAccountName,Description\nzoë,café\n"
    for name, data in {
        "utf8bom.csv": b"\xef\xbb\xbf" + content.encode("utf-8"),
        "utf16.csv": content.encode("utf-16"),
        "ansi.csv": content.encode("cp1252"),
        "utf8.csv": content.encode("utf-8"),
    }.items():
        path = tmp_path / name
        path.write_bytes(data)
        assert read_text(path).lstrip("﻿") == content, name


# --------------------------------------------------------------------------- AD loader

AD_HEADER = (
    "SamAccountName,Enabled,LastLogonDate,PasswordLastSet,PasswordNeverExpires,PasswordNotRequired,"
    "MemberOf,PrivilegedGroups,Description,Manager,whenCreated,AdminCount,ServicePrincipalName,"
    "TrustedForDelegation,AccountExpirationDate\n"
)


def _load(rows: str, header: str = AD_HEADER):
    return load_ad_accounts(header + rows, privileged_group_names=DEFAULT_PRIVILEGED_GROUPS)


def test_load_ad_accounts_full_row() -> None:
    row = (
        "jdoe,True,3/14/2024 9:15:02 AM,,False,True,"
        '"CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com;CN=Smith\\, Fans,OU=Groups,DC=corp,DC=example,DC=com",'
        '"Backup Operators","pw: Secret1","CN=Boss\\, Big,OU=Staff,DC=corp,DC=example,DC=com",'
        "2020-01-01T00:00:00Z,1,HTTP/web01;HTTP/web01.corp.example.com,True,\n"
    )
    result = _load(row)
    (acct,) = result.records
    assert acct.sam == "jdoe"
    assert acct.enabled is True
    assert acct.last_logon == datetime(2024, 3, 14, 9, 15, 2)
    assert acct.password_last_set is None  # empty: must change at next logon
    assert acct.password_not_required is True
    assert acct.member_of == ("Domain Admins", "Smith, Fans")
    # Direct membership from MemberOf plus nested membership from PrivilegedGroups.
    assert acct.privileged_groups == ("Backup Operators", "Domain Admins")
    assert acct.manager == "Boss, Big"
    assert acct.admin_count is True
    assert acct.spns == ("HTTP/web01", "HTTP/web01.corp.example.com")
    assert acct.trusted_for_delegation is True
    assert acct.account_expires is None
    assert result.warnings == []
    assert {"sam", "spns", "privileged_groups"} <= result.fields


def test_load_ad_accounts_privileged_group_names_are_case_insensitive() -> None:
    (acct,) = _load('a,True,,,,,"CN=domain admins,CN=Users,DC=x",,,,2020-01-01,,,,\n').records
    assert acct.privileged_groups == ("Domain Admins",)


def test_load_ad_accounts_missing_required_column() -> None:
    with pytest.raises(InputError, match="lastlogondate"):
        load_ad_accounts("SamAccountName,Enabled,PasswordLastSet,whenCreated\na,True,,\n", privileged_group_names=())


def test_load_ad_accounts_empty_file_and_no_rows() -> None:
    with pytest.raises(InputError, match="empty"):
        load_ad_accounts("", privileged_group_names=())
    with pytest.raises(InputError, match="no accounts"):
        _load("")


def test_load_ad_accounts_warns_on_bad_values_duplicates_and_blank_names() -> None:
    rows = "a,maybe,not-a-date,,,,,,,,2020-01-01,,,,\nA,True,,,,,,,,,2020-01-01,,,,\n,True,,,,,,,,,2020-01-01,,,,\n"
    result = _load(rows)
    assert [a.sam for a in result.records] == ["a"]
    assert result.records[0].enabled is True  # bad boolean falls back to the default
    assert result.records[0].last_logon is None
    joined = "\n".join(result.warnings)
    assert "unrecognised boolean" in joined
    assert "unrecognised date" in joined
    assert "duplicate account 'A'" in joined
    assert "empty SamAccountName" in joined


def test_load_ad_accounts_minimal_columns_and_aliases() -> None:
    text = (
        "sAMAccountName,enabled,lastLogonTimestamp,pwdLastSet,created\n"
        "svc,False,0,133548813020000000,20200101000000.0Z\n"
    )
    result = load_ad_accounts(text, privileged_group_names=())
    (acct,) = result.records
    assert acct.enabled is False
    assert acct.last_logon is None
    assert acct.password_last_set == datetime(2024, 3, 14, 9, 15, 2)
    assert acct.created == datetime(2020, 1, 1)
    assert "spns" not in result.fields


# --------------------------------------------------------------------------- Entra and HR loaders


def test_load_entra_users_graph_export() -> None:
    text = (
        "userPrincipalName,userDisplayName,userType,isAdmin,isMfaRegistered,methodsRegistered,accountEnabled\n"
        "A@Example.com,A,member,True,False,,True\n"
        "b@example.com,B,guest,False,True,microsoftAuthenticatorPush;fido2,\n"
        ",nobody,member,False,False,,\n"
    )
    result = load_entra_users(text)
    a, b = result.records
    assert a.upn == "a@example.com"
    assert a.is_admin
    assert not a.mfa_registered
    assert a.enabled
    assert b.user_type == "guest"
    assert b.methods == ("microsoftAuthenticatorPush", "fido2")
    assert b.enabled
    assert any("empty userPrincipalName" in w for w in result.warnings)


def test_load_entra_users_admin_center_headers_and_yes_no() -> None:
    text = (
        "User principal name,Display name,Admin,MFA registered,Methods registered\n"
        'c@example.com,C,Yes,No,"sms, email"\n'
    )
    (c,) = load_entra_users(text).records
    assert c.is_admin is True
    assert c.mfa_registered is False
    assert c.methods == ("sms", "email")


def test_load_entra_users_admin_center_download_without_admin_or_registered_columns() -> None:
    # The portal's "User registration details" list shows "MFA Capable" with Capable/Not Capable values.
    text = (
        "User principal name,Name,MFA Capable,SSPR Registered,Methods registered\n"
        "d@example.com,D,Capable,Registered,microsoftAuthenticatorPush\n"
        "e@example.com,E,Not Capable,Not Registered,\n"
    )
    result = load_entra_users(text)
    d, e = result.records
    assert d.mfa_registered is True
    assert e.mfa_registered is False
    assert "is_admin" not in result.fields
    assert any("MFA capable" in w for w in result.warnings)
    assert any("isAdmin" in w for w in result.warnings)


def test_load_entra_users_errors_and_bad_bool() -> None:
    with pytest.raises(InputError, match="ismfaregistered"):
        load_entra_users("userPrincipalName\na@example.com\n")
    with pytest.raises(InputError, match="userprincipalname"):
        load_entra_users("isMfaRegistered\nTrue\n")
    with pytest.raises(InputError, match="empty"):
        load_entra_users("")
    result = load_entra_users("userPrincipalName,isMfaRegistered\na@example.com,perhaps\n")
    assert result.records[0].mfa_registered is False
    assert result.warnings


def test_load_hr_roster() -> None:
    text = (
        "Employee ID,First Name,Last Name,Work Email,Status\n"
        "100,Ann,Lee,ANN.LEE@example.com,Active\n"
        "101,Bob,Ray,bob@example.com,Terminated\n"
        ",,,,Active\n"
    )
    result = load_hr_roster(text)
    ann, bob = result.records
    assert ann.name == "Ann Lee"
    assert ann.email == "ann.lee@example.com"
    assert ann.active
    assert bob.active is False
    assert result.warnings


def test_load_hr_roster_requires_a_match_column() -> None:
    with pytest.raises(InputError, match="EmployeeID"):
        load_hr_roster("Name,Department\nAnn,IT\n")
    with pytest.raises(InputError, match="empty"):
        load_hr_roster("")
