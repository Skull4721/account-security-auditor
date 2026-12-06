"""Generate a realistic, messy demo domain with known problems planted in it.

The output has the same columns as ``scripts/Export-ADUsers.ps1`` (AD), the
Entra ID registration-details export and a simple HR roster, so the demo runs
through exactly the same code path as real data. All names are invented and
all domains use ``example.com``.

Generation is deterministic for a given ``seed`` and ``as_of`` date.
"""

from __future__ import annotations

import csv
import io
import random
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

BASE_DN = "DC=corp,DC=example,DC=com"
MAIL_DOMAIN = "example.com"
CLOUD_DOMAIN = "example.onmicrosoft.com"

FIRST_NAMES = (
    "James",
    "Mary",
    "Robert",
    "Patricia",
    "John",
    "Jennifer",
    "Michael",
    "Linda",
    "David",
    "Elizabeth",
    "William",
    "Barbara",
    "Richard",
    "Susan",
    "Joseph",
    "Jessica",
    "Thomas",
    "Sarah",
    "Chris",
    "Karen",
    "Daniel",
    "Lisa",
    "Matthew",
    "Nancy",
    "Anthony",
    "Betty",
    "Mark",
    "Sandra",
    "Paul",
    "Ashley",
    "Steven",
    "Kimberly",
    "Andrew",
    "Emily",
    "Kenneth",
    "Donna",
    "Joshua",
    "Michelle",
    "Kevin",
    "Carol",
    "Brian",
    "Amanda",
    "George",
    "Melissa",
    "Tim",
    "Deborah",
    "Ronald",
    "Stephanie",
    "Jason",
    "Rebecca",
    "Ryan",
    "Laura",
    "Jacob",
    "Sharon",
    "Gary",
    "Cynthia",
    "Nick",
    "Kathleen",
    "Eric",
    "Amy",
    "Luis",
    "Ana",
    "Wei",
    "Mei",
    "Raj",
    "Priya",
    "Omar",
    "Fatima",
    "Diego",
    "Sofia",
)
LAST_NAMES = (
    "Smith",
    "Johnson",
    "Williams",
    "Brown",
    "Jones",
    "Garcia",
    "Miller",
    "Davis",
    "Rodriguez",
    "Martinez",
    "Hernandez",
    "Lopez",
    "Gonzalez",
    "Wilson",
    "Anderson",
    "Thomas",
    "Taylor",
    "Moore",
    "Jackson",
    "Martin",
    "Lee",
    "Perez",
    "Thompson",
    "White",
    "Harris",
    "Sanchez",
    "Clark",
    "Ramirez",
    "Lewis",
    "Robinson",
    "Walker",
    "Young",
    "Allen",
    "King",
    "Wright",
    "Scott",
    "Torres",
    "Nguyen",
    "Hill",
    "Flores",
    "Green",
    "Adams",
    "Nelson",
    "Baker",
    "Hall",
    "Rivera",
    "Campbell",
    "Mitchell",
    "Carter",
    "Roberts",
    "Chen",
    "Patel",
    "Kim",
    "Singh",
    "O'Brien",
    "Novak",
    "Larsen",
    "Fischer",
    "Rossi",
    "Haddad",
)
# People who have a separate adm-<user> account in Domain Admins.
ADMIN_PEOPLE = (
    ("Tom", "Larsen"),
    ("Ana", "Rivera"),
    ("Wei", "Chen"),
    ("Raj", "Patel"),
    ("Karen", "Novak"),
    ("Diego", "Flores"),
    ("Amy", "Fischer"),
)
DEPARTMENTS = ("Clinical", "Nursing", "Finance", "Operations", "Reception", "IT", "Pharmacy", "Lab", "HR")

AD_HEADERS = (
    "SamAccountName",
    "DisplayName",
    "UserPrincipalName",
    "mail",
    "EmployeeID",
    "Enabled",
    "LastLogonDate",
    "PasswordLastSet",
    "PasswordNeverExpires",
    "PasswordNotRequired",
    "MemberOf",
    "PrivilegedGroups",
    "Description",
    "Manager",
    "whenCreated",
    "AdminCount",
    "ServicePrincipalName",
    "TrustedForDelegation",
    "AccountExpirationDate",
)
HR_HEADERS = ("EmployeeID", "FirstName", "LastName", "Email", "Department", "Status", "HireDate")
ENTRA_HEADERS = (
    "userPrincipalName",
    "userDisplayName",
    "userType",
    "isAdmin",
    "isMfaRegistered",
    "isMfaCapable",
    "methodsRegistered",
    "accountEnabled",
)


def group_dn(name: str, ou: str = "Groups") -> str:
    container = (
        "CN=Builtin"
        if name in {"Administrators", "Account Operators", "Backup Operators"}
        else ("CN=Users" if name in {"Domain Admins", "Enterprise Admins", "Schema Admins"} else f"OU={ou}")
    )
    return f"CN={name},{container},{BASE_DN}"


def user_dn(display_name: str, ou: str = "Staff") -> str:
    escaped = display_name.replace("\\", "\\\\").replace(",", "\\,")
    return f"CN={escaped},OU={ou},{BASE_DN}"


def iso(moment: datetime | None) -> str:
    """Format like PowerShell's ``ToString('o')`` for a local (UTC-7) time."""
    if moment is None:
        return ""
    return moment.strftime("%Y-%m-%dT%H:%M:%S.0000000-07:00")


@dataclass
class SampleDomain:
    ad_rows: list[dict[str, str]] = field(default_factory=list)
    hr_rows: list[dict[str, str]] = field(default_factory=list)
    entra_rows: list[dict[str, str]] = field(default_factory=list)


class _Builder:
    def __init__(self, seed: int, as_of: date) -> None:
        self.rng = random.Random(seed)
        self.now = datetime.combine(as_of, datetime.min.time()) + timedelta(hours=8)
        self.domain = SampleDomain()
        self.used_sams: set[str] = set()
        self.next_employee_id = 10001
        self.managers: list[str] = []

    # -- helpers -----------------------------------------------------------------
    def ago(self, low: int, high: int) -> datetime:
        days = self.rng.randint(low, high)
        return self.now - timedelta(days=days, minutes=self.rng.randint(0, 600))

    def person_name(self) -> tuple[str, str]:
        return self.rng.choice(FIRST_NAMES), self.rng.choice(LAST_NAMES)

    def unique_sam(self, first: str, last: str) -> str:
        base = (first[0] + last).lower().replace("'", "").replace(" ", "")[:18]
        sam, n = base, 1
        while sam in self.used_sams:
            n += 1
            sam = f"{base}{n}"
        self.used_sams.add(sam)
        return sam

    def employee_id(self) -> str:
        value = str(self.next_employee_id)
        self.next_employee_id += 1
        return value

    def add_ad(self, **values: object) -> dict[str, str]:
        row = dict.fromkeys(AD_HEADERS, "")
        for key, value in values.items():
            if isinstance(value, bool):
                value = "True" if value else "False"
            elif isinstance(value, datetime):
                value = iso(value)
            elif value is None:
                value = ""
            row[key] = str(value)
        for flag in ("Enabled", "PasswordNeverExpires", "PasswordNotRequired", "TrustedForDelegation"):
            row[flag] = row[flag] or "False"
        self.domain.ad_rows.append(row)
        return row

    def add_entra(
        self,
        upn: str,
        display: str,
        *,
        admin: bool = False,
        mfa: bool = True,
        user_type: str = "Member",
        enabled: bool = True,
    ) -> None:
        methods = ""
        if mfa:
            methods = self.rng.choice(
                (
                    "microsoftAuthenticatorPush;softwareOneTimePasscode",
                    "microsoftAuthenticatorPush",
                    "mobilePhone",
                    "fido2;microsoftAuthenticatorPush",
                    "windowsHelloForBusiness",
                )
            )
        self.domain.entra_rows.append(
            {
                "userPrincipalName": upn,
                "userDisplayName": display,
                "userType": user_type,
                "isAdmin": str(admin),
                "isMfaRegistered": str(mfa),
                "isMfaCapable": str(mfa),
                "methodsRegistered": methods,
                "accountEnabled": str(enabled),
            }
        )

    def person(
        self,
        *,
        status: str = "Active",
        in_hr: bool = True,
        enabled: bool = True,
        logon: datetime | str | None = "recent",
        last_reset: datetime | str | None = "normal",
        created: datetime | None = None,
        groups: tuple[str, ...] = (),
        description: str = "",
        never_expires: bool = False,
        not_required: bool = False,
        expires: datetime | None = None,
        ou: str = "Staff",
        employee_id_in_ad: bool | None = None,
        mfa: bool | None = None,
    ) -> dict[str, str]:
        first, last = self.person_name()
        display = f"{first} {last}"
        sam = self.unique_sam(first, last)
        mail = f"{sam}@{MAIL_DOMAIN}"
        emp_id = self.employee_id()
        dept = self.rng.choice(DEPARTMENTS)
        created = created or self.ago(200, 3000)
        if logon == "recent":
            logon = self.ago(0, 21)
        if last_reset == "normal":
            last_reset = self.ago(1, 330)
        if employee_id_in_ad is None:
            employee_id_in_ad = self.rng.random() < 0.7
        member_of = [group_dn("All Staff"), group_dn(dept)]
        member_of += [group_dn(g) for g in groups]
        privileged = [
            g
            for g in groups
            if g
            in {
                "Domain Admins",
                "Enterprise Admins",
                "Administrators",
                "Schema Admins",
                "Account Operators",
                "Backup Operators",
            }
        ]
        row = self.add_ad(
            SamAccountName=sam,
            DisplayName=display,
            UserPrincipalName=mail,
            mail=mail,
            EmployeeID=emp_id if employee_id_in_ad else "",
            Enabled=enabled,
            LastLogonDate=logon,
            PasswordLastSet=last_reset,
            PasswordNeverExpires=never_expires,
            PasswordNotRequired=not_required,
            MemberOf=";".join(member_of),
            PrivilegedGroups=";".join(privileged),
            Description=description,
            Manager=self.rng.choice(self.managers) if self.managers else "",
            whenCreated=created,
            AdminCount="1" if privileged else "",
            AccountExpirationDate=expires,
        )
        if in_hr:
            self.domain.hr_rows.append(
                {
                    "EmployeeID": emp_id,
                    "FirstName": first,
                    "LastName": last,
                    "Email": mail,
                    "Department": dept,
                    "Status": status,
                    "HireDate": created.date().isoformat(),
                }
            )
        if enabled:
            self.add_entra(mail, display, mfa=self.rng.random() < 0.88 if mfa is None else mfa)
        return row

    # -- population ----------------------------------------------------------------
    def build(self, total_users: int) -> SampleDomain:
        rng = self.rng
        # Reserve the admins' usernames so random people never collide with them.
        for first, last in ADMIN_PEOPLE:
            self.used_sams.add(f"{first[0].lower()}{last.lower()}")
        # Managers first so other rows can reference them.
        for _ in range(8):
            row = self.person(ou="Staff")
            self.managers.append(user_dn(row["DisplayName"]))

        self.builtins()
        self.admins()
        self.service_accounts()
        self.generic_accounts()

        # Departed staff: terminated in HR or missing from it, still enabled.
        for _ in range(10):
            self.person(status="Terminated", logon=self.ago(35, 420))
        for i in range(8):
            self.person(in_hr=False, logon=self.ago(60, 600) if i % 2 else self.ago(5, 40))
        # Hires who never logged on, plus two inside the grace period.
        for _ in range(5):
            self.person(
                logon=None,
                created=self.ago(40, 160),
                last_reset=None if rng.random() < 0.5 else self.ago(40, 160),
                description="New hire - initial pw Welcome2026!" if _ == 0 else "",
            )
        for _ in range(2):
            self.person(logon=None, created=self.ago(3, 20), last_reset=self.ago(3, 20))
        # Contractors: expired but enabled, and one with a future expiry.
        for days in (12, 45, 130, 400):
            self.person(
                ou="Contractors",
                expires=self.now - timedelta(days=days),
                logon=self.ago(days, days + 30),
                description="Contractor - project ended",
            )
        self.person(ou="Contractors", expires=self.now + timedelta(days=60), description="Contractor")
        # Former employees, already disabled (healthy) - one still has VPN group only.
        for _ in range(12):
            self.person(status="Terminated", enabled=False, logon=self.ago(100, 900), ou="Disabled Users")

        remaining = max(0, total_users - len(self.domain.ad_rows))
        for _ in range(remaining):
            roll = rng.random()
            if roll < 0.04:
                self.person(logon=self.ago(95, 500), description="On extended leave" if rng.random() < 0.3 else "")
            elif roll < 0.09:
                self.person(last_reset=self.ago(380, 1500))
            elif roll < 0.11:
                self.person(never_expires=True, last_reset=self.ago(200, 1800))
            elif roll < 0.12:
                self.person(not_required=True)
            else:
                self.person(groups=("VPN Users",) if rng.random() < 0.3 else ())

        # Guests in Entra (ignored by the MFA check) and cloud-only admins.
        for i in range(3):
            self.add_entra(
                f"partner{i + 1}_vendor.example.net#EXT#@{CLOUD_DOMAIN}",
                f"Vendor Partner {i + 1}",
                mfa=False,
                user_type="Guest",
            )
        for name, mfa in (
            ("admin-jlee", True),
            ("admin-pmartinez", False),
            ("admin-rchen", True),
            ("breakglass01", True),
            ("admin-legacy", False),
        ):
            self.add_entra(f"{name}@{CLOUD_DOMAIN}", name.replace("-", " ").title(), admin=True, mfa=mfa)
        return self.domain

    def builtins(self) -> None:
        self.add_ad(
            SamAccountName="Administrator",
            DisplayName="Administrator",
            Enabled=True,
            LastLogonDate=self.ago(1, 10),
            PasswordLastSet=self.ago(1400, 1500),
            PasswordNeverExpires=True,
            whenCreated=self.ago(3200, 3200),
            MemberOf=";".join(
                group_dn(g)
                for g in (
                    "Domain Admins",
                    "Enterprise Admins",
                    "Schema Admins",
                    "Administrators",
                    "Group Policy Creator Owners",
                )
            ),
            PrivilegedGroups="Domain Admins;Enterprise Admins;Schema Admins;Administrators",
            Description="Built-in account for administering the computer/domain",
            AdminCount="1",
        )
        self.add_ad(
            SamAccountName="Guest",
            DisplayName="Guest",
            Enabled=False,
            whenCreated=self.ago(3200, 3200),
            PasswordNotRequired=True,
            PasswordNeverExpires=True,
            Description="Built-in account for guest access to the computer/domain",
        )
        self.add_ad(
            SamAccountName="krbtgt",
            DisplayName="krbtgt",
            Enabled=False,
            whenCreated=self.ago(3200, 3200),
            PasswordLastSet=self.ago(3200, 3200),
            ServicePrincipalName="kadmin/changepw",
            Description="Key Distribution Center Service Account",
            AdminCount="1",
            MemberOf=group_dn("Denied RODC Password Replication Group"),
        )

    def admins(self) -> None:
        names = ADMIN_PEOPLE
        for i, (first, last) in enumerate(names):
            owner = f"{first[0].lower()}{last.lower()}"
            sam = f"adm-{owner}"
            self.used_sams.add(sam)
            # The everyday account of the same person. Diego Flores (i == 5) has left the company,
            # so his everyday account is disabled but his admin account is still enabled.
            left = i == 5
            emp_id = self.employee_id()
            mail = f"{owner}@{MAIL_DOMAIN}"
            self.add_ad(
                SamAccountName=owner,
                DisplayName=f"{first} {last}",
                UserPrincipalName=mail,
                mail=mail,
                EmployeeID=emp_id,
                Enabled=not left,
                LastLogonDate=self.ago(130, 140) if left else self.ago(0, 5),
                PasswordLastSet=self.ago(10, 200),
                whenCreated=self.ago(400, 2500),
                MemberOf=";".join((group_dn("All Staff"), group_dn("IT"))),
                Description="Left company - account disabled" if left else "",
            )
            self.domain.hr_rows.append(
                {
                    "EmployeeID": emp_id,
                    "FirstName": first,
                    "LastName": last,
                    "Email": mail,
                    "Department": "IT",
                    "Status": "Terminated" if left else "Active",
                    "HireDate": self.ago(400, 2500).date().isoformat(),
                }
            )
            if not left:
                self.add_entra(mail, f"{first} {last}", mfa=True)
            pwd = self.ago(400, 700) if i in (1, 4) else self.ago(5, 150)
            self.add_ad(
                SamAccountName=sam,
                DisplayName=f"{first} {last} (Admin)",
                Enabled=True,
                UserPrincipalName=f"{sam}@{MAIL_DOMAIN}",
                LastLogonDate=self.ago(0, 30) if i != 5 else self.ago(120, 200),
                PasswordLastSet=pwd,
                whenCreated=self.ago(400, 2500),
                AdminCount="1",
                MemberOf=";".join((group_dn("Domain Admins"), group_dn("IT"))),
                PrivilegedGroups="Domain Admins",
                Description="Dedicated admin account",
            )
        self.add_ad(
            SamAccountName="adm-gwright",
            DisplayName="Gary Wright (Admin)",
            Enabled=False,
            LastLogonDate=self.ago(300, 400),
            PasswordLastSet=self.ago(500, 600),
            whenCreated=self.ago(2000, 2500),
            MemberOf=";".join((group_dn("Domain Admins"), group_dn("Enterprise Admins"))),
            PrivilegedGroups="Domain Admins;Enterprise Admins",
            AdminCount="1",
            Description="Left company - disabled per ticket 4411",
        )
        self.add_ad(
            SamAccountName="helpdesk.lead",
            DisplayName="Help Desk Lead",
            Enabled=True,
            LastLogonDate=self.ago(0, 5),
            PasswordLastSet=self.ago(250, 260),
            whenCreated=self.ago(900, 1000),
            MemberOf=group_dn("Account Operators"),
            PrivilegedGroups="Account Operators",
            AdminCount="1",
            Description="Shared by the help desk team",
        )

    def service_accounts(self) -> None:
        def svc(sam: str, **kw: object) -> None:
            defaults: dict[str, object] = dict(
                SamAccountName=sam,
                DisplayName=sam,
                Enabled=True,
                LastLogonDate=self.ago(0, 3),
                PasswordNeverExpires=True,
                whenCreated=self.ago(1500, 3000),
            )
            defaults.update(kw)
            self.add_ad(**defaults)

        svc(
            "svc_sql",
            ServicePrincipalName="MSSQLSvc/sql01.corp.example.com:1433;MSSQLSvc/sql01.corp.example.com",
            PasswordLastSet=self.ago(1500, 1600),
            Description="SQL Server service - pw: Spr1ng2019!",
            MemberOf=group_dn("SQL Admins"),
        )
        svc(
            "svc_sharepoint",
            ServicePrincipalName="HTTP/intranet.corp.example.com;HTTP/intranet",
            PasswordLastSet=self.ago(900, 1000),
            AdminCount="1",
            MemberOf=";".join((group_dn("Domain Admins"), group_dn("SharePoint Farm"))),
            PrivilegedGroups="Domain Admins",
            Description="SharePoint farm account (do not change password)",
        )
        svc(
            "svc_web",
            ServicePrincipalName="HTTP/portal.corp.example.com",
            TrustedForDelegation=True,
            PasswordLastSet=self.ago(700, 800),
            Description="Patient portal app pool",
        )
        svc(
            "svc_backup",
            PasswordLastSet=self.ago(300, 400),
            MemberOf=group_dn("Backup Operators"),
            PrivilegedGroups="Backup Operators",
            AdminCount="1",
            Description="Veeam backup service",
        )
        svc(
            "svc_xray",
            ServicePrincipalName="HTTP/pacs01.corp.example.com",
            PasswordLastSet=self.ago(60, 90),
            PasswordNeverExpires=False,
            Description="Imaging (PACS) integration; password rotated quarterly",
        )
        svc("svc_scan2mail", PasswordLastSet=self.ago(1000, 1100), Description="Copier scan-to-email relay")
        svc(
            "svc_oldcrm",
            LastLogonDate=self.ago(400, 500),
            PasswordLastSet=self.ago(1800, 1900),
            Description="Legacy CRM - Password never expires per vendor",
        )
        svc("svc_monitor", PasswordLastSet=self.ago(30, 60), PasswordNeverExpires=False, Description="Monitoring agent")

    def generic_accounts(self) -> None:
        def generic(sam: str, **kw: object) -> None:
            self.used_sams.add(sam)
            defaults: dict[str, object] = dict(
                SamAccountName=sam,
                DisplayName=sam.title(),
                Enabled=True,
                LastLogonDate=self.ago(0, 4),
                PasswordLastSet=self.ago(400, 900),
                whenCreated=self.ago(800, 2000),
                MemberOf=group_dn("Reception"),
            )
            defaults.update(kw)
            self.add_ad(**defaults)

        generic("frontdesk", PasswordNeverExpires=True, Description="Front desk shared login - password Clinic2023")
        generic("frontdesk2", PasswordNeverExpires=True)
        generic("scanner", Description="MFP scan to folder", PasswordNeverExpires=True)
        generic("test", LastLogonDate=self.ago(200, 300), Description="testing GPO")
        generic("test.user", LastLogonDate=None, whenCreated=self.ago(90, 120))
        generic("temp01", Description="Temp password: Welcome1!", LastLogonDate=self.ago(60, 70))
        generic("training", LastLogonDate=self.ago(100, 150))
        generic("kiosk-lobby", PasswordNotRequired=True)


def generate(*, seed: int = 42, users: int = 300, as_of: date | None = None) -> SampleDomain:
    """Build the sample domain in memory."""
    return _Builder(seed, as_of or date.today()).build(users)


def _to_csv(headers: tuple[str, ...], rows: list[dict[str, str]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=headers, lineterminator="\r\n", quoting=csv.QUOTE_ALL)
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def write_sample(out_dir: Path, *, seed: int = 42, users: int = 300, as_of: date | None = None) -> dict[str, Path]:
    """Write ``ad_users.csv``, ``hr_roster.csv`` and ``entra_mfa.csv`` into ``out_dir``."""
    domain = generate(seed=seed, users=users, as_of=as_of)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "ad": out_dir / "ad_users.csv",
        "hr": out_dir / "hr_roster.csv",
        "entra": out_dir / "entra_mfa.csv",
    }
    # Windows PowerShell 5.1 "Export-Csv -Encoding UTF8" writes a BOM; mimic it for the AD file.
    paths["ad"].write_text("﻿" + _to_csv(AD_HEADERS, domain.ad_rows), encoding="utf-8", newline="")
    paths["hr"].write_text(_to_csv(HR_HEADERS, domain.hr_rows), encoding="utf-8", newline="")
    paths["entra"].write_text(_to_csv(ENTRA_HEADERS, domain.entra_rows), encoding="utf-8", newline="")
    return paths
