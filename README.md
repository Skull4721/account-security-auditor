# Account Security Auditor

[![CI](https://github.com/Skull4721/account-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/account-security-auditor/actions/workflows/ci.yml)

A command-line tool that reviews user accounts exported from **Active Directory** and **Microsoft Entra ID**
and writes a prioritised, plain-English risk report with fix steps. It is the identity-hygiene review that
sysadmins do before an audit, after a breach scare, or every quarter because nobody remembers who
`frontdesk2` belongs to.

```text
asa audit --ad users.csv --hr roster.csv --entra mfa.csv --out report.html
```

![Executive summary of the HTML report](docs/report-summary.png)

## The problem

Directories collect risk quietly. People leave and their accounts stay enabled. A service account set up
in 2019 still has the password someone typed into its Description field. Seven people are Domain Admins
because it was easier than delegating. None of this shows up until an auditor or an attacker finds it.

Commercial tools that find these issues are expensive, and one-off PowerShell scripts give a wall of
output with no priority and no explanation. This tool sits in between:

- **Read-only.** It works from CSV exports. It never connects to AD or Entra ID and never changes anything.
- **Prioritised.** Every finding has a severity, a 0-100 risk score summarises the whole domain, and the
  report lists what to fix first.
- **Explained.** Each check says why it matters and how to fix it, in language a manager can follow, and
  maps to a [CIS Critical Security Controls v8](https://www.cisecurity.org/controls/v8) safeguard.
- **Actionable.** Fix steps include PowerShell commands for the affected accounts, written as dry runs
  (`-WhatIf`) for an admin to review and run. The tool itself never runs them.
- **Automatable.** JSON and CSV output for tickets, and a non-zero exit code when critical findings exist,
  so it can run as a scheduled task or a CI job.

## Checks

| Check | Default severity | Raised to | CIS Controls v8 safeguard |
|---|---|---|---|
| Enabled accounts with no logon in 90+ days | Medium | High if privileged | 5.3 Disable Dormant Accounts |
| Accounts never logged on and older than 30 days | Medium | High if privileged | 5.3 Disable Dormant Accounts |
| Expired accounts that are still enabled | Medium | High if privileged | 6.2 Establish an Access Revoking Process |
| Passwords set to never expire | Medium | High if privileged | 5.2 Use Unique Passwords |
| Accounts allowed to have an empty password (`PasswordNotRequired`) | High | Critical if privileged | 5.2 Use Unique Passwords |
| Passwords older than policy (default 365 days) | Low | | 5.2 Use Unique Passwords |
| Passwords or secrets in the Description field (value redacted) | Critical | | 3.3 Configure Data Access Control Lists |
| Too many accounts in domain admin groups (default limit 5) | Medium | High above 2x the limit | 5.4 Restrict Administrator Privileges to Dedicated Administrator Accounts |
| Privileged accounts with passwords older than 180 days | High | | 5.2 Use Unique Passwords |
| Disabled accounts still in privileged groups | Medium | | 6.2 Establish an Access Revoking Process |
| Kerberoastable accounts (user accounts with an SPN) | High | Critical if privileged | 5.5 Establish and Maintain an Inventory of Service Accounts |
| User accounts trusted for unconstrained delegation | High | Critical if privileged | 4.1 Establish and Maintain a Secure Configuration Process |
| Generic or shared account names (`frontdesk`, `scanner`, `test`, `temp01`...) | Medium | High if privileged | 4.7 Manage Default Accounts on Enterprise Assets and Software |
| Enabled accounts with no active employee on the HR roster | High | Critical if privileged | 6.2 Establish an Access Revoking Process |
| Entra ID users without MFA registered | High | | 6.3 Require MFA for Externally-Exposed Applications |
| Entra ID admins without MFA registered | Critical | | 6.5 Require MFA for Administrative Access |

"Privileged" means a member (direct or nested) of Domain Admins, Enterprise Admins, Administrators,
Schema Admins, Account Operators or Backup Operators. The group list is configurable.

Safeguard IDs and titles were checked against the CIS Controls v8 documentation. The mapping of each
check to a safeguard is my judgement of the closest fit; CIS does not publish an official mapping for
these checks. Note that CIS 5.3 suggests 45 days for dormant accounts; this tool defaults to 90 to match
common practice and lets you change it (`--stale-days 45`).

`asa checks` prints the same list from the code.

## Screenshots

| Finding with explanation and affected accounts | PowerShell fix steps (review, then run) |
|---|---|
| ![Kerberoastable finding](docs/report-finding.png) | ![PowerShell fix steps](docs/report-powershell.png) |

A full example report generated from the demo data is in [`docs/sample-report.html`](docs/sample-report.html)
(download it and open it in a browser), with matching [`JSON`](docs/sample-findings.json) and
[`CSV`](docs/sample-findings.csv) output.

## Quick start (demo in under 5 minutes)

The demo uses a generated domain of about 300 invented users with problems planted in it, so every check fires.

**Windows (PowerShell)**

```powershell
git clone https://github.com/Skull4721/account-security-auditor.git
cd account-security-auditor
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
asa sample --out-dir demo
asa audit --ad demo\ad_users.csv --hr demo\hr_roster.csv --entra demo\entra_mfa.csv --out demo\report.html --json demo\findings.json --csv demo\findings.csv
start demo\report.html
```

**macOS / Linux**

```bash
git clone https://github.com/Skull4721/account-security-auditor.git
cd account-security-auditor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
asa sample --out-dir demo
asa audit --ad demo/ad_users.csv --hr demo/hr_roster.csv --entra demo/entra_mfa.csv \
  --out demo/report.html --json demo/findings.json --csv demo/findings.csv
open demo/report.html   # or xdg-open on Linux
```

The audit exits with code 1 on the demo data because it contains critical findings. That is expected.

Python 3.11 or newer is required. The committed files in [`samples/`](samples/) were generated with
`asa sample --as-of 2026-12-05`; use `--as-of 2026-12-05` when auditing them to get the same results as
the sample report.

## Using it on a real domain

### 1. Export Active Directory users

On a domain-joined Windows machine with RSAT (the ActiveDirectory module), as any domain user:

```powershell
.\scripts\Export-ADUsers.ps1 -Path .\ad_users.csv
# Optional: -SearchBase 'OU=Staff,DC=corp,DC=example,DC=com' -Server dc01.corp.example.com
```

[`scripts/Export-ADUsers.ps1`](scripts/Export-ADUsers.ps1) runs `Get-ADUser -Filter * -Properties ...`
for SamAccountName, Enabled, LastLogonDate, PasswordLastSet, PasswordNeverExpires, PasswordNotRequired,
MemberOf, Description, Manager, whenCreated, AdminCount, ServicePrincipalName, TrustedForDelegation and
AccountExpirationDate (plus DisplayName, UserPrincipalName, mail and EmployeeID for HR matching). It writes
dates in ISO 8601 so the file parses the same way regardless of regional settings, and adds a
`PrivilegedGroups` column with **nested** privileged membership, found with the LDAP
`LDAP_MATCHING_RULE_IN_CHAIN` filter. It is read-only.

The parser also accepts exports made other ways: plain `Export-Csv` output with US or European dates,
`csvde` generalized time, raw FILETIME values, a `#TYPE` header line, UTF-8 with or without BOM, UTF-16 and
Windows-1252. Only SamAccountName, Enabled, LastLogonDate, PasswordLastSet and whenCreated are required;
checks whose columns are missing are listed as "not run" in the report instead of passing silently.

### 2. Export Entra ID MFA registration (optional)

Recommended, with Microsoft Graph PowerShell ([`scripts/Export-EntraMfa.ps1`](scripts/Export-EntraMfa.ps1)):

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Reports -Scope CurrentUser
.\scripts\Export-EntraMfa.ps1 -Path .\entra_mfa.csv -IncludeAccountEnabled
```

It calls `Get-MgReportAuthenticationMethodUserRegistrationDetail -All`, which needs the `AuditLog.Read.All`
scope and a role such as Reports Reader, Security Reader or Global Reader. Microsoft documents that the
Authentication methods activity reports need Microsoft Entra ID P1 or P2. `-IncludeAccountEnabled` also
reads `accountEnabled` (needs `User.Read.All`) so disabled users are not reported.

Alternative, from the portal: Microsoft Entra admin center > **Entra ID > Authentication methods >
Activity > Registration** tab. If your portal offers a download of the user registration details list,
the tool reads it. That list has an
"MFA Capable" column but no admin flag, so the tool uses "MFA Capable" and skips the admin-MFA check
(the report says so). Use the Graph script if you need the admin check.

### 3. HR roster (optional)

Any CSV with at least one of `EmployeeID`, `SamAccountName`/`Username` or `Email`. An optional `Status`
column marks people as inactive when it says Terminated, Inactive, Separated, Resigned, Retired or Former.
Accounts are matched by employee ID, then username, then email against `mail` and `UserPrincipalName`.
A separate admin account like `adm-jsmith` or `jsmith.admin` is matched through its owner's everyday
account `jsmith`.

### 4. Run the audit

```text
asa audit --ad ad_users.csv [--hr roster.csv] [--entra entra_mfa.csv]
          [--out report.html] [--json findings.json] [--csv findings.csv]
          [--as-of YYYY-MM-DD] [--config asa.toml]
          [--stale-days 90] [--max-password-age 365] [--admin-max-password-age 180] [--max-admins 5]
          [--day-first | --month-first] [--fail-on critical|high|medium|low|never] [--quiet]
```

All thresholds can also live in a TOML file; see [`asa.example.toml`](asa.example.toml). Command-line
options override the file.

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` (default `critical`) |
| 1 | Findings at or above `--fail-on` exist |
| 2 | Bad input (missing columns, unreadable file) or bad options |

Example weekly scheduled task (export, then audit; a non-zero exit shows as a failed run):

```powershell
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
  -Argument '-NoProfile -File C:\Tools\asa\scripts\Run-Audit.ps1 -OutputRoot D:\Audits -AsaPath C:\Tools\asa\.venv\Scripts\asa.exe'
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 6am
Register-ScheduledTask -TaskName 'Account security audit' -Action $action -Trigger $trigger
```

[`scripts/Run-Audit.ps1`](scripts/Run-Audit.ps1) runs the export, runs `asa audit` into a dated folder and
passes on its exit code.

The exports and reports contain account names and metadata. Treat them as confidential, keep them off
shared drives, and delete them when the review is done. `.gitignore` excludes `*.csv` (except the demo
samples) so real exports are not committed by accident.

## Architecture

```mermaid
flowchart LR
    subgraph Windows["Admin workstation (read-only exports)"]
        PS1["Export-ADUsers.ps1<br/>Get-ADUser"] --> AD[(ad_users.csv)]
        PS2["Export-EntraMfa.ps1<br/>Microsoft Graph"] --> EN[(entra_mfa.csv)]
        HR[(hr_roster.csv)]
    end
    AD & EN & HR --> P["parsing.py<br/>dates, booleans, DNs,<br/>encodings, header aliases"]
    P --> M["models.py<br/>ADAccount, EntraUser, HRRecord"]
    M --> C["checks.py<br/>16 registered checks<br/>(pure functions)"]
    CFG["config.py<br/>thresholds, group lists"] --> C
    C --> F["Findings<br/>severity + detail + PowerShell"]
    F --> S["scoring.py<br/>0-100 risk score"]
    F --> R["report.py"]
    S --> R
    R --> H["report.html<br/>(self-contained)"]
    R --> J["findings.json"]
    R --> V["findings.csv"]
    F --> X["exit code<br/>0 / 1 / 2"]
```

```text
src/account_security_auditor/
  cli.py          Typer commands: audit, sample, checks (all file writing happens here or in write_sample)
  parsing.py      CSV + value parsers; AD, Entra and HR loaders
  models.py       Dataclasses: ADAccount, EntraUser, HRRecord, Finding, CheckInfo, AuditResult
  checks.py       One function per check, registered with severity, explanation, fix and CIS mapping
  redact.py       Secret detection and redaction for Description fields
  powershell.py   Builds quoted, -WhatIf PowerShell commands as text
  scoring.py      Risk score and rating
  audit.py        Runs the registry, sorts findings, computes exit codes
  report.py       HTML (Jinja2), JSON and CSV writers
  sample_data.py  Deterministic demo-domain generator
  templates/report.html.j2
scripts/          Export-ADUsers.ps1, Export-EntraMfa.ps1
tests/            pytest suite
```

## Testing

```bash
pip install -r requirements-dev.txt
pip install -e .
ruff check . && ruff format --check .
pytest --cov
```

The suite has 190 tests with 99% line and branch coverage (measured locally with pytest-cov on Python 3.13
and 3.12). Every date-sensitive test uses a fixed "today". Coverage includes:

- each check, with boundary cases: exactly 90 days vs 89, created 30 vs 31 days ago, an expiry at
  midnight today vs later today, password age 365 vs 366, admin count at the limit vs one over
- CSV quirks: BOM, `#TYPE` line, blank and short rows, UTF-16 and Windows-1252, empty dates, `Never`,
  US/European/dotted dates, AM/PM edge cases, generalized time, FILETIME and its "never" values,
  MemberOf as a semicolon list of DNs with escaped commas and hex escapes, duplicate accounts
- redaction: what must be caught and what must be left alone ("Password never expires per policy")
- output safety: HTML escaping of hostile account names, CSV formula injection, PowerShell quoting of
  names containing quotes or `$( )`, and that planted passwords appear in no output
- scoring, rating bands and exit codes
- end to end: the generated demo domain triggers all 16 checks through the CLI

CI (GitHub Actions) runs ruff, the tests with an 85% coverage floor, an end-to-end demo run, and parses
both PowerShell scripts and runs PSScriptAnalyzer on them.

## Tech stack

| Area | Tools |
|---|---|
| Language | Python 3.11+, PowerShell |
| CLI | Typer |
| Reports | Jinja2 (HTML), CSV, JSON |
| Data sources | Active Directory and Entra ID exports (PowerShell scripts included) |
| Quality | pytest + pytest-cov, Ruff, PSScriptAnalyzer |
| CI | GitHub Actions |

## What CI checks

Every push and pull request runs [GitHub Actions](.github/workflows/ci.yml):

- **Lint and test (Python 3.12)**: Ruff lint; Ruff format; Tests with coverage; End-to-end demo
- **Analyse export scripts (PowerShell)**: Parse and run PSScriptAnalyzer

## Design decisions and trade-offs

- **Exports, not live queries.** Working from CSVs means the tool needs no credentials, runs on any OS,
  can audit a domain you only have a file from (a client, an acquisition), and gives the auditor a fixed
  snapshot. The cost is that data is only as fresh as the export.
- **Checks as a registry of pure functions.** Each check is one function plus metadata. The checks never
  read files or the clock: "today" comes from config (`--as-of`), which makes date logic testable and lets
  you re-run an old export as of the day it was taken.
- **Missing data is reported, not guessed.** If a column is missing, its checks show as "not run" with a
  reason. Unparseable values become warnings in the report rather than silent defaults.
- **Severity is raised for privileged accounts.** The same weakness on a Domain Admin is worse, so most
  checks bump one level when the account is privileged.
- **Risk score.** Findings are grouped by check and severity, and each group adds
  `weight x (1 + ln(count))` (weights: critical 12, high 5, medium 2, low 0.5). Points map to 0-100 with
  `100 x (1 - e^(-points/100))`. Any critical finding sets a floor of 50. The log keeps 200 stale accounts
  (usually one broken offboarding process) from drowning out one admin without MFA. The weights are a
  judgement call, documented in [`scoring.py`](src/account_security_auditor/scoring.py), not an industry standard.
- **Redaction errs towards catching secrets.** A keyword followed by `:` or `=` is always redacted; a
  keyword followed by a space is redacted only when the value looks like a credential (has a digit or
  symbol) and is not a date or ticket number. Raw Description text never reaches the report; only the
  redacted form does.
- **Commands are text with `-WhatIf`.** Values are single-quoted with quotes doubled, so an account named
  `$(Remove-Item ...)` stays a string. The tool has no code path that executes anything.
- **Self-contained HTML.** One file with inline CSS and a few lines of JS for the copy buttons, so it can be
  emailed or attached to a ticket and opened offline. It prints cleanly.

## Limitations

- The PowerShell export scripts have not been run against a live domain. They use Microsoft's documented
  cmdlets, and CI parses them and runs PSScriptAnalyzer on every push (passing).
- `LastLogonDate` comes from `lastLogonTimestamp`, which replicates with a lag of up to about 14 days by
  design. It is fine for 90-day staleness but not for exact last-use times.
- `Get-ADUser` returns users only. Unconstrained delegation on computer accounts (the more common case) and
  gMSAs are out of scope. Domain controllers legitimately have unconstrained delegation.
- Without the export script's `PrivilegedGroups` column, privileged membership comes from direct `MemberOf`
  entries only, so nested membership is missed. The primary group (usually Domain Users) is never listed in
  `MemberOf`.
- Group names are matched by name. Localised names (for example "Domänen-Admins") need to be set in the
  config file.
- Generic-name and secret detection are heuristics. They will miss some cases and flag a few harmless ones;
  each finding links back to the account for a human to confirm.
- HR matching is only as good as the data. Filling `employeeID` in AD makes it exact.
- Entra checks use the MFA registration report, not Conditional Access. A user can have MFA registered
  while a policy still lets them sign in without it, and the reverse.

## Ideas for later

- Read exports directly from Microsoft Graph and an LDAP bind, with an option to keep the CSV workflow.
- Compare two audits and show what was fixed, what is new, and how the score moved.
- More checks: `krbtgt` password age, AS-REP roastable accounts (`DoesNotRequirePreAuth`), `SIDHistory`,
  stale `AdminCount=1`, accounts with reversible encryption, Protected Users membership for admins.
- Computer-account export and checks for delegation and stale machines.
- Open tickets from the JSON output (ServiceNow, Jira, Freshservice).

## License

MIT. All names in the demo data are invented and every domain is `example.com` or `example.onmicrosoft.com`.
The demo data contains no real accounts and no real passwords; the planted "passwords" are fake strings
used to show the redaction.
