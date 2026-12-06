"""Command-line interface: ``asa audit``, ``asa sample``, ``asa checks``.

Exit codes for ``asa audit``:
  0  no findings at or above --fail-on (default: critical)
  1  findings at or above --fail-on were found
  2  bad input or usage error
"""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from . import __version__
from .audit import EXIT_INPUT_ERROR, exit_code_for, run_audit
from .checks import REGISTRY
from .config import load_config
from .models import AuditResult, Severity
from .parsing import InputError, load_ad_accounts, load_entra_users, load_hr_roster, read_text
from .report import to_csv, to_html, to_json
from .sample_data import write_sample

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Audit Active Directory and Entra ID account exports and produce a prioritised risk report.",
)


class FailOn(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    never = "never"


def _parse_as_of(value: str | None) -> date | None:
    if value is None:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise typer.BadParameter("use YYYY-MM-DD", param_hint="--as-of") from exc


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"account-security-auditor {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version and exit.")
    ] = False,
) -> None:
    """Account Security Auditor."""


@app.command()
def audit(
    ad: Annotated[
        Path,
        typer.Option(
            "--ad", exists=True, dir_okay=False, readable=True, help="AD user export from scripts/Export-ADUsers.ps1."
        ),
    ],
    out: Annotated[Path, typer.Option("--out", help="HTML report to write.")] = Path("report.html"),
    hr: Annotated[
        Path | None,
        typer.Option("--hr", exists=True, dir_okay=False, readable=True, help="HR roster CSV of employees."),
    ] = None,
    entra: Annotated[
        Path | None,
        typer.Option(
            "--entra", exists=True, dir_okay=False, readable=True, help="Entra ID user registration details CSV."
        ),
    ] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Also write findings as JSON.")] = None,
    csv_out: Annotated[
        Path | None, typer.Option("--csv", help="Also write findings as CSV (one row per finding).")
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", exists=True, dir_okay=False, help="TOML settings file (see asa.example.toml)."),
    ] = None,
    as_of: Annotated[str | None, typer.Option("--as-of", help="Audit date YYYY-MM-DD (default: today).")] = None,
    stale_days: Annotated[
        int | None, typer.Option(min=1, help="Days without logon before an account is dormant (default: 90).")
    ] = None,
    max_password_age: Annotated[
        int | None, typer.Option(min=1, help="Maximum password age in days (default: 365).")
    ] = None,
    admin_max_password_age: Annotated[
        int | None, typer.Option(min=1, help="Maximum admin password age in days (default: 180).")
    ] = None,
    max_admins: Annotated[
        int | None, typer.Option(min=0, help="Accounts allowed in domain admin groups (default: 5).")
    ] = None,
    day_first: Annotated[
        bool | None,
        typer.Option(
            "--day-first/--month-first", help="How to read ambiguous dates like 03/04/2024 (default: month-first)."
        ),
    ] = None,
    fail_on: Annotated[
        FailOn, typer.Option(help="Exit 1 when findings at or above this severity exist.")
    ] = FailOn.critical,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Only print errors.")] = False,
) -> None:
    """Audit account exports and write an HTML report (plus optional JSON/CSV)."""
    try:
        cfg = load_config(config).with_overrides(
            as_of=_parse_as_of(as_of),
            stale_days=stale_days,
            max_password_age_days=max_password_age,
            admin_max_password_age_days=admin_max_password_age,
            max_admins=max_admins,
            day_first_dates=day_first,
        )
        ad_load = load_ad_accounts(
            read_text(ad), privileged_group_names=cfg.privileged_groups, day_first=cfg.day_first_dates
        )
        warnings = list(ad_load.warnings)
        hr_records = entra_users = None
        entra_fields: set[str] | None = None
        if hr is not None:
            hr_load = load_hr_roster(read_text(hr))
            hr_records, warnings = hr_load.records, warnings + hr_load.warnings
        if entra is not None:
            entra_load = load_entra_users(read_text(entra))
            entra_users, warnings = entra_load.records, warnings + entra_load.warnings
            entra_fields = entra_load.fields
    except (InputError, ValueError, OSError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(EXIT_INPUT_ERROR) from exc

    result = run_audit(
        ad_load.records,
        config=cfg,
        ad_fields=ad_load.fields,
        entra_users=entra_users,
        hr_records=hr_records,
        entra_fields=entra_fields,
        warnings=warnings,
    )

    generated = datetime.now().replace(microsecond=0)
    inputs = {"AD export": ad.name}
    if hr:
        inputs["HR roster"] = hr.name
    if entra:
        inputs["Entra ID export"] = entra.name
    written = [_write(out, to_html(result, inputs=inputs, generated_at=generated))]
    if json_out:
        written.append(_write(json_out, to_json(result, generated_at=generated)))
    if csv_out:
        written.append(_write(csv_out, to_csv(result)))

    if not quiet:
        _print_summary(result, written)
    threshold = None if fail_on is FailOn.never else Severity.parse(fail_on.value)
    raise typer.Exit(exit_code_for(result, threshold))


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


_COLOURS = {
    Severity.CRITICAL: typer.colors.RED,
    Severity.HIGH: typer.colors.YELLOW,
    Severity.MEDIUM: typer.colors.CYAN,
    Severity.LOW: typer.colors.WHITE,
}


def _print_summary(result: AuditResult, written: list[Path]) -> None:
    typer.echo(f"Audited {result.account_count} AD accounts ({result.enabled_count} enabled) as of {result.as_of}.")
    typer.echo(f"Risk score: {result.risk_score}/100 ({result.risk_rating})")
    for severity, count in result.counts_by_severity().items():
        typer.secho(f"  {severity.label:<9}{count:>5}", fg=_COLOURS[severity])
    for cid, reason in result.skipped_checks.items():
        typer.echo(f"  skipped {cid}: {reason}")
    if result.warnings:
        typer.echo(f"  {len(result.warnings)} input warning(s); see the report.")
    for path in written:
        typer.echo(f"Wrote {path}")


@app.command()
def sample(
    out_dir: Annotated[Path, typer.Option("--out-dir", help="Folder for the generated CSVs.")] = Path("samples"),
    users: Annotated[int, typer.Option(min=80, max=20000, help="Approximate number of AD accounts.")] = 300,
    seed: Annotated[int, typer.Option(help="Random seed (same seed and date give the same data).")] = 42,
    as_of: Annotated[str | None, typer.Option("--as-of", help="Pretend today is YYYY-MM-DD.")] = None,
) -> None:
    """Generate a demo domain with planted problems (AD, HR roster, Entra MFA CSVs)."""
    paths = write_sample(out_dir, seed=seed, users=users, as_of=_parse_as_of(as_of))
    for kind, path in paths.items():
        typer.echo(f"Wrote {kind:<5} {path}")


@app.command("checks")
def list_checks() -> None:
    """List every check with its default severity and CIS Controls v8 safeguard."""
    for cid, registered in REGISTRY.items():
        info = registered.info
        typer.echo(f"{cid:<26} {info.default_severity.label:<9} CIS {info.cis.id:<4} {info.title}")


if __name__ == "__main__":  # pragma: no cover
    app()
