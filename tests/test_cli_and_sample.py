from __future__ import annotations

import csv
import json
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from account_security_auditor.checks import REGISTRY
from account_security_auditor.cli import app
from account_security_auditor.config import AuditConfig, load_config
from account_security_auditor.sample_data import generate, write_sample

runner = CliRunner()
AS_OF = "2026-06-01"


@pytest.fixture(scope="module")
def sample_dir(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("sample")
    write_sample(out, seed=7, users=300, as_of=date.fromisoformat(AS_OF))
    return out


def _audit(sample_dir: Path, tmp_path: Path, *extra: str):
    return runner.invoke(app, [
        "audit", "--ad", str(sample_dir / "ad_users.csv"), "--hr", str(sample_dir / "hr_roster.csv"),
        "--entra", str(sample_dir / "entra_mfa.csv"), "--out", str(tmp_path / "r.html"),
        "--json", str(tmp_path / "r.json"), "--csv", str(tmp_path / "r.csv"), "--as-of", AS_OF, *extra,
    ])  # fmt: skip


# --------------------------------------------------------------------------- sample data


def test_sample_is_deterministic_and_about_the_requested_size() -> None:
    a = generate(seed=1, users=300, as_of=date(2026, 6, 1))
    b = generate(seed=1, users=300, as_of=date(2026, 6, 1))
    assert a == b
    assert 290 <= len(a.ad_rows) <= 310
    sams = [r["SamAccountName"].lower() for r in a.ad_rows]
    assert len(sams) == len(set(sams)), "sample must not contain duplicate usernames"
    assert generate(seed=2, users=300, as_of=date(2026, 6, 1)) != a


def test_sample_files_use_powershell_quirks(sample_dir: Path) -> None:
    raw = (sample_dir / "ad_users.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")  # BOM like Windows PowerShell 5.1
    with (sample_dir / "ad_users.csv").open(encoding="utf-8-sig") as fh:
        row = next(csv.DictReader(fh))
    assert row["LastLogonDate"].endswith("-07:00")


def test_every_check_fires_on_the_sample(sample_dir: Path, tmp_path: Path) -> None:
    result = _audit(sample_dir, tmp_path)
    assert result.exit_code == 1, result.output  # critical findings present
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    statuses = {c["id"]: c["status"] for c in data["checks"]}
    assert statuses == dict.fromkeys(REGISTRY, "failed")
    assert data["warnings"] == []
    assert "Risk score:" in result.output
    assert (tmp_path / "r.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert (tmp_path / "r.csv").read_text(encoding="utf-8").startswith("severity,check_id")
    # The planted passwords never leak into any output.
    for name in ("r.html", "r.json", "r.csv"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        for secret in ("Spr1ng2019!", "Welcome1!", "Clinic2023", "Welcome2026!"):
            assert secret not in text


# --------------------------------------------------------------------------- CLI behaviour


def test_fail_on_never_and_quiet(sample_dir: Path, tmp_path: Path) -> None:
    result = _audit(sample_dir, tmp_path, "--fail-on", "never", "--quiet")
    assert result.exit_code == 0
    assert result.output == ""


def test_clean_domain_exits_zero(tmp_path: Path) -> None:
    ad = tmp_path / "ad.csv"
    ad.write_text(
        "SamAccountName,Enabled,LastLogonDate,PasswordLastSet,whenCreated\n"
        "jdoe,True,2026-05-30T08:00:00Z,2026-04-01T08:00:00Z,2020-01-01T00:00:00Z\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["audit", "--ad", str(ad), "--out", str(tmp_path / "r.html"),
                                 "--as-of", AS_OF, "--fail-on", "low"])  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "skipped kerberoastable" in result.output


def test_threshold_options_change_results(tmp_path: Path) -> None:
    ad = tmp_path / "ad.csv"
    ad.write_text(
        "SamAccountName,Enabled,LastLogonDate,PasswordLastSet,whenCreated\n"
        "jdoe,True,04/05/2026 08:00,2026-04-01T08:00:00Z,2020-01-01T00:00:00Z\n",
        encoding="utf-8",
    )
    base = ["audit", "--ad", str(ad), "--out", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json"),
            "--as-of", AS_OF, "--fail-on", "never"]  # fmt: skip

    def finding_ids(*extra: str) -> list[str]:
        assert runner.invoke(app, [*base, *extra]).exit_code == 0
        return [f["check_id"] for f in json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["findings"]]

    # Month-first: April 5 -> 57 days ago. Day-first: May 4 -> 28 days ago.
    assert finding_ids() == []
    assert finding_ids("--stale-days", "50") == ["stale-logon"]
    assert finding_ids("--stale-days", "50", "--day-first") == []
    assert finding_ids("--max-password-age", "30") == ["password-too-old"]


def test_config_file(tmp_path: Path, sample_dir: Path) -> None:
    cfg = tmp_path / "asa.toml"
    cfg.write_text('[audit]\nas_of = "2026-06-01"\nmax_admins = 50\nprivileged_groups = ["Domain Admins"]\n',
                   encoding="utf-8")  # fmt: skip
    loaded = load_config(cfg)
    assert loaded.as_of == date(2026, 6, 1)
    assert loaded.max_admins == 50
    assert loaded.privileged_groups == ("Domain Admins",)
    result = runner.invoke(app, ["audit", "--ad", str(sample_dir / "ad_users.csv"), "--config", str(cfg),
                                 "--out", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json")])  # fmt: skip
    statuses = {c["id"]: c["status"] for c in json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["checks"]}
    assert statuses["too-many-admins"] == "passed"
    assert result.exit_code == 1


def test_config_errors(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("[audit]\nstale_dayz = 3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="stale_dayz"):
        load_config(bad)
    with pytest.raises(ValueError, match="negative"):
        AuditConfig(stale_days=-1)
    assert load_config(None) == AuditConfig(as_of=load_config(None).as_of)
    assert AuditConfig().with_overrides(stale_days=None, max_admins=2).max_admins == 2


def test_input_errors_exit_2(tmp_path: Path) -> None:
    ad = tmp_path / "ad.csv"
    ad.write_text("SamAccountName,Enabled\njdoe,True\n", encoding="utf-8")
    result = runner.invoke(app, ["audit", "--ad", str(ad), "--out", str(tmp_path / "r.html")])
    assert result.exit_code == 2
    assert "missing required column" in result.output
    assert not (tmp_path / "r.html").exists()

    result = runner.invoke(app, ["audit", "--ad", str(ad), "--as-of", "June 1"])
    assert result.exit_code == 2
    assert runner.invoke(app, ["audit", "--ad", str(tmp_path / "missing.csv")]).exit_code != 0


def test_bad_hr_and_entra_files_exit_2(sample_dir: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.csv"
    bad.write_text("Name\nAnn\n", encoding="utf-8")
    for flag in ("--hr", "--entra"):
        result = runner.invoke(app, ["audit", "--ad", str(sample_dir / "ad_users.csv"), flag, str(bad),
                                     "--out", str(tmp_path / "r.html")])  # fmt: skip
        assert result.exit_code == 2, flag


def test_sample_and_checks_commands(tmp_path: Path) -> None:
    result = runner.invoke(app, ["sample", "--out-dir", str(tmp_path / "s"), "--users", "120", "--as-of", AS_OF])
    assert result.exit_code == 0, result.output
    assert {p.name for p in (tmp_path / "s").iterdir()} == {"ad_users.csv", "hr_roster.csv", "entra_mfa.csv"}

    result = runner.invoke(app, ["checks"])
    assert result.exit_code == 0
    assert "kerberoastable" in result.output
    assert "CIS 5.5" in result.output

    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "account-security-auditor" in result.output


def test_example_config_is_valid() -> None:
    cfg = load_config(Path(__file__).resolve().parent.parent / "asa.example.toml")
    defaults = AuditConfig(as_of=cfg.as_of)
    assert cfg == defaults
