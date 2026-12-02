"""CLI tests. Sample output must not contain fixture secrets."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from arethusa.cli import app
from arethusa.hook import install_hook, uninstall_hook

ROOT = Path(__file__).resolve().parents[1]
RUNNER = CliRunner()


def test_version() -> None:
    result = RUNNER.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "arethusa 0.1.0" in result.stdout


def test_scan_leaky_exits_2(secrets: dict[str, str]) -> None:
    result = RUNNER.invoke(app, ["scan", str(ROOT / "examples" / "leaky-context"), "--no-write"])
    assert result.exit_code == 2
    assert "ARETHUSA-SECRET-004" in result.stdout
    assert "ARETHUSA-CTX-001" in result.stdout
    for value in secrets.values():
        assert value not in result.stdout


def test_scan_clean_exits_0() -> None:
    result = RUNNER.invoke(app, ["scan", str(ROOT / "examples" / "clean-context"), "--no-write", "--fail-on", "high"])
    assert result.exit_code == 0
    assert "No findings." in result.stdout


def test_fail_on_none_exits_0() -> None:
    result = RUNNER.invoke(app, ["scan", str(ROOT / "examples" / "leaky-context"), "--no-write", "--fail-on", "none"])
    assert result.exit_code == 0
    assert "exit 0" in result.stdout


def test_missing_path_exits_1() -> None:
    result = RUNNER.invoke(app, ["scan", "does-not-exist-arethusa", "--no-write"])
    assert result.exit_code == 1
    assert "not found" in result.stderr


def test_stdin(secrets: dict[str, str]) -> None:
    result = RUNNER.invoke(app, ["scan", "--stdin", "--no-write"], input=f"see {secrets['phone']}\n")
    assert result.exit_code == 0
    assert "ARETHUSA-PII-002" in result.stdout
    assert secrets["phone"] not in result.stdout


def test_redact_command(secrets: dict[str, str]) -> None:
    result = RUNNER.invoke(app, ["redact", "--fail-on", "none"], input=f"token {secrets['github']}\n")
    assert result.exit_code == 0
    assert secrets["github"] not in result.stdout
    assert "[REDACTED:github-personal-access-token]" in result.stdout
    assert secrets["github"] not in result.stderr


def test_rules_list_and_explain() -> None:
    listed = RUNNER.invoke(app, ["rules", "list"])
    assert listed.exit_code == 0
    assert "ARETHUSA-SECRET-003" in listed.stdout
    assert "10 checks" in listed.stdout
    explained = RUNNER.invoke(app, ["explain", "arethusa-secret-003"])
    assert explained.exit_code == 0
    assert "Fix:" in explained.stdout
    unknown = RUNNER.invoke(app, ["explain", "ARETHUSA-NOPE-000"])
    assert unknown.exit_code == 1


def test_scan_writes_reports(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "AGENTS.md"
    target.write_text("Nothing sensitive.\n", encoding="utf-8")
    result = RUNNER.invoke(app, ["scan", str(target)])
    assert result.exit_code == 0
    assert (tmp_path / "arethusa-report.md").is_file()
    assert (tmp_path / "arethusa.sarif").is_file()
    report = (tmp_path / "arethusa-report.md").read_text(encoding="utf-8")
    assert "No findings." in report


def test_hook_install_is_idempotent(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    first = install_hook(tmp_path)
    install_hook(tmp_path)
    text = first.read_text(encoding="utf-8")
    assert text.count("# >>> arethusa >>>") == 1
    assert "arethusa scan --no-write --staged" in text
    uninstall_hook(tmp_path)
    assert "# >>> arethusa >>>" not in first.read_text(encoding="utf-8")
