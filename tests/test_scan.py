"""Scan, report, and discovery tests against fake fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from arethusa.config import Settings, load_settings
from arethusa.discover import discover, is_context_path
from arethusa.report import render
from arethusa.rules import load_rules
from arethusa.scan import ScanError, scan_paths

ROOT = Path(__file__).resolve().parents[1]
LEAKY = ROOT / "examples" / "leaky-context"
CLEAN = ROOT / "examples" / "clean-context"


def _blob(report) -> str:
    return "\n".join(render(report, fmt) for fmt in ("pretty", "json", "markdown", "sarif"))


def test_examples_contain_every_fixture(secrets: dict[str, str]) -> None:
    text = "\n".join(path.read_text(encoding="utf-8") for path in LEAKY.rglob("*") if path.is_file())
    for name, value in secrets.items():
        if name == "card_digits":
            continue
        assert value in text, name


def test_leaky_example_fires_every_rule_and_hides_values(secrets: dict[str, str]) -> None:
    report = scan_paths([LEAKY], settings=Settings(fail_on="high"))
    assert report.failed
    assert {finding.id for finding in report.findings} == {rule.id for rule in load_rules()}
    blob = _blob(report)
    for value in secrets.values():
        assert value not in blob
    assert "northwind.invalid" not in blob
    assert "415-555-0138" not in blob
    assert "123-45-6789" not in blob
    assert "BEGIN PRIVATE KEY" not in blob
    assert "secrets redacted" in render(report, "pretty")
    memory = [finding for finding in report.findings if finding.kind in {"memory", "transcript"}]
    assert memory
    assert all("replayed" in finding.message for finding in memory)


def test_checked_in_sample_report_matches(secrets: dict[str, str], monkeypatch) -> None:
    monkeypatch.chdir(ROOT)
    report = scan_paths([Path("examples/leaky-context")], settings=Settings(fail_on="high"))
    rendered = render(report, "markdown")
    sample = (ROOT / "examples" / "sample-report.md").read_text(encoding="utf-8")
    assert rendered == sample
    for value in secrets.values():
        assert value not in sample


def test_clean_example_passes() -> None:
    report = scan_paths([CLEAN], settings=Settings())
    assert report.findings == []
    assert report.failed is False
    assert "No findings." in render(report, "pretty")


def test_formats_include_fingerprint_not_secret(secrets: dict[str, str]) -> None:
    report = scan_paths([LEAKY / ".cursorrules"], settings=Settings(fail_on="none"))
    blob = _blob(report)
    assert secrets["github"] not in blob
    fingerprints = [finding.fingerprint for finding in report.findings if finding.fingerprint]
    assert fingerprints
    assert all(len(item) == 12 for item in fingerprints)
    assert any(item in blob for item in fingerprints)


def test_stdin_scan(secrets: dict[str, str]) -> None:
    report = scan_paths(settings=Settings(), stdin=f"token {secrets['slack']}\n")
    assert report.files[0].path == "<stdin>"
    assert "ARETHUSA-SECRET-003" in {finding.id for finding in report.findings}
    assert secrets["slack"] not in _blob(report)


def test_staged_skips_source_files(tmp_path: Path, secrets: dict[str, str]) -> None:
    source = tmp_path / "main.py"
    source.write_text(f"TOKEN = '{secrets['github']}'\n", encoding="utf-8")
    rules = tmp_path / "AGENTS.md"
    rules.write_text("No secrets here.\n", encoding="utf-8")
    report = scan_paths([source, rules], settings=Settings(), staged=True)
    assert report.findings == []
    assert len(report.files) == 1
    assert report.files[0].path.endswith("AGENTS.md")


def test_explicit_source_file_is_scanned(tmp_path: Path, secrets: dict[str, str]) -> None:
    source = tmp_path / "main.py"
    source.write_text(secrets["github"], encoding="utf-8")
    report = scan_paths([source], settings=Settings())
    assert any(finding.id == "ARETHUSA-SECRET-003" for finding in report.findings)
    assert secrets["github"] not in _blob(report)


def test_missing_path() -> None:
    try:
        scan_paths([Path("/tmp/arethusa-missing-path-xyz")], settings=Settings())
    except ScanError as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("expected ScanError")


def test_discovery_names(tmp_path: Path) -> None:
    (tmp_path / ".cursorrules").write_text("rules\n", encoding="utf-8")
    (tmp_path / "AGENTS.md").write_text("agents\n", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("print(1)\n", encoding="utf-8")
    nested = tmp_path / "prompts"
    nested.mkdir()
    (nested / "system.txt").write_text("hello\n", encoding="utf-8")
    found = {path.name for path in discover(tmp_path)}
    assert found == {".cursorrules", "AGENTS.md", "system.txt"}
    assert is_context_path(tmp_path / "AGENTS.md", cwd=tmp_path)
    assert not is_context_path(tmp_path / "src" / "main.py", cwd=tmp_path)


def test_ignore_glob(tmp_path: Path, secrets: dict[str, str]) -> None:
    kept = tmp_path / "AGENTS.md"
    kept.write_text("clean\n", encoding="utf-8")
    skipped_dir = tmp_path / "vendor"
    skipped_dir.mkdir()
    (skipped_dir / "AGENTS.md").write_text(secrets["github"], encoding="utf-8")
    report = scan_paths([tmp_path], settings=Settings(ignore_globs=["vendor/**"]))
    assert report.findings == []


def test_settings_file_extends_email_allow_list(tmp_path: Path, secrets: dict[str, str], monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".arethusa.yml").write_text(
        "allow_email_domains:\n  - northwind.invalid\n",
        encoding="utf-8",
    )
    (tmp_path / "AGENTS.md").write_text(f"Email {secrets['email']}\n", encoding="utf-8")
    settings = load_settings()
    report = scan_paths([tmp_path / "AGENTS.md"], settings=settings)
    assert "ARETHUSA-PII-001" not in {finding.id for finding in report.findings}


def test_json_report_has_no_secret_field(secrets: dict[str, str]) -> None:
    report = scan_paths([LEAKY], settings=Settings(fail_on="none"))
    payload = json.loads(render(report, "json"))
    assert "secret" not in payload
    for finding in payload["findings"]:
        assert "secret" not in finding
        blob = json.dumps(finding)
        for value in secrets.values():
            assert value not in blob
