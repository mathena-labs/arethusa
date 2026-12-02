"""Scan, report, and discovery tests against fake fixtures."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from arethusa.config import Settings, load_settings
from arethusa.discover import discover, is_context_path
from arethusa.redact import fingerprint
from arethusa.report import render
from arethusa.rules import load_rules
from arethusa.scan import ScanError, scan_paths

ROOT = Path(__file__).resolve().parents[1]
LEAKY = ROOT / "examples" / "leaky-context"
CLEAN = ROOT / "examples" / "clean-context"


def _blob(report) -> str:
    return "\n".join(render(report, fmt) for fmt in ("pretty", "json", "markdown", "sarif"))


def _fingerprints(report) -> set[str | None]:
    return {finding.fingerprint for finding in report.findings}


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> None:
    result = subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr.decode()


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "core.autocrlf", "false")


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


def test_staged_scan_reads_the_index_not_the_working_tree(tmp_path: Path, monkeypatch, secrets: dict[str, str]) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    target = repo / "memory" / "session.md"
    target.parent.mkdir()
    target.write_text(f"key {secrets['aws']}\n", encoding="utf-8")
    _git(repo, "add", "--", "memory/session.md")
    target.write_text("# harmless\n\n", encoding="utf-8")
    monkeypatch.chdir(repo)
    # A relative GIT_DIR is resolved from the hook's cwd. The index lookup must
    # keep working when git is started in the file's directory.
    monkeypatch.setenv("GIT_DIR", ".git")

    staged = scan_paths([Path("memory/session.md")], settings=Settings(), staged=True)
    assert staged.failed
    assert _fingerprints(staged) == {fingerprint(secrets["aws"])}
    assert staged.files[0].lines == 1
    assert secrets["aws"] not in _blob(staged)
    absolute = scan_paths([target], settings=Settings(), staged=True)
    assert _fingerprints(absolute) == {fingerprint(secrets["aws"])}

    unstaged = scan_paths([Path("memory/session.md")], settings=Settings(), staged=False)
    assert unstaged.findings == []
    assert unstaged.files[0].lines == 2

    target.write_text(f"key {secrets['github']}\n\n", encoding="utf-8")
    hidden = scan_paths([Path("memory/session.md")], settings=Settings(), staged=True)
    assert _fingerprints(hidden) == {fingerprint(secrets["aws"])}
    assert secrets["github"] not in _blob(hidden)
    visible = scan_paths([Path("memory/session.md")], settings=Settings(), staged=False)
    assert _fingerprints(visible) == {fingerprint(secrets["github"])}
    assert secrets["aws"] not in _blob(visible)

    clean = tmp_path / "clean.md"
    clean.write_text("# harmless\n", encoding="utf-8")
    target.unlink()
    target.symlink_to(clean)
    linked = scan_paths([Path("memory/session.md")], settings=Settings(), staged=True)
    assert linked.failed
    assert _fingerprints(linked) == {fingerprint(secrets["aws"])}
    assert secrets["aws"] not in _blob(linked)


def test_staged_scan_uses_the_commit_index(tmp_path: Path, monkeypatch, secrets: dict[str, str]) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    target = repo / "memory" / "session.md"
    target.parent.mkdir()
    target.write_text("# harmless\n", encoding="utf-8")
    _git(repo, "add", "--", "memory/session.md")
    commit_index = tmp_path / "commit.index"
    env = os.environ.copy()
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(key, None)
    env["GIT_INDEX_FILE"] = str(commit_index)
    target.write_text(f"key {secrets['aws']}\n", encoding="utf-8")
    _git(repo, "add", "--", "memory/session.md", env=env)
    target.write_text("# harmless\n\n", encoding="utf-8")
    monkeypatch.chdir(repo)
    monkeypatch.setenv("GIT_INDEX_FILE", str(commit_index))

    staged = scan_paths([Path("memory/session.md")], settings=Settings(), staged=True)
    assert staged.failed
    assert _fingerprints(staged) == {fingerprint(secrets["aws"])}
    assert staged.files[0].lines == 1
    assert secrets["aws"] not in _blob(staged)

    monkeypatch.delenv("GIT_INDEX_FILE")
    default_index = scan_paths([Path("memory/session.md")], settings=Settings(), staged=True)
    assert default_index.findings == []
    assert default_index.files[0].lines == 1


def test_staged_scan_does_not_replace_a_skipped_index_blob(
    tmp_path: Path, monkeypatch, secrets: dict[str, str]
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    target = repo / "CLAUDE.md"
    target.write_bytes(b"\x00" + secrets["aws"].encode("ascii") + b"\n")
    _git(repo, "add", "--", "CLAUDE.md")
    target.write_text(f"key {secrets['github']}\n", encoding="utf-8")
    monkeypatch.chdir(repo)

    staged = scan_paths([Path("CLAUDE.md")], settings=Settings(), staged=True)
    assert staged.findings == []
    assert staged.files == []
    assert any("binary" in item.message for item in staged.diagnostics)
    assert secrets["github"] not in _blob(staged)
    assert secrets["aws"] not in _blob(staged)

    unstaged = scan_paths([Path("CLAUDE.md")], settings=Settings(), staged=False)
    assert _fingerprints(unstaged) == {fingerprint(secrets["github"])}


def test_staged_scan_reads_literal_index_paths(tmp_path: Path, monkeypatch, secrets: dict[str, str]) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    memory = repo / "memory"
    memory.mkdir()
    literal = memory / "notes[1].md"
    other = memory / "notes1.md"
    literal.write_text(f"key {secrets['aws']}\n", encoding="utf-8")
    other.write_text("# harmless\n", encoding="utf-8")
    _git(repo, "--literal-pathspecs", "add", "--", "memory/notes[1].md", "memory/notes1.md")
    literal.write_text("# harmless\n\n", encoding="utf-8")
    monkeypatch.chdir(repo)

    report = scan_paths([Path("memory/notes[1].md")], settings=Settings(), staged=True)
    assert report.failed
    assert _fingerprints(report) == {fingerprint(secrets["aws"])}
    assert report.files[0].lines == 1
    assert secrets["aws"] not in _blob(report)


def test_pre_commit_hook_blocks_a_secret_edited_out_of_the_work_tree(
    tmp_path: Path, secrets: dict[str, str]
) -> None:
    import shlex
    import stat
    import sys

    from arethusa.hook import install_hook

    repo = tmp_path / "repo"
    _init_repo(repo)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "arethusa"
    wrapper.write_text(
        "#!/bin/sh\n" + f"exec {shlex.quote(sys.executable)} -m arethusa \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
    env = os.environ.copy()
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(key, None)
    env["PATH"] = os.pathsep.join([str(bindir), env.get("PATH", "")])
    source = str(Path(__file__).resolve().parents[1])
    previous = [item for item in env.get("PYTHONPATH", "").split(os.pathsep) if item]
    env["PYTHONPATH"] = os.pathsep.join([source, *previous])
    env["GIT_TERMINAL_PROMPT"] = "0"
    target = repo / "memory" / "session.md"
    target.parent.mkdir()
    target.write_text(f"key {secrets['aws']}\n", encoding="utf-8")
    _git(repo, "add", "--", "memory/session.md", env=env)
    install_hook(repo)
    target.write_text("# harmless\n", encoding="utf-8")
    commit = [
        "git",
        "-c",
        "core.hooksPath=.git/hooks",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "user.email=arethusa-test@example.com",
        "-c",
        "user.name=Arethusa Test",
        "commit",
        "-m",
        "sneak",
    ]
    blocked = subprocess.run(commit, cwd=repo, env=env, capture_output=True, check=False)
    output = blocked.stdout.decode() + blocked.stderr.decode()
    assert blocked.returncode != 0, output
    assert "ARETHUSA-SECRET-003" in output
    assert secrets["aws"] not in output
    head = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=repo, env=env, capture_output=True, check=False)
    assert head.returncode != 0

    target.write_text("# harmless\n", encoding="utf-8")
    _git(repo, "add", "--", "memory/session.md", env=env)
    allowed = subprocess.run([*commit[:-1], "clean"], cwd=repo, env=env, capture_output=True, check=False)
    assert allowed.returncode == 0, allowed.stderr.decode()
    recorded = subprocess.run(
        ["git", "show", "HEAD:memory/session.md"],
        cwd=repo,
        env=env,
        capture_output=True,
        check=False,
    )
    assert recorded.returncode == 0
    assert recorded.stdout.decode() == "# harmless\n"
    assert secrets["aws"].encode() not in recorded.stdout
