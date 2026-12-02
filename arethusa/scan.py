"""Scan orchestration. Read files, run checks, scrub secrets, return a report."""

from __future__ import annotations

import fnmatch
import re
from functools import lru_cache
from pathlib import Path

from arethusa import __version__
from arethusa.checks import inspect_text
from arethusa.config import Settings
from arethusa.discover import classify, discover, is_context_path
from arethusa.models import Diagnostic, FileSummary, Report, meets_threshold, parse_severity
from arethusa.redact import Vault, scrub_patterns
from arethusa.rules import load_rules, scrub_regexes

_MAX_BYTES = 1_500_000
_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class ScanError(Exception):
    """A problem that should exit 1, before a report exists."""


def scan_paths(
    paths: list[Path] | None = None,
    *,
    settings: Settings,
    stdin: str | None = None,
    staged: bool = False,
) -> Report:
    fail_on = settings.fail_on
    threshold = parse_severity(fail_on)
    rules = load_rules()
    if stdin is not None and paths:
        raise ScanError("pass a path or --stdin, not both")

    empty_reason: str | None = None
    targets: list[str]
    documents: list[tuple[str, str, str]]
    diagnostics: list[Diagnostic] = []

    if stdin is not None:
        documents = [("<stdin>", "stdin", stdin)]
        targets = ["<stdin>"]
    else:
        selected, targets, empty_reason, diagnostics = _select(paths or [], settings, staged)
        documents = []
        for path in selected:
            display = _display(path)
            try:
                text = _read_text(path)
            except OSError as exc:
                diagnostics.append(Diagnostic(path=display, message=f"unreadable file: {exc.strerror or exc}"))
                continue
            if text is None:
                diagnostics.append(Diagnostic(path=display, message="skipped binary or oversized file"))
                continue
            documents.append((display, classify(path), text))

    vault = Vault()
    findings = []
    summaries: list[FileSummary] = []
    for display, kind, text in documents:
        inspection = inspect_text(text, path=display, kind=kind, rules=rules, settings=settings)
        summaries.append(FileSummary(path=display, kind=kind, lines=_line_count(text)))
        findings.extend(inspection.findings)
        vault.values.update(inspection.vault.values)

    findings.sort(
        key=lambda item: (
            -_SEVERITY_ORDER[item.severity.value],
            item.id,
            item.location.path,
            item.location.line or 0,
            item.headline,
        )
    )
    failed = any(meets_threshold(item.severity, threshold) for item in findings)
    if not documents and empty_reason is None and stdin is None:
        empty_reason = "No AI context files found."
    report = Report(
        version=__version__,
        targets=targets,
        files=summaries,
        findings=findings,
        diagnostics=diagnostics,
        fail_on=fail_on,
        failed=failed,
        empty_reason=empty_reason,
    )
    return _scrub(report, vault)


def _select(
    paths: list[Path],
    settings: Settings,
    staged: bool,
) -> tuple[list[Path], list[str], str | None, list[Diagnostic]]:
    diagnostics: list[Diagnostic] = []
    if not paths:
        root = Path.cwd()
        found = [path for path in discover(root) if not _ignored(path, settings, root)]
        return found, ["."], None, diagnostics

    missing = [path for path in paths if not path.exists()]
    if missing:
        names = ", ".join(str(path) for path in missing)
        raise ScanError(f"path not found: {names}")

    selected: list[Path] = []
    targets = [str(path) for path in paths]
    for path in paths:
        if path.is_file():
            if staged and not is_context_path(path):
                continue
            if _ignored(path, settings, Path.cwd()):
                continue
            selected.append(path)
            continue
        for found in discover(path):
            if staged and not is_context_path(found):
                continue
            if _ignored(found, settings, path if path.is_dir() else Path.cwd()):
                continue
            selected.append(found)
    empty = "No staged AI context files." if staged and not selected else None
    return selected, targets, empty, diagnostics


def _ignored(path: Path, settings: Settings, root: Path) -> bool:
    if not settings.ignore_globs:
        return False
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = path.as_posix()
    for pattern in settings.ignore_globs:
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(path.name, pattern):
            return True
        if _glob_regex(pattern).match(rel):
            return True
    return False


def _glob_regex(pattern: str) -> re.Pattern[str]:
    return _compile_glob(pattern.replace("\\", "/"))


@lru_cache(maxsize=128)
def _compile_glob(pattern: str) -> re.Pattern[str]:
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern[index : index + 3] == "**/":
            parts.append("(?:.*/)?")
            index += 3
        elif pattern[index : index + 2] == "**":
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            parts.append("[^/]")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.compile("^" + "".join(parts) + "$")


def _line_count(text: str) -> int:
    if text == "":
        return 0
    count = text.count("\n")
    if text.endswith("\n"):
        return count
    return count + 1


def _read_text(path: Path) -> str | None:
    data = path.read_bytes()
    if len(data) > _MAX_BYTES or b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _scrub(report: Report, vault: Vault) -> Report:
    regexes = list(scrub_regexes())
    payload = _scrub_value(report.model_dump(mode="json"), vault, regexes)
    return Report.model_validate(payload)


def _scrub_value(value, vault: Vault, regexes):
    if isinstance(value, str):
        return scrub_patterns(vault.scrub(value), regexes)
    if isinstance(value, list):
        return [_scrub_value(item, vault, regexes) for item in value]
    if isinstance(value, dict):
        return {key: _scrub_value(item, vault, regexes) for key, item in value.items()}
    return value


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()
