"""Scan orchestration. Read files, run checks, scrub secrets, return a report."""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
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
_OID_RE = re.compile(rb"[0-9a-f]{40,64}")
_GIT_PATH_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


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
                text = _read_scan_text(path, staged=staged)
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


def _read_scan_text(path: Path, *, staged: bool) -> str | None:
    """Return the bytes to scan.

    With ``staged``, that is the stage-0 index blob when one exists. A commit
    records the index, and the work tree can change after ``git add``. Falling
    back after the blob is found would let a clean work tree hide a staged secret.
    """
    if staged:
        found, text = _read_staged(path)
        if found:
            return text
    return _read_text(path)


def _read_text(path: Path) -> str | None:
    return _decode_scan_text(path.read_bytes())


def _decode_scan_text(data: bytes) -> str | None:
    if len(data) > _MAX_BYTES or b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _read_staged(path: Path) -> tuple[bool, str | None]:
    """Return ``(True, text)`` when the index has ``path``.

    ``text`` is ``None`` when that blob is binary or over the size limit.
    ``(False, None)`` means there is no stage-0 blob, including outside a
    work tree. Raises ``ScanError`` when Git cannot be asked about a work tree
    it already identified.
    """
    root = _work_tree_root(path)
    if root is None:
        return False, None
    spec = _index_spec(path, root)
    if spec is None:
        return False, None
    listed = _run_git(
        ["--literal-pathspecs", "ls-files", "-z", "--stage", "--full-name", "--", spec],
        cwd=root,
        required=True,
    )
    if listed is None:
        raise ScanError(f"could not read the staged copy of {spec}")
    present, oid = _stage0_blob(listed.stdout, spec)
    if not present:
        return False, None
    if oid is None:
        return True, None
    size = _run_git(["cat-file", "-s", oid], cwd=root, required=True)
    if size is None:
        raise ScanError(f"could not read the staged copy of {spec}")
    try:
        nbytes = int(size.stdout.decode("ascii").strip())
    except ValueError as exc:
        raise ScanError(f"could not read the staged copy of {spec}") from exc
    if nbytes > _MAX_BYTES:
        return True, None
    blob = _run_git(["cat-file", "blob", oid], cwd=root, required=True)
    if blob is None:
        raise ScanError(f"could not read the staged copy of {spec}")
    return True, _decode_scan_text(blob.stdout)


def _work_tree_root(path: Path) -> Path | None:
    """Find the work tree without moving git into the file's directory.

    With ``GIT_DIR`` set and ``GIT_WORK_TREE`` unset, Git treats its cwd as the
    work tree. The pre-commit hook is started at the work tree root, so that
    cwd is the one that names the index paths. Starting in the file's parent
    would look up ``session.md`` instead of ``memory/session.md``.
    """
    root = _toplevel(Path.cwd())
    if root is not None or os.environ.get("GIT_DIR"):
        return root
    parent = path.parent
    if parent == Path(""):
        return None
    if not parent.is_absolute():
        parent = Path.cwd() / parent
    if not parent.exists():
        return None
    return _toplevel(parent)


def _toplevel(start: Path) -> Path | None:
    result = _run_git(["rev-parse", "--show-toplevel"], cwd=start, required=False)
    if result is None:
        return None
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").lower()
        if "not a git repository" in message:
            return None
        raise ScanError(f"could not read the git index: {_git_reason(result.stderr)}")
    lines = result.stdout.splitlines()
    if not lines:
        return None
    return Path(os.fsdecode(lines[0]))


def _index_spec(path: Path, root: Path) -> str | None:
    """Path inside the index for ``path``.

    The last component is not resolved, so a work-tree symlink still names the
    path Git will commit.
    """
    root_path = Path(os.path.normpath(str(root)))
    if path.is_absolute():
        candidate = Path(os.path.normpath(str(path)))
    else:
        candidate = Path(os.path.normpath(str(Path.cwd() / path)))
    try:
        text = candidate.relative_to(root_path).as_posix()
    except ValueError:
        text = _spec_keeping_basename(path, root_path)
    if text is None or text in ("", "."):
        return None
    return text


def _spec_keeping_basename(path: Path, root: Path) -> str | None:
    original = path if path.is_absolute() else Path.cwd() / path
    try:
        parent = original.parent.resolve().relative_to(root.resolve())
    except ValueError:
        return None
    name = original.name
    if name in ("", ".", ".."):
        return None
    text = (parent / name).as_posix()
    if text in ("", "."):
        return None
    return text


def _stage0_blob(data: bytes, spec: str) -> tuple[bool, str | None]:
    """Return whether ``spec`` has a stage-0 entry, and its blob id if it is a file."""
    wanted = spec.encode("utf-8", "surrogateescape")
    present = False
    oid: str | None = None
    for record in data.split(b"\0"):
        if not record:
            continue
        meta, separator, name = record.partition(b"\t")
        if not separator or name != wanted:
            continue
        parts = meta.split(b" ")
        if len(parts) != 3 or parts[2] != b"0":
            continue
        present = True
        mode, object_id = parts[0], parts[1]
        if (mode.startswith(b"100") or mode == b"120000") and _OID_RE.fullmatch(object_id):
            oid = object_id.decode("ascii")
        else:
            oid = None
    return present, oid


def _run_git(args: list[str], *, cwd: Path, required: bool) -> subprocess.CompletedProcess[bytes] | None:
    env = os.environ.copy()
    for key in _GIT_PATH_ENV:
        value = env.get(key)
        if value and not os.path.isabs(value):
            env[key] = os.path.abspath(value)
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["LC_ALL"] = "C"
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except FileNotFoundError as exc:
        if not required and Path(exc.filename or "").name == "git":
            return None
        raise ScanError("could not read the git index") from exc
    except subprocess.SubprocessError as exc:
        raise ScanError("could not read the git index") from exc
    if required and result.returncode != 0:
        raise ScanError(f"could not read the git index: {_git_reason(result.stderr)}")
    return result


def _git_reason(data: bytes) -> str:
    lines = data.decode("utf-8", "replace").strip().splitlines()
    reason = lines[-1].strip() if lines else "git failed"
    return reason[:200]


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
