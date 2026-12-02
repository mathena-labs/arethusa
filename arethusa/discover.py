"""Find AI context files. Discovery does not read file contents."""

from __future__ import annotations

import os
from pathlib import Path

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "dist",
    "build",
    "site-packages",
    ".eggs",
}

_BASENAMES = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "agents.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    "copilot-instructions.md",
}

_CONTEXT_DIRS = {
    "prompts",
    "prompt_templates",
    ".prompts",
    "memory",
    "memories",
    "agent-memory",
    "agent-transcripts",
    "transcripts",
}

_TEXT_SUFFIXES = {
    "",
    ".md",
    ".mdc",
    ".txt",
    ".text",
    ".rst",
    ".yml",
    ".yaml",
    ".json",
    ".jsonl",
    ".prompt",
    ".xml",
    ".html",
    ".toml",
    ".env",
    ".rules",
    ".markdown",
    ".cursorrules",
}

_MEMORY_KINDS = {"memory", "transcript"}


def is_text_name(name: str) -> bool:
    suffix = Path(name).suffix.lower()
    if name.lower() in _BASENAMES:
        return True
    return suffix in _TEXT_SUFFIXES


def is_context_path(path: Path, *, cwd: Path | None = None) -> bool:
    """True when this path is the kind of file Arethusa scans by default."""
    rel = _relative(path, cwd)
    return _match_relative(rel)


def classify(path: Path, *, cwd: Path | None = None) -> str:
    rel = _relative(path, cwd).lower()
    name = rel.rsplit("/", 1)[-1]
    if name == ".cursorrules":
        return "cursorrules"
    if name == "agents.md":
        return "agents"
    if name in {"claude.md", "claude.local.md"}:
        return "claude"
    if name == "gemini.md":
        return "gemini"
    if name in {".windsurfrules", ".clinerules"}:
        return "rules"
    parts = rel.split("/")
    if "agent-transcripts" in parts or "transcripts" in parts:
        return "transcript"
    if any(part in {"memory", "memories", "agent-memory"} for part in parts):
        return "memory"
    if ".cursor" in parts:
        return "cursor"
    if ".claude" in parts:
        return "claude-dir"
    if "prompt" in name or any(part in {"prompts", "prompt_templates", ".prompts"} for part in parts):
        return "prompt"
    if name == "copilot-instructions.md" or ".github" in parts:
        return "instructions"
    return "context"


def persists_in_memory(kind: str) -> bool:
    return kind in _MEMORY_KINDS


def discover(root: Path) -> list[Path]:
    """Return context files under a directory, or the file itself."""
    if root.is_file():
        return [root]
    found: list[Path] = []
    root_name = root.name.lower()
    scan_all_text = root_name in _CONTEXT_DIRS or root_name in {".cursor", ".claude"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in _SKIP_DIRS and name != ".git")
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if scan_all_text and is_text_name(name):
                found.append(path)
                continue
            if is_context_path(path, cwd=root):
                found.append(path)
    return found


def _relative(path: Path, cwd: Path | None) -> str:
    base = (cwd or Path.cwd()).resolve()
    try:
        return path.resolve().relative_to(base).as_posix()
    except ValueError:
        return path.as_posix().lstrip("./")


def _match_relative(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    lower_name = name.lower()
    if lower_name in _BASENAMES or name in {".cursorrules", ".windsurfrules", ".clinerules"}:
        return True
    lower = rel.lower()
    if lower.endswith(".prompt") or lower.endswith(".prompt.md") or lower.endswith(".prompt.txt"):
        return True
    parts = lower.split("/")
    if any(part in _CONTEXT_DIRS for part in parts[:-1]):
        return is_text_name(name)
    if any(part in {".cursor", ".claude"} for part in parts[:-1]):
        return is_text_name(name)
    if ".github" in parts and "instructions" in parts:
        return is_text_name(name)
    return False
