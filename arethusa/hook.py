"""Install a small pre-commit hook that scans staged AI context files."""

from __future__ import annotations

from pathlib import Path

START = "# >>> arethusa >>>"
END = "# <<< arethusa <<<"

BLOCK = """\
# >>> arethusa >>>
# Arethusa: stop keys and customer data before they reach the prompt.
if ! command -v arethusa >/dev/null 2>&1; then
  echo "arethusa: not on PATH. Install it, or use the pre-commit framework hook." >&2
  exit 1
fi
files=$(git diff --cached --name-only --diff-filter=ACM)
if [ -n "$files" ]; then
  oldifs=$IFS
  IFS='
'
  set --
  for file in $files; do
    set -- "$@" "$file"
  done
  IFS=$oldifs
  arethusa scan --no-write --staged "$@"
fi
# <<< arethusa <<<
"""


class HookError(Exception):
    """The hook could not be installed."""


def install_hook(root: Path | None = None) -> Path:
    hook = _hook_path(root)
    hook.parent.mkdir(parents=True, exist_ok=True)
    existing = hook.read_text(encoding="utf-8") if hook.exists() else "#!/bin/sh\n"
    if not existing.startswith("#!"):
        existing = "#!/bin/sh\n" + existing
    updated = _replace_block(existing, BLOCK.strip() + "\n")
    hook.write_text(updated, encoding="utf-8")
    hook.chmod(hook.stat().st_mode | 0o111)
    return hook


def uninstall_hook(root: Path | None = None) -> Path:
    hook = _hook_path(root)
    if not hook.exists():
        return hook
    existing = hook.read_text(encoding="utf-8")
    updated = _replace_block(existing, "")
    hook.write_text(updated.rstrip() + "\n", encoding="utf-8")
    return hook


def _hook_path(root: Path | None) -> Path:
    start = (root or Path.cwd()).resolve()
    for directory in (start, *start.parents):
        git = directory / ".git"
        if git.is_dir():
            return git / "hooks" / "pre-commit"
    raise HookError("not a git repository (no .git directory found)")


def _replace_block(existing: str, block: str) -> str:
    start = existing.find(START)
    end = existing.find(END)
    if start != -1 and end != -1 and end >= start:
        after = end + len(END)
        if after < len(existing) and existing[after] == "\n":
            after += 1
        existing = existing[:start] + existing[after:]
    existing = existing.rstrip() + "\n"
    if not block:
        return existing
    if not existing.endswith("\n\n"):
        existing += "\n"
    return existing + block
