"""Load the YAML rule pack."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from arethusa.models import Severity

_RULE_FILES = ("secrets.yml", "pii.yml", "context.yml")


class Rule(BaseModel):
    """One check. Extra keys are the detect-kind parameters from YAML."""

    model_config = ConfigDict(extra="allow")

    id: str
    title: str
    severity: Severity
    category: str
    detect: str
    summary: str
    fix: str

    def param(self, key: str, default: object = None) -> object:
        extra = self.model_extra or {}
        if key in extra:
            return extra[key]
        return default


def rules_dir() -> Path:
    """Prefer rules bundled inside the package, then the repo checkout."""
    here = Path(__file__).resolve().parent
    candidates = [here / "rules", here.parent / "rules"]
    for candidate in candidates:
        if (candidate / "secrets.yml").is_file():
            return candidate
    searched = ", ".join(str(path) for path in candidates)
    raise FileNotFoundError(f"Arethusa rules not found. Looked in: {searched}")


def _load_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a mapping")
    return data


@lru_cache(maxsize=1)
def load_rules() -> tuple[Rule, ...]:
    directory = rules_dir()
    rules: list[Rule] = []
    for name in _RULE_FILES:
        document = _load_yaml(directory / name)
        for raw in document.get("rules", []):
            rules.append(Rule.model_validate(raw))
    ids = [rule.id for rule in rules]
    duplicates = {rule_id for rule_id in ids if ids.count(rule_id) > 1}
    if duplicates:
        raise ValueError(f"duplicate rule ids: {', '.join(sorted(duplicates))}")
    return tuple(rules)


def rule_by_id(rule_id: str) -> Rule | None:
    wanted = rule_id.strip().upper()
    for rule in load_rules():
        if rule.id.upper() == wanted:
            return rule
    return None


@lru_cache(maxsize=1)
def scrub_regexes() -> tuple[re.Pattern[str], ...]:
    """Patterns used only as a backstop so a missed value cannot reach output."""
    compiled: list[re.Pattern[str]] = []
    for rule in load_rules():
        if rule.detect == "token_shapes":
            shapes = rule.param("shapes", [])
            if isinstance(shapes, list):
                for shape in shapes:
                    if isinstance(shape, dict) and "regex" in shape:
                        compiled.append(re.compile(str(shape["regex"])))
        elif rule.detect == "private_key":
            compiled.append(re.compile(str(rule.param("regex"))))
        elif rule.detect == "connection_string":
            compiled.append(re.compile(str(rule.param("regex"))))
    return tuple(compiled)
