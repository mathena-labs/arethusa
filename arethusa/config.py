"""Project settings from `.arethusa.yml`."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

DEFAULT_EMAIL_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "example.edu",
    "localhost",
)

_CONFIG_NAMES = (".arethusa.yml", ".arethusa.yaml", "arethusa.yml")


class Settings(BaseModel):
    fail_on: str = "high"
    ignore_globs: list[str] = Field(default_factory=list)
    allow_email_domains: list[str] = Field(default_factory=lambda: list(DEFAULT_EMAIL_DOMAINS))
    ignore_values: list[str] = Field(default_factory=list)
    config_path: str | None = None


def find_config(start: Path | None = None) -> Path | None:
    current = (start or Path.cwd()).resolve()
    if current.is_file():
        current = current.parent
    for directory in (current, *current.parents):
        for name in _CONFIG_NAMES:
            candidate = directory / name
            if candidate.is_file():
                return candidate
        if (directory / ".git").exists():
            break
    return None


def load_settings(path: Path | None = None, *, fail_on: str | None = None) -> Settings:
    config_path = path if path is not None else find_config()
    data: dict = {}
    display: str | None = None
    if config_path is not None:
        if not config_path.is_file():
            raise ValueError(f"config not found: {config_path}")
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{config_path} must be a mapping")
        data = loaded
        display = str(config_path)
    domains = list(DEFAULT_EMAIL_DOMAINS)
    extra = data.get("allow_email_domains") or []
    if not isinstance(extra, list):
        raise ValueError("allow_email_domains must be a list")
    for item in extra:
        text = str(item).strip().lower().lstrip("@")
        if text and text not in domains:
            domains.append(text)
    ignore_globs = _string_list(data.get("ignore_globs"), "ignore_globs")
    ignore_values = _string_list(data.get("ignore_values"), "ignore_values")
    configured_fail = str(data.get("fail_on") or "high")
    settings = Settings(
        fail_on=fail_on or configured_fail,
        ignore_globs=ignore_globs,
        allow_email_domains=domains,
        ignore_values=ignore_values,
        config_path=display,
    )
    return settings


def _string_list(value: object, key: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{key} must be a list")
    return [str(item) for item in value]
