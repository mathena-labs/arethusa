"""Redaction helpers. Callers may see a secret while matching; output must not."""

from __future__ import annotations

import hashlib
import re

_PLACEHOLDER_VALUES = {
    "",
    "null",
    "none",
    "undefined",
    "changeme",
    "change-me",
    "change_me",
    "password",
    "secret",
    "token",
    "todo",
    "fixme",
    "xxx",
    "xxxx",
    "xxxxx",
    "your-token",
    "your_token",
    "your-api-key",
    "your_api_key",
    "your-password",
    "your_password",
    "replace-me",
    "replace_me",
    "placeholder",
    "dummy",
    "example",
    "test",
    "redacted",
    "***",
    "insert-token",
    "insert_token",
    "hunter2",
    "password1",
    "passw0rd",
}

SENSITIVE_QUERY_NAMES = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "api-key",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "sig",
    "signature",
    "jwt",
    "private_key",
    "client_secret",
    "bearer",
    "session",
    "sessionid",
    "credential",
    "credentials",
}


class Vault:
    """In-memory set of secret strings that must be stripped from every output."""

    def __init__(self) -> None:
        self.values: set[str] = set()

    def add(self, value: str | None) -> None:
        if not value:
            return
        text = value.strip()
        if len(text) < 6:
            return
        self.values.add(text)

    def scrub(self, text: str) -> str:
        redacted = text
        for secret in sorted(self.values, key=len, reverse=True):
            if secret and secret in redacted:
                redacted = redacted.replace(secret, "***")
        return redacted


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def is_placeholder(value: str) -> bool:
    text = value.strip().strip("'\"")
    if len(text) < 8:
        return True
    lowered = text.lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    if re.fullmatch(r"x{3,}|\*{3,}|\.{3,}", lowered):
        return True
    body = re.sub(
        r"^(?:sk-ant-|sk-proj-|sk-|ghp_|github_pat_|sk_live_|sk_test_|hf_|gsk_|npm_|pypi-|xox[baprs]-)",
        "",
        lowered,
    )
    if re.fullmatch(r"[x*]{8,}", body):
        return True
    if re.fullmatch(r"<[^>]+>|\{[^}]+\}|\{\{[^}]+\}\}", text):
        return True
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", text):
        return True
    if any(
        word in lowered
        for word in (
            "changeme",
            "replace-me",
            "replace_me",
            "your-token",
            "your_token",
            "your-api-key",
            "your_api_key",
            "placeholder",
            "insert-token",
            "redacted",
        )
    ):
        return True
    if lowered.startswith(("example", "fake-token", "dummy", "todo", "changeme")):
        return True
    return False


def sensitive_query(name: str) -> bool:
    normalized = name.strip().lower().replace("-", "_")
    return normalized in {item.replace("-", "_") for item in SENSITIVE_QUERY_NAMES}


def scrub_patterns(text: str, regexes: list[re.Pattern[str]]) -> str:
    redacted = text
    for regex in regexes:
        redacted = regex.sub("***", redacted)
    redacted = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        "***",
        redacted,
    )
    return redacted


def slug(label: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
    return cleaned or "secret"
