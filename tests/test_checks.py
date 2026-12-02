"""Detector tests. Values come from tests/fixtures/secrets.json."""

from __future__ import annotations

from pathlib import Path

from arethusa.checks import inspect_text, luhn_ok, redact_text
from arethusa.config import Settings
from arethusa.rules import load_rules

RULES = load_rules()


def _ids(text: str, settings: Settings | None = None) -> set[str]:
    inspection = inspect_text(text, path="fixture.txt", kind="prompt", rules=RULES, settings=settings or Settings())
    return {finding.id for finding in inspection.findings}


def test_placeholders_are_ignored() -> None:
    text = "\n".join(
        [
            "OPENAI_API_KEY=${OPENAI_API_KEY}",
            "API_TOKEN=your-api-key",
            "PASSWORD=changeme",
            "Contact user@example.com",
            "sk-xxxxxxxxxxxxxxxxxxxx",
        ]
    )
    assert _ids(text) == set()


def test_known_token_is_not_also_an_assignment(secrets: dict[str, str]) -> None:
    text = f"OPENAI_API_KEY={secrets['openai']}\n"
    inspection = inspect_text(text, path="AGENTS.md", kind="agents", rules=RULES, settings=Settings())
    assert [finding.id for finding in inspection.findings] == ["ARETHUSA-SECRET-003"]
    assert secrets["openai"] not in inspection.findings[0].evidence[0]
    assert inspection.findings[0].fingerprint


def test_custom_password_assignment(secrets: dict[str, str]) -> None:
    text = f"DB_PASSWORD={secrets['db_password']}\n"
    assert _ids(text) == {"ARETHUSA-SECRET-001"}


def test_non_luhn_card_is_ignored() -> None:
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")
    assert _ids("Card 4111 1111 1111 1112\n") == set()


def test_allowed_email_domain(secrets: dict[str, str]) -> None:
    settings = Settings(allow_email_domains=["example.com", "northwind.invalid"])
    assert "ARETHUSA-PII-001" not in _ids(f"Email {secrets['email']}\n", settings)


def test_ignore_value(secrets: dict[str, str]) -> None:
    settings = Settings(ignore_values=[secrets["github"]])
    assert "ARETHUSA-SECRET-003" not in _ids(f"token {secrets['github']}\n", settings)


def test_redact_replaces_secret(secrets: dict[str, str]) -> None:
    text = f"leak {secrets['github']} end\n"
    redacted, inspection = redact_text(text, path="<stdin>", kind="stdin", rules=RULES, settings=Settings())
    assert secrets["github"] not in redacted
    assert "[REDACTED:github-personal-access-token]" in redacted
    assert inspection.findings[0].location.line == 1


def test_memory_note(secrets: dict[str, str]) -> None:
    inspection = inspect_text(
        secrets["aws"],
        path="memory/session.md",
        kind="memory",
        rules=RULES,
        settings=Settings(),
    )
    assert "replayed" in inspection.findings[0].message
    assert secrets["aws"] not in inspection.findings[0].message


def test_private_key_is_critical(secrets: dict[str, str]) -> None:
    inspection = inspect_text(secrets["pem"], path="memory/session.md", kind="memory", rules=RULES, settings=Settings())
    finding = inspection.findings[0]
    assert finding.id == "ARETHUSA-SECRET-004"
    assert finding.severity.value == "critical"
    assert "FAKEFAKE" not in finding.evidence[0]
    assert "BEGIN PRIVATE KEY" not in finding.evidence[0]


def test_every_rule_file_loads() -> None:
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids))
    assert ids[0] == "ARETHUSA-SECRET-001"
    assert all(rule.fix for rule in RULES)
    assert (Path(__file__).resolve().parents[1] / "rules" / "secrets.yml").is_file()
