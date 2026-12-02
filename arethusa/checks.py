"""Match rule patterns against text. Findings leave with a fingerprint, not a value."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import parse_qsl, urlsplit

from arethusa.config import Settings
from arethusa.discover import persists_in_memory
from arethusa.models import Finding, Location
from arethusa.redact import Vault, fingerprint, is_placeholder, sensitive_query, slug
from arethusa.rules import Rule

_ASSIGN_RE = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*[:=][ \t]*"
    r"(?:'([^'\n]+)'|\"([^\"\n]+)\"|([^\s#]+))"
)
_BEARER_RE = re.compile(
    r"(?i)(?:authorization[ \t]*[:=][ \t]*)?bearer[ \t]+([A-Za-z0-9\-._~+/]{16,}={0,2})"
)
_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+")

_SPECIFICITY = {
    "private_key": 50,
    "token_shapes": 40,
    "connection_string": 36,
    "url_or_header": 30,
    "pii_card": 28,
    "pii_ssn": 28,
    "assignment": 20,
    "pii_phone": 10,
    "pii_email": 10,
}


@dataclass(frozen=True)
class RawHit:
    rule_id: str
    label: str
    prefix: str
    secret: str
    redact_start: int
    redact_end: int
    specificity: int
    detail: str = ""
    extras: tuple[str, ...] = ()


@dataclass
class Inspection:
    findings: list[Finding]
    hits: list[RawHit]
    vault: Vault


def inspect_text(
    text: str,
    *,
    path: str,
    kind: str,
    rules: tuple[Rule, ...],
    settings: Settings,
) -> Inspection:
    """Find secrets in one document and build redacted findings."""
    ignored = set(settings.ignore_values)
    assignments = [hit for hit in _assignments(text, _rule(rules, "assignment")) if hit.secret not in ignored]
    hits: list[RawHit] = list(assignments)
    for rule in rules:
        if rule.detect in {"assignment", "dotenv_dump"}:
            continue
        found = _dispatch(text, rule, settings)
        hits.extend(hit for hit in found if hit.secret not in ignored)
    chosen = _resolve_overlaps(hits)
    findings = [_to_finding(hit, text, path, kind, _by_id(rules, hit.rule_id)) for hit in chosen]
    dotenv = _rule(rules, "dotenv_dump")
    if dotenv is not None and len(assignments) >= int(dotenv.param("min_assignments", 3) or 3):
        findings.append(_dotenv_finding(dotenv, path, kind, len(assignments)))
    vault = Vault()
    for hit in chosen:
        vault.add(hit.secret)
        for extra in hit.extras:
            vault.add(extra)
    return Inspection(findings=findings, hits=chosen, vault=vault)


def redact_text(
    text: str,
    *,
    path: str,
    kind: str,
    rules: tuple[Rule, ...],
    settings: Settings,
) -> tuple[str, Inspection]:
    inspection = inspect_text(text, path=path, kind=kind, rules=rules, settings=settings)
    return apply_redaction(text, inspection.hits, inspection.vault), inspection


def apply_redaction(text: str, hits: list[RawHit], vault: Vault) -> str:
    pieces: list[str] = []
    cursor = 0
    for hit in sorted(hits, key=lambda item: item.redact_start):
        if hit.redact_start < cursor:
            continue
        pieces.append(text[cursor : hit.redact_start])
        pieces.append(f"[REDACTED:{slug(hit.label)}]")
        cursor = hit.redact_end
    pieces.append(text[cursor:])
    return vault.scrub("".join(pieces))


def _dispatch(text: str, rule: Rule, settings: Settings) -> list[RawHit]:
    detect = rule.detect
    if detect == "token_shapes":
        return _tokens(text, rule)
    if detect == "private_key":
        return _private_keys(text, rule)
    if detect == "url_or_header":
        return _urls_and_headers(text, rule)
    if detect == "connection_string":
        return _connections(text, rule)
    if detect == "pii_email":
        return _emails(text, rule, settings)
    if detect == "pii_phone":
        return _phones(text, rule)
    if detect == "pii_ssn":
        return _simple_pattern(text, rule, label="Social Security number")
    if detect == "pii_card":
        return _cards(text, rule)
    return []


def _tokens(text: str, rule: Rule) -> list[RawHit]:
    hits: list[RawHit] = []
    shapes = rule.param("shapes", [])
    if not isinstance(shapes, list):
        return hits
    for shape in shapes:
        if not isinstance(shape, dict) or "regex" not in shape:
            continue
        label = str(shape.get("name") or "known token")
        prefix = str(shape.get("prefix") or "")
        for match in _compile(str(shape["regex"])).finditer(text):
            secret = match.group(0)
            if is_placeholder(secret):
                continue
            hits.append(
                _hit(
                    rule,
                    label=label,
                    prefix=prefix,
                    secret=secret,
                    start=match.start(),
                    end=match.end(),
                )
            )
    return hits


def _private_keys(text: str, rule: Rule) -> list[RawHit]:
    hits: list[RawHit] = []
    for match in _compile(str(rule.param("regex"))).finditer(text):
        secret = match.group(0)
        hits.append(
            _hit(
                rule,
                label="private key",
                prefix="",
                secret=secret,
                start=match.start(),
                end=match.end(),
                detail="PEM private key block.",
            )
        )
    return hits


def _assignments(text: str, rule: Rule | None) -> list[RawHit]:
    if rule is None:
        return []
    name_re = _compile(str(rule.param("name_regex")))
    hits: list[RawHit] = []
    for match in _ASSIGN_RE.finditer(text):
        name = match.group(1)
        if name_re.search(name) is None:
            continue
        value, start, end = _assignment_value(match)
        if value is None or start is None or end is None:
            continue
        if is_placeholder(value) or _looks_like_reference(value):
            continue
        hits.append(
            _hit(
                rule,
                label="secret assignment",
                prefix="",
                secret=value,
                start=start,
                end=end,
                detail=f"Variable {name}.",
            )
        )
    return hits


def _assignment_value(match: re.Match[str]) -> tuple[str | None, int | None, int | None]:
    for index in (2, 3, 4):
        value = match.group(index)
        if value:
            return value, match.start(index), match.end(index)
    return None, None, None


def _urls_and_headers(text: str, rule: Rule) -> list[RawHit]:
    hits = _bearer(text, rule)
    for match in _URL_RE.finditer(text):
        raw = match.group(0).rstrip(".,;")
        base = match.start()
        try:
            parts = urlsplit(raw)
        except ValueError:
            continue
        if parts.password and not is_placeholder(parts.password):
            located = _locate(raw, f"{parts.username or ''}:{parts.password}@")
            if located is not None:
                user_len = len(parts.username or "")
                start = base + located + user_len + 1
                hits.append(
                    _hit(
                        rule,
                        label="URL credential",
                        prefix="",
                        secret=parts.password,
                        start=start,
                        end=start + len(parts.password),
                        detail="Credential in URL userinfo.",
                    )
                )
        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            if not value or is_placeholder(value):
                continue
            if not sensitive_query(key):
                continue
            located = _locate(raw, f"{key}={value}")
            if located is None:
                continue
            start = base + located + len(key) + 1
            hits.append(
                _hit(
                    rule,
                    label="URL credential",
                    prefix="",
                    secret=value,
                    start=start,
                    end=start + len(value),
                    detail=f"Credential in query parameter {key}.",
                )
            )
    return hits


def _bearer(text: str, rule: Rule) -> list[RawHit]:
    hits: list[RawHit] = []
    for match in _BEARER_RE.finditer(text):
        secret = match.group(1)
        if is_placeholder(secret):
            continue
        hits.append(
            _hit(
                rule,
                label="authorization bearer",
                prefix="",
                secret=secret,
                start=match.start(1),
                end=match.end(1),
                detail="Authorization bearer value.",
            )
        )
    return hits


def _connections(text: str, rule: Rule) -> list[RawHit]:
    hits: list[RawHit] = []
    for match in _compile(str(rule.param("regex"))).finditer(text):
        password = match.group("password")
        if is_placeholder(password):
            continue
        scheme = match.group("scheme")
        hits.append(
            _hit(
                rule,
                label="database connection password",
                prefix="",
                secret=password,
                start=match.start("password"),
                end=match.end("password"),
                detail=f"Scheme {scheme}.",
            )
        )
    return hits


def _emails(text: str, rule: Rule, settings: Settings) -> list[RawHit]:
    hits: list[RawHit] = []
    for match in _compile(str(rule.param("regex"))).finditer(text):
        domain = match.group(2)
        if _email_allowed(domain, settings.allow_email_domains):
            continue
        secret = match.group(0)
        hits.append(
            _hit(
                rule,
                label="email address",
                prefix="",
                secret=secret,
                start=match.start(),
                end=match.end(),
            )
        )
    return hits


def _phones(text: str, rule: Rule) -> list[RawHit]:
    hits: list[RawHit] = []
    for match in _compile(str(rule.param("regex"))).finditer(text):
        secret = match.group(0)
        digits = re.sub(r"\D", "", secret)
        if len(digits) == 11 and digits.startswith("1"):
            digits = digits[1:]
        if len(digits) != 10 or len(set(digits)) == 1:
            continue
        hits.append(
            _hit(
                rule,
                label="phone number",
                prefix="",
                secret=secret,
                start=match.start(),
                end=match.end(),
            )
        )
    return hits


def _simple_pattern(text: str, rule: Rule, *, label: str) -> list[RawHit]:
    hits: list[RawHit] = []
    for match in _compile(str(rule.param("regex"))).finditer(text):
        secret = match.group(0)
        hits.append(_hit(rule, label=label, prefix="", secret=secret, start=match.start(), end=match.end()))
    return hits


def _cards(text: str, rule: Rule) -> list[RawHit]:
    hits: list[RawHit] = []
    for match in _compile(str(rule.param("regex"))).finditer(text):
        secret = match.group(0)
        digits = re.sub(r"\D", "", secret)
        if not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or not luhn_ok(digits):
            continue
        extras = (digits,) if digits != secret else ()
        hits.append(
            _hit(
                rule,
                label="payment card number",
                prefix="",
                secret=secret,
                start=match.start(),
                end=match.end(),
                extras=extras,
            )
        )
    return hits


def luhn_ok(number: str) -> bool:
    total = 0
    for index, character in enumerate(reversed(number)):
        digit = int(character)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _hit(
    rule: Rule,
    *,
    label: str,
    prefix: str,
    secret: str,
    start: int,
    end: int,
    detail: str = "",
    extras: tuple[str, ...] = (),
) -> RawHit:
    return RawHit(
        rule_id=rule.id,
        label=label,
        prefix=prefix,
        secret=secret,
        redact_start=start,
        redact_end=end,
        specificity=_SPECIFICITY.get(rule.detect, 10),
        detail=detail,
        extras=extras,
    )


def _resolve_overlaps(hits: list[RawHit]) -> list[RawHit]:
    ordered = sorted(hits, key=lambda hit: (-hit.specificity, hit.redact_start, -(hit.redact_end - hit.redact_start)))
    chosen: list[RawHit] = []
    for hit in ordered:
        if any(_overlaps(hit, other) for other in chosen):
            continue
        chosen.append(hit)
    chosen.sort(key=lambda hit: (hit.redact_start, hit.rule_id))
    return chosen


def _overlaps(left: RawHit, right: RawHit) -> bool:
    return not (left.redact_end <= right.redact_start or left.redact_start >= right.redact_end)


def _to_finding(hit: RawHit, text: str, path: str, kind: str, rule: Rule) -> Finding:
    line = _line_of(text, hit.redact_start)
    fp = fingerprint(hit.secret)
    length = len(hit.secret.strip())
    headline = f"{hit.label} in {path} (redacted)"
    evidence_bits = [f"{hit.label} at line {line}."]
    if hit.detail:
        evidence_bits.append(hit.detail)
    if hit.prefix:
        evidence_bits.append(f"Prefix {hit.prefix}, length {length}, fingerprint {fp}.")
    else:
        evidence_bits.append(f"Length {length}, fingerprint {fp}.")
    evidence_bits.append("The value is redacted.")
    message = rule.summary
    if persists_in_memory(kind):
        message += " This file is agent memory or a transcript, so the value can be replayed into a later prompt."
    return Finding(
        id=rule.id,
        title=rule.title,
        headline=headline,
        severity=rule.severity,
        category=rule.category,
        message=message,
        evidence=[" ".join(evidence_bits)],
        fix=rule.fix,
        location=Location(path=path, line=line),
        kind=kind,
        fingerprint=fp,
    )


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _dotenv_finding(rule: Rule, path: str, kind: str, count: int) -> Finding:
    message = rule.summary
    if persists_in_memory(kind):
        message += " This file is agent memory or a transcript, so the value can be replayed into a later prompt."
    return Finding(
        id=rule.id,
        title=rule.title,
        headline=f"pasted environment block in {path}",
        severity=rule.severity,
        category=rule.category,
        message=message,
        evidence=[f"{count} secret assignments in one file. Values are redacted."],
        fix=rule.fix,
        location=Location(path=path, line=None),
        kind=kind,
    )


def _rule(rules: tuple[Rule, ...], detect: str) -> Rule | None:
    for rule in rules:
        if rule.detect == detect:
            return rule
    return None


def _by_id(rules: tuple[Rule, ...], rule_id: str) -> Rule:
    for rule in rules:
        if rule.id == rule_id:
            return rule
    raise KeyError(rule_id)


def _email_allowed(domain: str, allowed: list[str]) -> bool:
    host = domain.lower().rstrip(".")
    for item in allowed:
        needle = item.lower().lstrip("@")
        if host == needle or host.endswith("." + needle):
            return True
    return False


def _looks_like_reference(value: str) -> bool:
    text = value.strip()
    return bool(re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", text))


def _locate(haystack: str, needle: str) -> int | None:
    index = haystack.find(needle)
    if index < 0:
        return None
    return index


@lru_cache(maxsize=256)
def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)
