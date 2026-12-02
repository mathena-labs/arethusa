"""Shared data types. Reports never carry raw secret values."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def parse_severity(value: str) -> Severity | None:
    """Return a threshold, or None when the gate is disabled (`none`)."""
    text = value.strip().lower()
    if text in {"none", "off", "never"}:
        return None
    try:
        return Severity(text)
    except ValueError as exc:
        allowed = ", ".join([item.value for item in Severity] + ["none"])
        raise ValueError(f"unknown severity {value!r}; expected one of: {allowed}") from exc


def meets_threshold(severity: Severity, threshold: Severity | None) -> bool:
    if threshold is None:
        return False
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


class Location(BaseModel):
    path: str
    line: int | None = None


class Finding(BaseModel):
    id: str
    title: str
    headline: str
    severity: Severity
    category: str
    message: str
    evidence: list[str] = Field(default_factory=list)
    fix: str
    location: Location
    kind: str | None = None
    fingerprint: str | None = None


class FileSummary(BaseModel):
    path: str
    kind: str
    lines: int = 0


class Diagnostic(BaseModel):
    path: str
    message: str


class Report(BaseModel):
    version: str
    targets: list[str] = Field(default_factory=list)
    files: list[FileSummary] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    diagnostics: list[Diagnostic] = Field(default_factory=list)
    fail_on: str = "high"
    failed: bool = False
    empty_reason: str | None = None

    def counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts
