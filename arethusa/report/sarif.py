"""SARIF 2.1.0 output for GitHub code scanning."""

from __future__ import annotations

import json

from arethusa import __version__
from arethusa.models import Finding, Report, Severity
from arethusa.rules import load_rules

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: Report) -> str:
    rules = []
    for rule in load_rules():
        level = _LEVEL[rule.severity if isinstance(rule.severity, Severity) else Severity(rule.severity)]
        rules.append(
            {
                "id": rule.id,
                "name": rule.id.replace("-", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.summary},
                "help": {"text": f"{rule.summary} Fix: {rule.fix}"},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "category": rule.category,
                    "severity": rule.severity.value if isinstance(rule.severity, Severity) else str(rule.severity),
                    "tags": ["security", "arethusa", rule.category],
                },
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Arethusa",
                        "version": __version__,
                        "informationUri": "https://github.com/mathena-labs/arethusa",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {"failOn": report.fail_on, "failed": report.failed},
                    }
                ],
                "results": [_result(finding) for finding in report.findings],
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def _result(finding: Finding) -> dict:
    location: dict = {"physicalLocation": {"artifactLocation": {"uri": finding.location.path}}}
    if finding.location.line:
        location["physicalLocation"]["region"] = {"startLine": finding.location.line}
    properties: dict = {"severity": finding.severity.value}
    if finding.kind:
        properties["kind"] = finding.kind
    if finding.fingerprint:
        properties["secretFingerprint"] = finding.fingerprint
    partial = finding.fingerprint or finding.headline
    return {
        "ruleId": finding.id,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.message},
        "locations": [location],
        "partialFingerprints": {"arethusa/v1": f"{finding.id}:{finding.location.path}:{partial}"},
        "properties": properties,
    }
