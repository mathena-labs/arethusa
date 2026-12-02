"""Markdown report for pull requests and email."""

from __future__ import annotations

from arethusa.models import Report

_ORDER = ("critical", "high", "medium", "low", "info")


def render_markdown(report: Report) -> str:
    counts = report.counts()
    nonzero = [f"{counts[name]} {name}" for name in _ORDER if counts[name]]
    summary = ", ".join(nonzero) if nonzero else "none"
    targets = ", ".join(report.targets) if report.targets else "."
    file_names = ", ".join(item.path for item in report.files) if report.files else "none"
    lines = [
        "# Arethusa report",
        "",
        f"Target: {targets}",
        f"Files: {file_names}",
        f"Findings: {summary}",
        "",
        (
            "Arethusa is a defensive, local scan of AI context. It does not upload prompt text. "
            "Secret values are redacted; a finding reports the type, location, and fingerprint only."
        ),
        "",
    ]
    if report.empty_reason and not report.findings:
        lines.append(report.empty_reason)
        lines.append("")
    elif not report.findings:
        lines.append("No findings.")
        lines.append("")
    for finding in report.findings:
        severity = finding.severity.value.upper()
        lines.append(f"## {severity}  {finding.id}  {finding.title}")
        lines.append("")
        lines.append(finding.message)
        lines.append("")
        if finding.evidence:
            lines.append(f"Evidence: {' '.join(finding.evidence)}")
            lines.append("")
        lines.append(f"Fix: {finding.fix}")
        lines.append("")
        location = f"`{finding.location.path}`"
        if finding.location.line:
            location += f" line {finding.location.line}"
        lines.append(f"Location: {location}")
        lines.append("")
    if report.diagnostics:
        lines.append("## Diagnostics")
        lines.append("")
        for item in report.diagnostics:
            lines.append(f"- `{item.path}`: {item.message}")
        lines.append("")
    gate = "fail" if report.failed else "pass"
    lines.append(f"Gate: {gate} (--fail-on {report.fail_on})")
    lines.append("")
    return "\n".join(lines)
