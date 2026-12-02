"""Terminal report. Plain text so it stays readable in logs and in CI."""

from __future__ import annotations

from arethusa.models import Report


def render_pretty(report: Report) -> str:
    lines = [
        (
            f"Arethusa {report.version}    {_plural(len(report.files), 'file')}    "
            f"{_plural(len(report.findings), 'finding')}"
        ),
        "Defensive use only. Local scan; nothing is uploaded, secrets redacted.",
        "",
    ]
    if report.empty_reason and not report.findings:
        lines.append(report.empty_reason)
    elif not report.findings:
        lines.append("No findings.")
    for finding in report.findings:
        severity = finding.severity.value.upper()
        lines.append(f"{severity:<8}  {finding.id}  {finding.headline}")
        detail = finding.evidence[0] if finding.evidence else finding.message
        for wrapped in _wrap(detail, 88):
            lines.append(f"           {wrapped}")
    if report.diagnostics:
        lines.append("")
        for item in report.diagnostics:
            lines.append(f"WARN      {item.path}: {item.message}")
    lines.append("")
    code = 2 if report.failed else 0
    lines.append(f"exit {code}  (--fail-on {report.fail_on})")
    return "\n".join(lines) + "\n"


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    if not words:
        return [text]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        trial = f"{current} {word}"
        if len(trial) > width:
            lines.append(current)
            current = word
        else:
            current = trial
    lines.append(current)
    return lines


def _plural(count: int, word: str) -> str:
    suffix = "" if count == 1 else "s"
    return f"{count} {word}{suffix}"
