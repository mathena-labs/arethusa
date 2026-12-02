"""Machine-readable JSON report."""

from __future__ import annotations

import json

from arethusa.models import Report


def render_json(report: Report) -> str:
    payload = report.model_dump(mode="json")
    payload["summary"] = report.counts()
    payload["summary"]["total"] = len(report.findings)
    payload["summary"]["files"] = len(report.files)
    return json.dumps(payload, indent=2) + "\n"
