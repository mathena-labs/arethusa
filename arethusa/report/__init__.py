"""Report renderers."""

from arethusa.report.json_report import render_json
from arethusa.report.markdown import render_markdown
from arethusa.report.pretty import render_pretty
from arethusa.report.sarif import render_sarif

_RENDERERS = {
    "pretty": render_pretty,
    "json": render_json,
    "markdown": render_markdown,
    "md": render_markdown,
    "sarif": render_sarif,
}


def render(report, output_format: str) -> str:
    key = output_format.strip().lower()
    try:
        return _RENDERERS[key](report)
    except KeyError as exc:
        allowed = "pretty, json, markdown, sarif"
        raise ValueError(f"unknown format {output_format!r}; expected one of: {allowed}") from exc


__all__ = ["render", "render_json", "render_markdown", "render_pretty", "render_sarif"]
