"""Command-line interface.

Defensive use only. Arethusa reads local context files and, if you start the
proxy, rewrites request bodies on loopback. It does not upload prompt text.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from arethusa import __version__
from arethusa.checks import redact_text
from arethusa.config import load_settings
from arethusa.hook import HookError, install_hook, uninstall_hook
from arethusa.models import meets_threshold, parse_severity
from arethusa.proxy import ProxyError, parse_listen, parse_upstream, serve
from arethusa.redact import scrub_patterns
from arethusa.report import render, render_markdown, render_sarif
from arethusa.rules import load_rules, rule_by_id, scrub_regexes
from arethusa.scan import ScanError, scan_paths

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help=(
        "Stop keys and customer data before they reach the prompt.\n\n"
        "Defensive use only. Arethusa scans AI context files locally. "
        "It does not upload prompt text. The proxy is opt-in and binds to loopback."
    ),
)
rules_app = typer.Typer(help="Inspect the built-in check pack.", no_args_is_help=True)
hook_app = typer.Typer(help="Install or remove the git pre-commit hook.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(hook_app, name="hook")


def _emit(rendered: str, output_format: str) -> None:
    """Color severity labels on a terminal. Pipes and files stay plain text."""
    if output_format != "pretty" or not sys.stdout.isatty():
        typer.echo(rendered, nl=False)
        return
    console = Console()
    styles = {
        "CRITICAL": "bold red",
        "HIGH": "bold yellow",
        "MEDIUM": "cyan",
        "LOW": "dim",
        "INFO": "dim",
        "WARN": "bold yellow",
    }
    lines = rendered.splitlines()
    for index, line in enumerate(lines):
        style = None
        for prefix, candidate in styles.items():
            if line.startswith(prefix):
                style = candidate
                break
        console.print(
            line,
            style=style,
            highlight=False,
            markup=False,
            end="\n" if index < len(lines) - 1 or rendered.endswith("\n") else "",
        )


def _version(value: bool) -> None:
    if value:
        typer.echo(f"arethusa {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", callback=_version, is_eager=True, help="Show the version and exit."),
    ] = False,
) -> None:
    """Arethusa scans AI context locally."""


@app.command()
def scan(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(help="Files or directories. Defaults to the current directory."),
    ] = None,
    stdin: Annotated[bool, typer.Option("--stdin", help="Scan text from stdin instead of files.")] = False,
    staged: Annotated[
        bool,
        typer.Option(
            "--staged",
            help="Scan the staged index blob of AI context files, which is what git commit records.",
        ),
    ] = False,
    settings_path: Annotated[
        Path | None,
        typer.Option("--config", help="Settings file. Defaults to .arethusa.yml if one is found."),
    ] = None,
    output_format: Annotated[str, typer.Option("--format", "-f", help="pretty, json, markdown, or sarif.")] = "pretty",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write the selected format to this file as well as stdout."),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option("--fail-on", help="Exit 2 at this severity or above. Default: high, or the settings file."),
    ] = None,
    no_write: Annotated[
        bool,
        typer.Option("--no-write", help="Do not write arethusa-report.md and arethusa.sarif."),
    ] = False,
    sarif: Annotated[
        Path | None,
        typer.Option("--sarif", help="Also write a SARIF report to this path."),
    ] = None,
    markdown: Annotated[
        Path | None,
        typer.Option("--markdown", help="Also write a Markdown report to this path."),
    ] = None,
    ignore: Annotated[
        list[str] | None,
        typer.Option("--ignore", help="Glob to skip during discovery. Repeatable."),
    ] = None,
) -> None:
    """Scan AI context files for secrets and personal data."""
    try:
        settings = load_settings(settings_path, fail_on=fail_on)
        if ignore:
            settings.ignore_globs.extend(ignore)
        if fail_on is not None:
            parse_severity(fail_on)
        else:
            parse_severity(settings.fail_on)
        text = sys.stdin.read() if stdin else None
        report = scan_paths(paths, settings=settings, stdin=text, staged=staged)
        rendered = render(report, output_format)
    except (ScanError, ValueError) as exc:
        typer.echo(f"arethusa: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _emit(rendered, output_format)
    if out is not None:
        out.write_text(rendered, encoding="utf-8")
    if markdown is not None:
        markdown.write_text(render_markdown(report), encoding="utf-8")
    if sarif is not None:
        sarif.write_text(render_sarif(report), encoding="utf-8")
    if not no_write and output_format == "pretty" and out is None and markdown is None and sarif is None:
        Path("arethusa-report.md").write_text(render_markdown(report), encoding="utf-8")
        Path("arethusa.sarif").write_text(render_sarif(report), encoding="utf-8")
        typer.echo("Wrote arethusa-report.md    arethusa.sarif", err=True)
    if report.failed:
        raise typer.Exit(code=2)


@app.command()
def redact(
    path: Annotated[Path | None, typer.Argument(help="File to redact. Reads stdin when omitted.")] = None,
    fail_on: Annotated[str | None, typer.Option("--fail-on", help="Exit 2 at this severity or above.")] = None,
    settings_path: Annotated[Path | None, typer.Option("--config", help="Settings file.")] = None,
) -> None:
    """Write redacted text to stdout. Findings go to stderr, never the secret."""
    try:
        settings = load_settings(settings_path, fail_on=fail_on)
        parse_severity(settings.fail_on)
        text = path.read_text(encoding="utf-8") if path is not None else sys.stdin.read()
        display = str(path) if path is not None else "<stdin>"
        redacted, inspection = redact_text(
            text,
            path=display,
            kind="redact",
            rules=load_rules(),
            settings=settings,
        )
        redacted = scrub_patterns(inspection.vault.scrub(redacted), list(scrub_regexes()))
    except (OSError, ValueError) as exc:
        typer.echo(f"arethusa: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(redacted, nl=False)
    if inspection.findings:
        ids = ", ".join(sorted({finding.id for finding in inspection.findings}))
        typer.echo(f"arethusa redact: {len(inspection.hits)} value(s) redacted ({ids})", err=True)
    threshold = parse_severity(settings.fail_on)
    if any(meets_threshold(finding.severity, threshold) for finding in inspection.findings):
        raise typer.Exit(code=2)


@app.command()
def proxy(
    upstream: Annotated[str, typer.Option("--upstream", help="LLM API origin, for example https://api.openai.com.")],
    listen: Annotated[str, typer.Option("--listen", help="Loopback address to bind.")] = "127.0.0.1:8765",
    allow_host: Annotated[
        list[str] | None,
        typer.Option("--allow-host", help="Extra upstream host to allow. Repeatable."),
    ] = None,
    settings_path: Annotated[Path | None, typer.Option("--config", help="Settings file.")] = None,
) -> None:
    """Redact secrets from requests, then forward them to one upstream."""
    try:
        settings = load_settings(settings_path)
        bound = parse_listen(listen)
        target = parse_upstream(upstream, set(allow_host or []))
    except (ProxyError, ValueError) as exc:
        typer.echo(f"arethusa: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    serve(bound, target, settings)


@rules_app.command("list")
def rules_list() -> None:
    """List every check id."""
    rules = load_rules()
    for rule in rules:
        typer.echo(f"{rule.id:<22} {rule.severity.value:<10} {rule.category:<10} {rule.title}")
    typer.echo(f"{len(rules)} checks")


@app.command()
def explain(
    rule_id: Annotated[str, typer.Argument(help="Check id, for example ARETHUSA-SECRET-003.")],
) -> None:
    """Explain one check in plain language."""
    rule = rule_by_id(rule_id)
    if rule is None:
        typer.echo(f"arethusa: unknown check {rule_id}. Run `arethusa rules list`.", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"{rule.id}  {rule.title}")
    typer.echo(f"Severity: {rule.severity.value}")
    typer.echo(f"Category: {rule.category}")
    typer.echo("")
    typer.echo(rule.summary)
    typer.echo("")
    typer.echo(f"Fix: {rule.fix}")


@hook_app.command("install")
def hook_install() -> None:
    """Add an Arethusa block to .git/hooks/pre-commit."""
    try:
        path = install_hook()
    except HookError as exc:
        typer.echo(f"arethusa: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Installed Arethusa pre-commit hook in {path}")


@hook_app.command("uninstall")
def hook_uninstall() -> None:
    """Remove the Arethusa block from .git/hooks/pre-commit."""
    try:
        path = uninstall_hook()
    except HookError as exc:
        typer.echo(f"arethusa: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Removed Arethusa pre-commit hook from {path}")
