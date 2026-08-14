"""CLI interface for the AutoQA + SecOps Agent system.

Provides a `run` command that accepts a target, configuration options,
and a severity threshold. Exits with code 1 when any finding meets or
exceeds the threshold, 0 otherwise.
"""

from __future__ import annotations

import logging
import sys
from typing import List

import click

from autoqa_secops.analyzer.report_generator import to_human_readable, to_json
from autoqa_secops.models.core import TargetInput
from autoqa_secops.models.enums import Severity, TargetType
from autoqa_secops.orchestrator.orchestrator import Orchestrator

# Severity ordering: lower index = higher severity
_SEVERITY_ORDER: List[Severity] = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

_TARGET_TYPE_MAP = {
    "url": TargetType.URL,
    "repository": TargetType.REPOSITORY,
    "api_docs": TargetType.API_DOCS,
}


def determine_exit_code(findings: List, threshold_severity: Severity) -> int:
    """Return 1 if any finding meets or exceeds the threshold, 0 otherwise."""
    threshold_rank = _SEVERITY_ORDER.index(threshold_severity)
    for finding in findings:
        finding_rank = _SEVERITY_ORDER.index(finding.severity)
        if finding_rank <= threshold_rank:
            return 1
    return 0


@click.group()
@click.option("--verbose", "-v", is_flag=True, default=False, help="Enable debug logging.")
def cli(verbose: bool) -> None:
    """AutoQA + SecOps Agent CLI."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(format="%(levelname)s  %(name)s: %(message)s", level=level)


@cli.command()
@click.option("--target", required=True, help="Target URL, repository path, or API docs URL.")
@click.option(
    "--target-type",
    default="url",
    type=click.Choice(["url", "repository", "api_docs"], case_sensitive=False),
    show_default=True,
    help="Type of the target.",
)
@click.option(
    "--severity-threshold",
    default="high",
    type=click.Choice(["critical", "high", "medium", "low", "info"], case_sensitive=False),
    show_default=True,
    help="Minimum severity that triggers a non-zero exit code.",
)
@click.option(
    "--output-format",
    default="human",
    type=click.Choice(["json", "human"], case_sensitive=False),
    show_default=True,
    help="Output format for the test report.",
)
@click.option(
    "--redis-url",
    default="redis://localhost:6379",
    show_default=True,
    help="Redis URL (falls back to in-memory if unavailable).",
)
def run(
    target: str,
    target_type: str,
    severity_threshold: str,
    output_format: str,
    redis_url: str,
) -> None:
    """Run the AutoQA + SecOps Agent against TARGET."""
    threshold = Severity(severity_threshold.lower())
    ttype = _TARGET_TYPE_MAP[target_type.lower()]

    click.echo(f"[*] Target    : {target}", err=True)
    click.echo(f"[*] Type      : {ttype.value}", err=True)
    click.echo(f"[*] Threshold : {threshold.value}", err=True)
    click.echo("", err=True)

    orchestrator = Orchestrator(redis_url=redis_url)
    target_input = TargetInput(target_type=ttype, value=target)

    click.echo("[*] Creating session...", err=True)
    session = orchestrator.create_session(target_input)
    click.echo(f"[*] Session ID : {session.session_id}", err=True)
    click.echo(f"[*] Tasks queued: {len(session.strategy.agent_tasks)}", err=True)
    click.echo("[*] Running agents...", err=True)

    report = orchestrator.execute_strategy(session)

    click.echo(
        f"[*] Done — {report.summary.get('total', 0)} finding(s)\n",
        err=True,
    )

    if output_format == "json":
        click.echo(to_json(report))
    else:
        click.echo(to_human_readable(report))

    exit_code = determine_exit_code(report.findings, threshold)
    sys.exit(exit_code)


if __name__ == "__main__":
    cli()
