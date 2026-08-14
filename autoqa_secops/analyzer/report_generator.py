"""Report Generator: orders findings, ensures evidence, computes summary stats."""

from __future__ import annotations

import json
from datetime import datetime
from typing import List

from autoqa_secops.models.core import Finding, TestReport
from autoqa_secops.models.enums import Severity


# Severity ordering: CRITICAL=0 (highest priority) … INFO=4 (lowest)
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

_PLACEHOLDER_EVIDENCE = {"note": "No evidence captured"}


def generate_report(session_id: str, findings: List[Finding]) -> TestReport:
    """Generate a TestReport from a list of findings.

    Steps:
    1. Ensure every finding has non-empty evidence (add placeholder if empty).
    2. Order findings by severity (Critical first, Info last).
    3. Compute summary statistics.
    4. Return a TestReport.
    """
    # 1. Ensure non-empty evidence
    processed: List[Finding] = []
    for f in findings:
        if not f.evidence:
            # Replace empty evidence with a placeholder
            f = Finding(
                finding_id=f.finding_id,
                category=f.category,
                severity=f.severity,
                title=f.title,
                description=f.description,
                evidence=dict(_PLACEHOLDER_EVIDENCE),
                source_agent=f.source_agent,
                affected_component=f.affected_component,
                cluster_id=f.cluster_id,
            )
        processed.append(f)

    # 2. Order by severity (stable sort preserves original order within same severity)
    ordered = sorted(processed, key=lambda f: _SEVERITY_RANK[f.severity])

    # 3. Compute summary statistics
    summary = _compute_summary(ordered)

    return TestReport(
        session_id=session_id,
        findings=ordered,
        summary=summary,
        generated_at=datetime.utcnow(),
    )


def _compute_summary(findings: List[Finding]) -> dict:
    """Compute total, per-severity, per-agent, and per-category counts."""
    per_severity: dict[str, int] = {s.value: 0 for s in _SEVERITY_ORDER}
    per_agent: dict[str, int] = {}
    per_category: dict[str, int] = {}

    for f in findings:
        per_severity[f.severity.value] = per_severity.get(f.severity.value, 0) + 1
        per_agent[f.source_agent] = per_agent.get(f.source_agent, 0) + 1
        per_category[f.category.value] = per_category.get(f.category.value, 0) + 1

    return {
        "total": len(findings),
        "per_severity": per_severity,
        "per_agent": per_agent,
        "per_category": per_category,
    }


def to_json(report: TestReport) -> str:
    """Serialize a TestReport to a JSON string."""
    return report.serialize()


def to_human_readable(report: TestReport) -> str:
    """Render a TestReport as a human-readable text summary."""
    lines: List[str] = [
        f"Test Report — Session: {report.session_id}",
        f"Generated: {report.generated_at.isoformat()}",
        f"Total findings: {report.summary.get('total', 0)}",
        "",
        "Severity breakdown:",
    ]
    for sev, count in report.summary.get("per_severity", {}).items():
        lines.append(f"  {sev.upper()}: {count}")

    lines += ["", "Findings:"]
    for f in report.findings:
        lines.append(
            f"  [{f.severity.value.upper()}] {f.title} "
            f"(component: {f.affected_component}, agent: {f.source_agent})"
        )

    return "\n".join(lines)
