"""Result Analyzer: aggregates, clusters, deduplicates, and assigns severity to findings."""

from __future__ import annotations

from datetime import datetime
from typing import List

from autoqa_secops.models.core import Finding, TestReport
from autoqa_secops.models.enums import Severity


# Severity ordering for summary (canonical order)
_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def analyze(
    ui_findings: List[Finding],
    api_findings: List[Finding],
    security_findings: List[Finding],
) -> TestReport:
    """Aggregate, cluster, deduplicate findings and return a TestReport.

    Steps:
    1. Aggregate all findings from all three agents.
    2. Cluster by affected_component (same component → same cluster_id).
    3. Deduplicate by (title, category, affected_component) – keep first occurrence.
    4. Severity is already set on each Finding; no reassignment needed.
    5. Compute summary statistics.
    """
    # 1. Aggregate
    all_findings: List[Finding] = list(ui_findings) + list(api_findings) + list(security_findings)

    # 2. Cluster by affected_component
    component_to_cluster: dict[str, str] = {}
    for finding in all_findings:
        component = finding.affected_component
        if component not in component_to_cluster:
            # Use the component name itself as a stable cluster id
            component_to_cluster[component] = f"cluster:{component}"
        finding.cluster_id = component_to_cluster[component]

    # 3. Deduplicate by (title, category, affected_component) – keep first occurrence
    seen: set[tuple] = set()
    deduplicated: List[Finding] = []
    for finding in all_findings:
        key = (finding.title, finding.category, finding.affected_component)
        if key not in seen:
            seen.add(key)
            deduplicated.append(finding)

    # 4. Severity is already assigned on each finding (no-op step, satisfies req 9.4)

    # 5. Compute summary statistics
    summary = _compute_summary(deduplicated)

    return TestReport(
        session_id="analysis",
        findings=deduplicated,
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
