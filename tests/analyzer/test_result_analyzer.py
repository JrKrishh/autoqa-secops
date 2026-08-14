"""Property-based tests for result_analyzer (Properties 25-28)."""

from __future__ import annotations

import uuid
from typing import List

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.analyzer.result_analyzer import analyze
from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Hypothesis strategies
# ---------------------------------------------------------------------------

_severities = st.sampled_from(list(Severity))
_categories = st.sampled_from(list(FindingCategory))
_agents = st.sampled_from(["ui", "api", "security"])
_components = st.sampled_from(["login", "checkout", "profile", "search", "home"])
_titles = st.text(min_size=1, max_size=50, alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd", "Pc")))


def _finding_strategy(
    component: st.SearchStrategy[str] = _components,
    title: st.SearchStrategy[str] = _titles,
    category: st.SearchStrategy[FindingCategory] = _categories,
    agent: st.SearchStrategy[str] = _agents,
    severity: st.SearchStrategy[Severity] = _severities,
) -> st.SearchStrategy[Finding]:
    return st.builds(
        Finding,
        finding_id=st.uuids().map(str),
        category=category,
        severity=severity,
        title=title,
        description=st.just("desc"),
        evidence=st.just({"log": "entry"}),
        source_agent=agent,
        affected_component=component,
        cluster_id=st.none(),
    )


finding_list = st.lists(_finding_strategy(), min_size=0, max_size=20)


# ---------------------------------------------------------------------------
# Property 25: Finding aggregation preserves all findings
# Validates: Requirements 9.1
# ---------------------------------------------------------------------------

@settings(max_examples=100)
@given(
    ui=finding_list,
    api=finding_list,
    security=finding_list,
)
def test_property_25_aggregation_preserves_all_findings(
    ui: List[Finding],
    api: List[Finding],
    security: List[Finding],
) -> None:
    """**Validates: Requirements 9.1**

    For any set of findings from UI, API, and Security agents, the aggregated
    collection SHALL contain every finding from every agent (before deduplication
    the total count equals the sum of input counts; after deduplication the count
    is <= that sum and every unique finding is present).
    """
    report = analyze(ui, api, security)

    # Build the set of unique keys that should survive deduplication
    seen: set[tuple] = set()
    expected_unique: List[Finding] = []
    for f in list(ui) + list(api) + list(security):
        key = (f.title, f.category, f.affected_component)
        if key not in seen:
            seen.add(key)
            expected_unique.append(f)

    # The report must contain exactly the deduplicated set
    assert len(report.findings) == len(expected_unique)

    # Every unique finding_id from expected_unique must appear in the report
    report_ids = {f.finding_id for f in report.findings}
    for f in expected_unique:
        assert f.finding_id in report_ids


# ---------------------------------------------------------------------------
# Property 26: Finding clustering groups related issues
# Validates: Requirements 9.2
# ---------------------------------------------------------------------------

@settings(max_examples=100)
@given(findings=st.lists(_finding_strategy(), min_size=0, max_size=30))
def test_property_26_clustering_groups_by_component(findings: List[Finding]) -> None:
    """**Validates: Requirements 9.2**

    All findings sharing the same affected_component SHALL be assigned the same
    cluster_id after analysis.
    """
    report = analyze(findings, [], [])

    component_to_clusters: dict[str, set[str]] = {}
    for f in report.findings:
        component_to_clusters.setdefault(f.affected_component, set()).add(f.cluster_id)

    for component, cluster_ids in component_to_clusters.items():
        assert len(cluster_ids) == 1, (
            f"Component '{component}' has multiple cluster IDs: {cluster_ids}"
        )


# ---------------------------------------------------------------------------
# Property 27: Finding deduplication
# Validates: Requirements 9.3
# ---------------------------------------------------------------------------

@settings(max_examples=100)
@given(base=st.lists(_finding_strategy(), min_size=1, max_size=15))
def test_property_27_deduplication_removes_duplicates(base: List[Finding]) -> None:
    """**Validates: Requirements 9.3**

    Deduplication SHALL remove all duplicates while preserving exactly one
    instance of each unique (title, category, affected_component) combination.
    """
    # Create duplicates by copying each finding with a new finding_id
    duplicates = [
        Finding(
            finding_id=str(uuid.uuid4()),
            category=f.category,
            severity=f.severity,
            title=f.title,
            description=f.description,
            evidence=f.evidence,
            source_agent=f.source_agent,
            affected_component=f.affected_component,
            cluster_id=None,
        )
        for f in base
    ]

    report = analyze(base + duplicates, [], [])

    # Count unique keys in the input
    unique_keys: set[tuple] = {
        (f.title, f.category, f.affected_component) for f in base + duplicates
    }

    assert len(report.findings) == len(unique_keys), (
        f"Expected {len(unique_keys)} unique findings, got {len(report.findings)}"
    )

    # No duplicate keys in the output
    output_keys = [
        (f.title, f.category, f.affected_component) for f in report.findings
    ]
    assert len(output_keys) == len(set(output_keys)), "Duplicate findings remain in output"


# ---------------------------------------------------------------------------
# Property 28: Severity assignment completeness
# Validates: Requirements 9.4
# ---------------------------------------------------------------------------

_valid_severities = frozenset(Severity)


@settings(max_examples=100)
@given(findings=st.lists(_finding_strategy(), min_size=0, max_size=20))
def test_property_28_severity_assignment_completeness(findings: List[Finding]) -> None:
    """**Validates: Requirements 9.4**

    Each finding in the report SHALL have exactly one severity level from
    {Critical, High, Medium, Low, Info}.
    """
    report = analyze(findings, [], [])

    for f in report.findings:
        assert f.severity in _valid_severities, (
            f"Finding {f.finding_id} has invalid severity: {f.severity}"
        )
        # Exactly one severity (the field is a single enum value, not a list)
        assert isinstance(f.severity, Severity)
