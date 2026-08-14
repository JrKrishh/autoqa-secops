"""Property-based tests for report_generator (Properties 29-30)."""

from __future__ import annotations

from typing import List

from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.analyzer.report_generator import generate_report, _SEVERITY_RANK
from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Hypothesis strategies (shared with result_analyzer tests)
# ---------------------------------------------------------------------------

_severities = st.sampled_from(list(Severity))
_categories = st.sampled_from(list(FindingCategory))
_agents = st.sampled_from(["ui", "api", "security"])
_components = st.sampled_from(["login", "checkout", "profile", "search", "home"])
_titles = st.text(
    min_size=1,
    max_size=50,
    alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd", "Pc")),
)
_evidence = st.one_of(
    st.just({}),  # empty — should be replaced by placeholder
    st.just({"log": "entry"}),
    st.just({"screenshot": "base64data"}),
)


def _finding_strategy() -> st.SearchStrategy[Finding]:
    return st.builds(
        Finding,
        finding_id=st.uuids().map(str),
        category=_categories,
        severity=_severities,
        title=_titles,
        description=st.just("desc"),
        evidence=_evidence,
        source_agent=_agents,
        affected_component=_components,
        cluster_id=st.none(),
    )


finding_list = st.lists(_finding_strategy(), min_size=0, max_size=30)


# ---------------------------------------------------------------------------
# Property 29: Test report ordering and evidence
# Validates: Requirements 9.5
# ---------------------------------------------------------------------------

@settings(max_examples=100)
@given(findings=finding_list)
def test_property_29_report_ordering_and_evidence(findings: List[Finding]) -> None:
    """**Validates: Requirements 9.5**

    The generated test report SHALL list findings ordered by severity (Critical
    first, Info last), and every finding in the report SHALL have non-empty
    evidence.
    """
    report = generate_report("test-session", findings)

    # Every finding must have non-empty evidence
    for f in report.findings:
        assert f.evidence, (
            f"Finding {f.finding_id} has empty evidence after report generation"
        )

    # Findings must be ordered by severity (non-decreasing rank)
    ranks = [_SEVERITY_RANK[f.severity] for f in report.findings]
    assert ranks == sorted(ranks), (
        f"Findings are not ordered by severity. Ranks: {ranks}"
    )


# ---------------------------------------------------------------------------
# Property 30: Report summary statistics consistency
# Validates: Requirements 9.6
# ---------------------------------------------------------------------------

@settings(max_examples=100)
@given(findings=finding_list)
def test_property_30_summary_statistics_consistency(findings: List[Finding]) -> None:
    """**Validates: Requirements 9.6**

    For any test report:
    - total == len(findings)
    - sum of per_severity counts == total
    - sum of per_agent counts == total
    - sum of per_category counts == total
    """
    report = generate_report("test-session", findings)

    total = report.summary["total"]
    per_severity = report.summary["per_severity"]
    per_agent = report.summary["per_agent"]
    per_category = report.summary["per_category"]

    # total matches actual finding count
    assert total == len(report.findings), (
        f"summary.total={total} but len(findings)={len(report.findings)}"
    )

    # per_severity sums to total
    sev_sum = sum(per_severity.values())
    assert sev_sum == total, (
        f"sum(per_severity)={sev_sum} != total={total}"
    )

    # per_agent sums to total
    agent_sum = sum(per_agent.values())
    assert agent_sum == total, (
        f"sum(per_agent)={agent_sum} != total={total}"
    )

    # per_category sums to total
    cat_sum = sum(per_category.values())
    assert cat_sum == total, (
        f"sum(per_category)={cat_sum} != total={total}"
    )
