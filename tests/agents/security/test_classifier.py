"""Property-based tests for the vulnerability classification module.

Feature: autoqa-secops-agent
Property 20: Vulnerability classification
Validates: Requirements 7.8
"""

from __future__ import annotations

import uuid

from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st

from autoqa_secops.agents.security.classifier import (
    ClassifiedFinding,
    OWASP_CATEGORIES,
    classify_vulnerability,
)
from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

_finding_category_strategy = st.sampled_from(list(FindingCategory))

_finding_strategy = st.builds(
    Finding,
    finding_id=st.uuids().map(str),
    category=_finding_category_strategy,
    severity=st.sampled_from(list(Severity)),
    title=st.text(min_size=1, max_size=80),
    description=st.text(min_size=1, max_size=200),
    evidence=st.just({}),
    source_agent=st.just("security"),
    affected_component=st.text(min_size=1, max_size=80),
    cluster_id=st.none(),
)

_VALID_SEVERITIES = {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}


# ---------------------------------------------------------------------------
# Property 20: Vulnerability classification
# Validates: Requirements 7.8
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(finding=_finding_strategy)
def test_classify_vulnerability_assigns_exactly_one_owasp_category(finding: Finding) -> None:
    """**Property 20: Vulnerability classification**

    For any confirmed vulnerability finding, ``classify_vulnerability`` must
    assign exactly one non-empty OWASP Top 10 category string.

    **Validates: Requirements 7.8**
    """
    result = classify_vulnerability(finding)

    assert isinstance(result, ClassifiedFinding)
    assert isinstance(result.owasp_category, str)
    assert len(result.owasp_category) > 0, "OWASP category must be a non-empty string"
    assert result.owasp_category in OWASP_CATEGORIES, (
        f"OWASP category '{result.owasp_category}' is not a recognised Top 10 category"
    )


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(finding=_finding_strategy)
def test_classify_vulnerability_assigns_exactly_one_non_info_severity(finding: Finding) -> None:
    """**Property 20: Vulnerability classification**

    For any confirmed vulnerability finding, ``classify_vulnerability`` must
    assign exactly one severity from {Critical, High, Medium, Low} — never INFO.

    **Validates: Requirements 7.8**
    """
    result = classify_vulnerability(finding)

    assert isinstance(result.severity, Severity)
    assert result.severity in _VALID_SEVERITIES, (
        f"Severity '{result.severity}' is not one of Critical/High/Medium/Low"
    )
    assert result.severity is not Severity.INFO, "Severity must never be INFO"


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(finding=_finding_strategy)
def test_classify_vulnerability_preserves_original_finding(finding: Finding) -> None:
    """**Property 20: Vulnerability classification**

    The original finding must be preserved unchanged inside the ClassifiedFinding.

    **Validates: Requirements 7.8**
    """
    result = classify_vulnerability(finding)

    assert result.finding is finding
