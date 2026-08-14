"""Unit tests for the security header scanning module."""

from __future__ import annotations

import pytest

from autoqa_secops.agents.security.headers import (
    REQUIRED_HEADERS,
    scan_headers,
)
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _response(url: str = "https://example.com", headers: dict | None = None) -> dict:
    return {"url": url, "headers": headers or {}}


def _all_headers() -> dict:
    """Return a dict with all required security headers present."""
    return {h: "some-value" for h in REQUIRED_HEADERS}


# ---------------------------------------------------------------------------
# scan_headers
# ---------------------------------------------------------------------------

class TestScanHeaders:
    def test_all_missing_produces_four_findings(self):
        findings = scan_headers([_response()])
        assert len(findings) == len(REQUIRED_HEADERS)

    def test_all_present_produces_no_findings(self):
        findings = scan_headers([_response(headers=_all_headers())])
        assert len(findings) == 0

    def test_one_missing_header(self):
        headers = _all_headers()
        del headers["X-Frame-Options"]
        findings = scan_headers([_response(headers=headers)])
        assert len(findings) == 1
        assert findings[0].evidence["missing_header"] == "X-Frame-Options"

    def test_case_insensitive_header_matching(self):
        headers = {h.lower(): "val" for h in REQUIRED_HEADERS}
        findings = scan_headers([_response(headers=headers)])
        assert len(findings) == 0

    def test_empty_responses(self):
        assert scan_headers([]) == []

    def test_multiple_responses(self):
        responses = [
            _response(url="https://a.com"),
            _response(url="https://b.com", headers=_all_headers()),
        ]
        findings = scan_headers(responses)
        assert len(findings) == len(REQUIRED_HEADERS)
        assert all(f.affected_component == "https://a.com" for f in findings)

    def test_category_is_missing_header(self):
        findings = scan_headers([_response()])
        assert all(f.category == FindingCategory.MISSING_HEADER for f in findings)

    def test_severity_is_medium(self):
        findings = scan_headers([_response()])
        assert all(f.severity == Severity.MEDIUM for f in findings)

    def test_source_agent_is_security(self):
        findings = scan_headers([_response()])
        assert all(f.source_agent == "security" for f in findings)

    def test_finding_id_is_uuid(self):
        findings = scan_headers([_response()])
        assert all(len(f.finding_id) == 36 for f in findings)

    def test_affected_component_is_url(self):
        findings = scan_headers([_response(url="https://test.com/page")])
        assert all(f.affected_component == "https://test.com/page" for f in findings)

    def test_each_required_header_reported(self):
        findings = scan_headers([_response()])
        reported = {f.evidence["missing_header"] for f in findings}
        assert reported == set(REQUIRED_HEADERS)


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st


# Strategy: generate a random subset of the required headers
_header_subset_st = st.frozensets(
    st.sampled_from(REQUIRED_HEADERS),
    min_size=0,
    max_size=len(REQUIRED_HEADERS),
)

_url_st = st.text(
    alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-._~/"),
    min_size=1,
    max_size=50,
).map(lambda s: f"https://example.com/{s}")


class TestProperty19SecurityHeaderScanning:
    """Property 19: Security header and cookie attribute scanning (headers part)

    **Validates: Requirements 7.5**
    """

    @settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
    @given(url=_url_st, present_headers=_header_subset_st)
    def test_exactly_missing_headers_are_flagged(
        self, url: str, present_headers: frozenset
    ):
        """scan_headers flags exactly the required headers that are absent —
        no more, no less."""
        headers = {h: "some-value" for h in present_headers}
        response = {"url": url, "headers": headers}

        findings = scan_headers([response])

        expected_missing = set(REQUIRED_HEADERS) - present_headers
        reported_missing = {f.evidence["missing_header"] for f in findings}

        assert reported_missing == expected_missing, (
            f"Expected missing headers {expected_missing!r}, "
            f"but scan reported {reported_missing!r}. "
            f"Present headers: {present_headers!r}"
        )

    @settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
    @given(
        responses=st.lists(
            st.fixed_dictionaries({
                "url": _url_st,
                "headers": _header_subset_st.map(
                    lambda s: {h: "val" for h in s}
                ),
            }),
            min_size=0,
            max_size=5,
        )
    )
    def test_total_findings_equals_sum_of_missing_per_response(
        self, responses: list
    ):
        """Total findings count equals the sum of missing required headers
        across all responses."""
        expected_total = sum(
            len(set(REQUIRED_HEADERS) - set(r["headers"].keys()))
            for r in responses
        )
        findings = scan_headers(responses)
        assert len(findings) == expected_total, (
            f"Expected {expected_total} total finding(s), got {len(findings)}."
        )
