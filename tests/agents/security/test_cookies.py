"""Unit tests for the cookie security scanning module."""

from __future__ import annotations

import pytest

from autoqa_secops.agents.security.cookies import (
    REQUIRED_ATTRIBUTES,
    scan_cookies,
)
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cookie(name: str = "session_id", attributes: dict | None = None) -> dict:
    return {"name": name, "attributes": attributes or {}}


def _all_attributes() -> dict:
    """Return a dict with all required cookie attributes present."""
    return {"Secure": True, "HttpOnly": True, "SameSite": "Strict"}


# ---------------------------------------------------------------------------
# scan_cookies
# ---------------------------------------------------------------------------

class TestScanCookies:
    def test_all_missing_produces_three_findings(self):
        findings = scan_cookies([_cookie()])
        assert len(findings) == len(REQUIRED_ATTRIBUTES)

    def test_all_present_produces_no_findings(self):
        findings = scan_cookies([_cookie(attributes=_all_attributes())])
        assert len(findings) == 0

    def test_one_missing_attribute(self):
        attrs = _all_attributes()
        del attrs["HttpOnly"]
        findings = scan_cookies([_cookie(attributes=attrs)])
        assert len(findings) == 1
        assert findings[0].evidence["missing_attribute"] == "httponly"

    def test_case_insensitive_attribute_matching(self):
        attrs = {k.lower(): v for k, v in _all_attributes().items()}
        findings = scan_cookies([_cookie(attributes=attrs)])
        assert len(findings) == 0

    def test_empty_cookies(self):
        assert scan_cookies([]) == []

    def test_multiple_cookies(self):
        cookies = [
            _cookie(name="session"),
            _cookie(name="prefs", attributes=_all_attributes()),
        ]
        findings = scan_cookies(cookies)
        assert len(findings) == len(REQUIRED_ATTRIBUTES)
        assert all(f.affected_component == "session" for f in findings)

    def test_category_is_insecure_cookie(self):
        findings = scan_cookies([_cookie()])
        assert all(f.category == FindingCategory.INSECURE_COOKIE for f in findings)

    def test_severity_is_medium(self):
        findings = scan_cookies([_cookie()])
        assert all(f.severity == Severity.MEDIUM for f in findings)

    def test_source_agent_is_security(self):
        findings = scan_cookies([_cookie()])
        assert all(f.source_agent == "security" for f in findings)

    def test_finding_id_is_uuid(self):
        findings = scan_cookies([_cookie()])
        assert all(len(f.finding_id) == 36 for f in findings)

    def test_affected_component_is_cookie_name(self):
        findings = scan_cookies([_cookie(name="auth_token")])
        assert all(f.affected_component == "auth_token" for f in findings)

    def test_each_required_attribute_reported(self):
        findings = scan_cookies([_cookie()])
        reported = {f.evidence["missing_attribute"] for f in findings}
        assert reported == set(REQUIRED_ATTRIBUTES)


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st


# Strategy: generate a random subset of the required cookie attributes
_attr_subset_st = st.frozensets(
    st.sampled_from(REQUIRED_ATTRIBUTES),
    min_size=0,
    max_size=len(REQUIRED_ATTRIBUTES),
)

_cookie_name_st = st.text(
    alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="_-"),
    min_size=1,
    max_size=30,
)

# Map canonical attribute names to representative values
_ATTR_VALUES = {"secure": True, "httponly": True, "samesite": "Strict"}


class TestProperty19CookieAttributeScanning:
    """Property 19: Security header and cookie attribute scanning (cookies part)

    **Validates: Requirements 7.6**
    """

    @settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
    @given(name=_cookie_name_st, present_attrs=_attr_subset_st)
    def test_exactly_missing_attributes_are_flagged(
        self, name: str, present_attrs: frozenset
    ):
        """scan_cookies flags exactly the required attributes that are absent —
        no more, no less."""
        attributes = {attr: _ATTR_VALUES[attr] for attr in present_attrs}
        cookie = {"name": name, "attributes": attributes}

        findings = scan_cookies([cookie])

        expected_missing = set(REQUIRED_ATTRIBUTES) - present_attrs
        reported_missing = {f.evidence["missing_attribute"] for f in findings}

        assert reported_missing == expected_missing, (
            f"Expected missing attributes {expected_missing!r}, "
            f"but scan reported {reported_missing!r}. "
            f"Present attributes: {present_attrs!r}"
        )

    @settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
    @given(
        cookies=st.lists(
            st.fixed_dictionaries({
                "name": _cookie_name_st,
                "attributes": _attr_subset_st.map(
                    lambda s: {attr: _ATTR_VALUES[attr] for attr in s}
                ),
            }),
            min_size=0,
            max_size=5,
        )
    )
    def test_total_findings_equals_sum_of_missing_per_cookie(
        self, cookies: list
    ):
        """Total findings count equals the sum of missing required attributes
        across all cookies."""
        expected_total = sum(
            len(set(REQUIRED_ATTRIBUTES) - set(c["attributes"].keys()))
            for c in cookies
        )
        findings = scan_cookies(cookies)
        assert len(findings) == expected_total, (
            f"Expected {expected_total} total finding(s), got {len(findings)}."
        )
