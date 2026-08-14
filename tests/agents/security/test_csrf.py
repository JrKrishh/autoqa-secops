"""Unit tests for the CSRF testing module."""

from __future__ import annotations

import pytest

from autoqa_secops.agents.security.csrf import (
    run_csrf_tests,
    _has_csrf_header,
    _has_csrf_in_body,
)
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _target(
    url: str = "https://example.com/transfer",
    method: str = "POST",
    response_headers: dict | None = None,
    response_body: str = "",
) -> dict:
    return {
        "url": url,
        "method": method,
        "response_headers": response_headers or {},
        "response_body": response_body,
    }


# ---------------------------------------------------------------------------
# _has_csrf_header
# ---------------------------------------------------------------------------

class TestHasCsrfHeader:
    def test_detects_x_csrf_token(self):
        assert _has_csrf_header({"X-CSRF-Token": "abc123"}) is True

    def test_detects_x_xsrf_token(self):
        assert _has_csrf_header({"X-XSRF-Token": "abc123"}) is True

    def test_case_insensitive(self):
        assert _has_csrf_header({"x-csrf-token": "abc123"}) is True

    def test_no_csrf_header(self):
        assert _has_csrf_header({"Content-Type": "text/html"}) is False

    def test_empty_headers(self):
        assert _has_csrf_header({}) is False


# ---------------------------------------------------------------------------
# _has_csrf_in_body
# ---------------------------------------------------------------------------

class TestHasCsrfInBody:
    def test_detects_csrf_input(self):
        body = '<form><input type="hidden" name="csrf_token" value="abc"></form>'
        assert _has_csrf_in_body(body) is True

    def test_detects_authenticity_token(self):
        body = '<input name="authenticity_token" value="xyz">'
        assert _has_csrf_in_body(body) is True

    def test_detects_csrfmiddlewaretoken(self):
        body = '<input name="csrfmiddlewaretoken" value="xyz">'
        assert _has_csrf_in_body(body) is True

    def test_detects_underscore_token(self):
        body = '<input name="_token" value="xyz">'
        assert _has_csrf_in_body(body) is True

    def test_no_csrf_in_body(self):
        body = '<form><input name="username"><input name="password"></form>'
        assert _has_csrf_in_body(body) is False

    def test_empty_body(self):
        assert _has_csrf_in_body("") is False


# ---------------------------------------------------------------------------
# run_csrf_tests
# ---------------------------------------------------------------------------

class TestRunCsrfTests:
    def test_missing_csrf_produces_finding(self):
        findings = run_csrf_tests([_target()])
        assert len(findings) == 1
        assert findings[0].category == FindingCategory.CSRF
        assert findings[0].severity == Severity.MEDIUM

    def test_csrf_header_present_no_finding(self):
        findings = run_csrf_tests([
            _target(response_headers={"X-CSRF-Token": "abc123"})
        ])
        assert len(findings) == 0

    def test_csrf_in_body_no_finding(self):
        body = '<form><input name="csrf_token" value="abc"></form>'
        findings = run_csrf_tests([_target(response_body=body)])
        assert len(findings) == 0

    def test_empty_targets(self):
        assert run_csrf_tests([]) == []

    def test_multiple_targets_mixed(self):
        targets = [
            _target(url="https://a.com/submit"),
            _target(url="https://b.com/update", response_headers={"X-CSRF-Token": "x"}),
            _target(url="https://c.com/delete"),
        ]
        findings = run_csrf_tests(targets)
        assert len(findings) == 2
        urls = {f.affected_component for f in findings}
        assert urls == {"https://a.com/submit", "https://c.com/delete"}

    def test_finding_evidence_structure(self):
        findings = run_csrf_tests([_target()])
        f = findings[0]
        assert f.evidence["url"] == "https://example.com/transfer"
        assert f.evidence["method"] == "POST"
        assert "reason" in f.evidence

    def test_source_agent_is_security(self):
        findings = run_csrf_tests([_target()])
        assert findings[0].source_agent == "security"

    def test_finding_id_is_uuid(self):
        findings = run_csrf_tests([_target()])
        assert len(findings[0].finding_id) == 36


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st


# Strategies
_url_st = st.text(
    alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="-._~/"),
    min_size=1,
    max_size=50,
).map(lambda s: f"https://example.com/{s}")

_method_st = st.sampled_from(["POST", "PUT", "PATCH", "DELETE"])

# CSRF header names that the implementation recognises
_csrf_header_names = ["X-CSRF-Token", "X-XSRF-Token", "csrf-token", "X-CSRFToken"]

# Body snippets that contain a recognised CSRF token field
_csrf_body_snippets = [
    '<input type="hidden" name="csrf_token" value="abc">',
    '<input name="authenticity_token" value="xyz">',
    '<input name="csrfmiddlewaretoken" value="xyz">',
    '<input name="_token" value="xyz">',
    '<input name="__RequestVerificationToken" value="xyz">',
]

# Strategy: optionally include a CSRF header
_maybe_csrf_header_st = st.one_of(
    st.just({}),
    st.sampled_from(_csrf_header_names).map(lambda h: {h: "token-value"}),
)

# Strategy: optionally include a CSRF body snippet
_maybe_csrf_body_st = st.one_of(
    st.just(""),
    st.sampled_from(_csrf_body_snippets),
)


class TestProperty18CsrfTokenDetection:
    """Property 18: CSRF token detection

    **Validates: Requirements 7.3**
    """

    @settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
    @given(
        url=_url_st,
        method=_method_st,
        csrf_header=_maybe_csrf_header_st,
        csrf_body=_maybe_csrf_body_st,
    )
    def test_finding_iff_no_csrf_token_present(
        self, url: str, method: str, csrf_header: dict, csrf_body: str
    ):
        """A finding is produced if and only if no CSRF token is present
        (neither in headers nor in the response body)."""
        target = {
            "url": url,
            "method": method,
            "response_headers": csrf_header,
            "response_body": csrf_body,
        }

        has_token = bool(csrf_header) or bool(csrf_body)
        findings = run_csrf_tests([target])

        if has_token:
            assert findings == [], (
                f"Expected no finding when CSRF token is present, "
                f"but got {len(findings)} finding(s). "
                f"header={csrf_header!r}, body={csrf_body!r}"
            )
        else:
            assert len(findings) == 1, (
                f"Expected exactly one finding when no CSRF token is present, "
                f"but got {len(findings)} finding(s)."
            )
            assert findings[0].category == FindingCategory.CSRF

    @settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
    @given(
        targets=st.lists(
            st.fixed_dictionaries({
                "url": _url_st,
                "method": _method_st,
                "response_headers": _maybe_csrf_header_st,
                "response_body": _maybe_csrf_body_st,
            }),
            min_size=0,
            max_size=10,
        )
    )
    def test_finding_count_matches_unprotected_targets(self, targets: list):
        """The number of findings equals the number of targets that have
        neither a CSRF header nor a CSRF body token."""
        unprotected = [
            t for t in targets
            if not t["response_headers"] and not t["response_body"]
        ]
        findings = run_csrf_tests(targets)
        assert len(findings) == len(unprotected), (
            f"Expected {len(unprotected)} finding(s) for {len(unprotected)} "
            f"unprotected target(s), but got {len(findings)}."
        )
