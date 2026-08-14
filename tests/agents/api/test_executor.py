"""Unit tests for the API test executor."""

from __future__ import annotations

import pytest

from autoqa_secops.agents.api.executor import (
    classify_status_code,
    detect_sensitive_data,
    _build_server_error_finding,
    _build_data_leak_finding,
    _build_auth_failure_finding,
    _classify_response,
    _is_auth_bypass,
)
from autoqa_secops.agents.api.test_generator import APITestCase
from autoqa_secops.models.core import Endpoint
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ep(
    url: str = "/api/users",
    method: str = "POST",
    requires_auth: bool = False,
    response_schema: dict | None = None,
) -> Endpoint:
    return Endpoint(
        url=url,
        method=method,
        parameters=[{"name": "name", "type": "string"}],
        requires_auth=requires_auth,
        response_schema=response_schema,
    )


def _tc(
    test_type: str = "valid",
    endpoint: Endpoint | None = None,
    payload: dict | None = None,
    headers: dict | None = None,
) -> APITestCase:
    return APITestCase(
        test_id="test-1",
        endpoint=endpoint or _ep(),
        payload=payload or {"name": "Alice"},
        test_type=test_type,
        expected_behavior="test",
        headers=headers or {},
    )


class FakeResponse:
    """Minimal fake httpx.Response for unit testing."""

    def __init__(self, status_code: int, body: dict | str | None = None):
        self.status_code = status_code
        self._body = body
        self.text = str(body) if body is not None else ""

    def json(self):
        if isinstance(self._body, dict) or isinstance(self._body, list):
            return self._body
        raise ValueError("Not JSON")


# ---------------------------------------------------------------------------
# Tests – classify_status_code
# ---------------------------------------------------------------------------


class TestClassifyStatusCode:
    def test_500_is_server_error(self):
        assert classify_status_code(500) is True

    def test_503_is_server_error(self):
        assert classify_status_code(503) is True

    def test_599_is_server_error(self):
        assert classify_status_code(599) is True

    def test_499_is_not_server_error(self):
        assert classify_status_code(499) is False

    def test_200_is_not_server_error(self):
        assert classify_status_code(200) is False

    def test_404_is_not_server_error(self):
        assert classify_status_code(404) is False

    def test_600_is_not_server_error(self):
        assert classify_status_code(600) is False

    def test_0_is_not_server_error(self):
        assert classify_status_code(0) is False


# ---------------------------------------------------------------------------
# Tests – detect_sensitive_data
# ---------------------------------------------------------------------------


class TestDetectSensitiveData:
    def test_detects_password_field(self):
        body = {"username": "alice", "password": "secret123"}
        result = detect_sensitive_data(body)
        assert "password" in result

    def test_detects_token_field(self):
        body = {"access_token": "abc123"}
        result = detect_sensitive_data(body)
        assert "access_token" in result

    def test_detects_secret_field(self):
        body = {"client_secret": "xyz"}
        result = detect_sensitive_data(body)
        assert "client_secret" in result

    def test_detects_ssn_field(self):
        body = {"ssn": "123-45-6789"}
        result = detect_sensitive_data(body)
        assert "ssn" in result

    def test_detects_api_key(self):
        body = {"api_key": "key123"}
        result = detect_sensitive_data(body)
        assert "api_key" in result

    def test_no_sensitive_fields(self):
        body = {"name": "Alice", "email": "alice@example.com"}
        result = detect_sensitive_data(body)
        assert result == []

    def test_nested_sensitive_field(self):
        body = {"user": {"profile": {"password_hash": "abc"}}}
        result = detect_sensitive_data(body)
        assert "password_hash" in result

    def test_sensitive_in_list(self):
        body = [{"token": "abc"}, {"name": "Bob"}]
        result = detect_sensitive_data(body)
        assert "token" in result

    def test_expected_schema_excludes_field(self):
        body = {"password": "secret123"}
        schema = {"properties": {"password": {"type": "string"}}}
        result = detect_sensitive_data(body, expected_schema=schema)
        assert result == []

    def test_expected_schema_partial_exclusion(self):
        body = {"password": "secret", "api_key": "key"}
        schema = {"properties": {"password": {"type": "string"}}}
        result = detect_sensitive_data(body, expected_schema=schema)
        assert "api_key" in result
        assert "password" not in result

    def test_empty_body(self):
        assert detect_sensitive_data({}) == []

    def test_non_dict_body(self):
        assert detect_sensitive_data("plain text") == []

    def test_none_schema(self):
        body = {"secret": "val"}
        result = detect_sensitive_data(body, expected_schema=None)
        assert "secret" in result


# ---------------------------------------------------------------------------
# Tests – _build_server_error_finding
# ---------------------------------------------------------------------------


class TestBuildServerErrorFinding:
    def test_category_is_server_error(self):
        tc = _tc()
        finding = _build_server_error_finding(tc, 500, {"error": "internal"})
        assert finding.category == FindingCategory.API_SERVER_ERROR

    def test_severity_is_high(self):
        tc = _tc()
        finding = _build_server_error_finding(tc, 502, {})
        assert finding.severity == Severity.HIGH

    def test_evidence_contains_status_code(self):
        tc = _tc()
        finding = _build_server_error_finding(tc, 503, {})
        assert finding.evidence["status_code"] == 503

    def test_source_agent_is_api(self):
        tc = _tc()
        finding = _build_server_error_finding(tc, 500, {})
        assert finding.source_agent == "api"


# ---------------------------------------------------------------------------
# Tests – _build_data_leak_finding
# ---------------------------------------------------------------------------


class TestBuildDataLeakFinding:
    def test_category_is_data_leak(self):
        tc = _tc()
        finding = _build_data_leak_finding(tc, ["password"], {})
        assert finding.category == FindingCategory.API_DATA_LEAK

    def test_severity_is_medium(self):
        tc = _tc()
        finding = _build_data_leak_finding(tc, ["token"], {})
        assert finding.severity == Severity.MEDIUM

    def test_evidence_contains_sensitive_fields(self):
        tc = _tc()
        finding = _build_data_leak_finding(tc, ["password", "ssn"], {})
        assert finding.evidence["sensitive_fields"] == ["password", "ssn"]


# ---------------------------------------------------------------------------
# Tests – _build_auth_failure_finding
# ---------------------------------------------------------------------------


class TestBuildAuthFailureFinding:
    def test_category_is_auth_failure(self):
        tc = _tc(test_type="auth_none")
        finding = _build_auth_failure_finding(tc, 200, {})
        assert finding.category == FindingCategory.AUTH_FAILURE

    def test_severity_is_critical(self):
        tc = _tc(test_type="auth_none")
        finding = _build_auth_failure_finding(tc, 200, {})
        assert finding.severity == Severity.CRITICAL

    def test_authz_title(self):
        tc = _tc(test_type="authz_insufficient")
        finding = _build_auth_failure_finding(tc, 200, {})
        assert "Authorization bypass" in finding.title

    def test_auth_none_title(self):
        tc = _tc(test_type="auth_none")
        finding = _build_auth_failure_finding(tc, 200, {})
        assert "Missing authentication" in finding.title


# ---------------------------------------------------------------------------
# Tests – _is_auth_bypass
# ---------------------------------------------------------------------------


class TestIsAuthBypass:
    def test_auth_none_200_is_bypass(self):
        tc = _tc(test_type="auth_none")
        assert _is_auth_bypass(tc, 200) is True

    def test_auth_none_401_is_not_bypass(self):
        tc = _tc(test_type="auth_none")
        assert _is_auth_bypass(tc, 401) is False

    def test_auth_invalid_200_is_bypass(self):
        tc = _tc(test_type="auth_invalid")
        assert _is_auth_bypass(tc, 200) is True

    def test_auth_invalid_401_is_not_bypass(self):
        tc = _tc(test_type="auth_invalid")
        assert _is_auth_bypass(tc, 401) is False

    def test_authz_200_is_bypass(self):
        tc = _tc(test_type="authz_insufficient")
        assert _is_auth_bypass(tc, 200) is True

    def test_authz_403_is_not_bypass(self):
        tc = _tc(test_type="authz_insufficient")
        assert _is_auth_bypass(tc, 403) is False

    def test_authz_500_is_not_bypass(self):
        tc = _tc(test_type="authz_insufficient")
        assert _is_auth_bypass(tc, 500) is False


# ---------------------------------------------------------------------------
# Tests – _classify_response
# ---------------------------------------------------------------------------


class TestClassifyResponse:
    def test_server_error_produces_finding(self):
        tc = _tc()
        resp = FakeResponse(500, {"error": "internal"})
        findings = _classify_response(tc, resp)
        assert any(f.category == FindingCategory.API_SERVER_ERROR for f in findings)

    def test_200_no_sensitive_no_findings(self):
        tc = _tc()
        resp = FakeResponse(200, {"name": "Alice"})
        findings = _classify_response(tc, resp)
        assert findings == []

    def test_200_with_sensitive_data_produces_leak(self):
        tc = _tc()
        resp = FakeResponse(200, {"name": "Alice", "password": "secret"})
        findings = _classify_response(tc, resp)
        assert any(f.category == FindingCategory.API_DATA_LEAK for f in findings)

    def test_auth_none_200_produces_auth_failure(self):
        tc = _tc(test_type="auth_none")
        resp = FakeResponse(200, {"ok": True})
        findings = _classify_response(tc, resp)
        assert any(f.category == FindingCategory.AUTH_FAILURE for f in findings)

    def test_auth_none_401_no_auth_failure(self):
        tc = _tc(test_type="auth_none")
        resp = FakeResponse(401, {"error": "unauthorized"})
        findings = _classify_response(tc, resp)
        assert not any(f.category == FindingCategory.AUTH_FAILURE for f in findings)

    def test_500_with_sensitive_data_produces_both(self):
        tc = _tc()
        resp = FakeResponse(500, {"error": "crash", "token": "abc"})
        findings = _classify_response(tc, resp)
        categories = {f.category for f in findings}
        assert FindingCategory.API_SERVER_ERROR in categories
        assert FindingCategory.API_DATA_LEAK in categories

    def test_non_json_response_no_leak(self):
        tc = _tc()
        resp = FakeResponse(200, "plain text response")
        findings = _classify_response(tc, resp)
        assert findings == []

    def test_expected_schema_suppresses_leak(self):
        ep = _ep(response_schema={"properties": {"token": {"type": "string"}}})
        tc = _tc(endpoint=ep)
        resp = FakeResponse(200, {"token": "abc123"})
        findings = _classify_response(tc, resp)
        assert not any(f.category == FindingCategory.API_DATA_LEAK for f in findings)


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

from hypothesis import given, settings
from hypothesis import strategies as st


# ---------------------------------------------------------------------------
# Property 14: Server error status code classification
# Feature: autoqa-secops-agent, Property 14: Server error status code classification
# Validates: Requirements 6.4
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(status_code=st.integers(min_value=100, max_value=599))
def test_property_14_server_error_status_code_classification(status_code: int):
    """**Validates: Requirements 6.4**

    For any HTTP status code, the classification function SHALL flag it as a
    server error finding if and only if the status code is in the range 500–599.
    """
    result = classify_status_code(status_code)
    if 500 <= status_code <= 599:
        assert result is True, (
            f"Status code {status_code} should be classified as a server error"
        )
    else:
        assert result is False, (
            f"Status code {status_code} should NOT be classified as a server error"
        )


# ---------------------------------------------------------------------------
# Property 15: Sensitive data leak detection
# Feature: autoqa-secops-agent, Property 15: Sensitive data leak detection
# Validates: Requirements 6.5
# ---------------------------------------------------------------------------

_SENSITIVE_FIELD_NAMES = [
    "password", "passwd", "token", "secret", "ssn", "social_security",
    "credit_card", "card_number", "cvv", "api_key", "apikey", "private_key",
]

_SAFE_FIELD_NAMES = [
    "name", "email", "age", "city", "country", "status", "id",
    "created_at", "updated_at", "title", "description",
]


def _safe_field_name():
    """Strategy for a non-sensitive field name."""
    return st.sampled_from(_SAFE_FIELD_NAMES)


def _sensitive_field_name():
    """Strategy for a known sensitive field name."""
    return st.sampled_from(_SENSITIVE_FIELD_NAMES)


def _field_value():
    """Strategy for a simple field value."""
    return st.one_of(
        st.text(max_size=20),
        st.integers(),
        st.booleans(),
    )


@settings(max_examples=100)
@given(
    sensitive_fields=st.lists(
        _sensitive_field_name(), min_size=1, max_size=4, unique=True
    ),
    safe_fields=st.lists(
        _safe_field_name(), min_size=0, max_size=4, unique=True
    ),
    include_in_schema=st.booleans(),
)
def test_property_15_sensitive_data_leak_detection(
    sensitive_fields: list[str],
    safe_fields: list[str],
    include_in_schema: bool,
):
    """**Validates: Requirements 6.5**

    For any API response body, the detection function SHALL flag the response
    as a potential data leak if it contains fields matching known sensitive
    field patterns that are not in the expected response schema.
    """
    # Build response body with both sensitive and safe fields
    body = {field: "value" for field in sensitive_fields}
    body.update({field: "value" for field in safe_fields})

    if include_in_schema:
        # Sensitive fields ARE in the expected schema → should NOT be flagged
        schema = {"properties": {field: {"type": "string"} for field in sensitive_fields}}
        result = detect_sensitive_data(body, expected_schema=schema)
        for field in sensitive_fields:
            assert field not in result, (
                f"Field '{field}' is in expected schema and should not be flagged"
            )
    else:
        # Sensitive fields are NOT in the expected schema → should be flagged
        schema = {"properties": {field: {"type": "string"} for field in safe_fields}}
        result = detect_sensitive_data(body, expected_schema=schema)
        for field in sensitive_fields:
            assert field in result, (
                f"Field '{field}' is sensitive and not in schema; should be flagged"
            )

    # Safe fields should never be flagged regardless of schema
    for field in safe_fields:
        assert field not in result if not include_in_schema else field not in result, (
            f"Safe field '{field}' should never be flagged as sensitive"
        )
