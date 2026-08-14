"""Unit tests for the API test case generator."""

from __future__ import annotations

from autoqa_secops.agents.api.test_generator import (
    APITestCase,
    generate_test_cases,
    _generate_valid_payload,
    _generate_missing_field_payloads,
    _generate_wrong_type_payloads,
    _generate_boundary_payloads,
    _generate_oversized_payloads,
    _generate_auth_test_cases,
    _generate_authz_test_cases,
    _has_authz_controls,
)
from autoqa_secops.models.core import Endpoint, EndpointCatalog


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ep(
    url: str = "/api/users",
    method: str = "POST",
    parameters: list[dict] | None = None,
    requires_auth: bool = False,
    response_schema: dict | None = None,
) -> Endpoint:
    if parameters is None:
        parameters = [
            {"name": "name", "type": "string", "required": True},
            {"name": "age", "type": "integer", "required": True},
        ]
    return Endpoint(
        url=url,
        method=method,
        parameters=parameters,
        requires_auth=requires_auth,
        response_schema=response_schema,
    )


def _catalog(*endpoints: Endpoint) -> EndpointCatalog:
    return EndpointCatalog(endpoints=list(endpoints), deduplicated=True)


# ---------------------------------------------------------------------------
# Tests – APITestCase dataclass
# ---------------------------------------------------------------------------


class TestAPITestCaseDataclass:
    def test_fields_present(self):
        ep = _ep()
        tc = APITestCase(
            test_id="t1",
            endpoint=ep,
            payload={"name": "Alice"},
            test_type="valid",
            expected_behavior="Should return 200",
        )
        assert tc.test_id == "t1"
        assert tc.endpoint is ep
        assert tc.payload == {"name": "Alice"}
        assert tc.test_type == "valid"
        assert tc.expected_behavior == "Should return 200"
        assert tc.headers == {}

    def test_custom_headers(self):
        tc = APITestCase(
            test_id="t2",
            endpoint=_ep(),
            payload=None,
            test_type="auth_none",
            expected_behavior="Should return 401",
            headers={"X-Custom": "val"},
        )
        assert tc.headers == {"X-Custom": "val"}

    def test_none_payload(self):
        tc = APITestCase(
            test_id="t3",
            endpoint=_ep(),
            payload=None,
            test_type="valid",
            expected_behavior="ok",
        )
        assert tc.payload is None


# ---------------------------------------------------------------------------
# Tests – valid payload generation
# ---------------------------------------------------------------------------


class TestValidPayload:
    def test_generates_values_for_all_params(self):
        ep = _ep()
        payload = _generate_valid_payload(ep)
        assert "name" in payload
        assert "age" in payload

    def test_string_param_gets_string(self):
        ep = _ep(parameters=[{"name": "title", "type": "string"}])
        payload = _generate_valid_payload(ep)
        assert isinstance(payload["title"], str)

    def test_integer_param_gets_int(self):
        ep = _ep(parameters=[{"name": "count", "type": "integer"}])
        payload = _generate_valid_payload(ep)
        assert isinstance(payload["count"], int)

    def test_schema_type_extraction(self):
        ep = _ep(parameters=[{"name": "val", "schema": {"type": "boolean"}}])
        payload = _generate_valid_payload(ep)
        assert isinstance(payload["val"], bool)

    def test_empty_params(self):
        ep = _ep(parameters=[])
        payload = _generate_valid_payload(ep)
        assert payload == {}


# ---------------------------------------------------------------------------
# Tests – missing field payloads
# ---------------------------------------------------------------------------


class TestMissingFieldPayloads:
    def test_one_payload_per_required_field(self):
        ep = _ep()  # 2 required params
        results = _generate_missing_field_payloads(ep)
        assert len(results) == 2

    def test_field_actually_missing(self):
        ep = _ep(parameters=[
            {"name": "a", "type": "string", "required": True},
            {"name": "b", "type": "integer", "required": True},
        ])
        results = _generate_missing_field_payloads(ep)
        payloads = [r[0] for r in results]
        # One payload missing 'a', one missing 'b'
        assert any("a" not in p for p in payloads)
        assert any("b" not in p for p in payloads)

    def test_no_required_treats_all_as_required(self):
        ep = _ep(parameters=[
            {"name": "x", "type": "string"},
            {"name": "y", "type": "integer"},
        ])
        results = _generate_missing_field_payloads(ep)
        assert len(results) == 2


# ---------------------------------------------------------------------------
# Tests – wrong type payloads
# ---------------------------------------------------------------------------


class TestWrongTypePayloads:
    def test_one_payload_per_param(self):
        ep = _ep()
        results = _generate_wrong_type_payloads(ep)
        assert len(results) == 2

    def test_string_gets_non_string(self):
        ep = _ep(parameters=[{"name": "name", "type": "string"}])
        results = _generate_wrong_type_payloads(ep)
        assert len(results) == 1
        payload = results[0][0]
        assert not isinstance(payload["name"], str)

    def test_integer_gets_non_integer(self):
        ep = _ep(parameters=[{"name": "count", "type": "integer"}])
        results = _generate_wrong_type_payloads(ep)
        payload = results[0][0]
        assert isinstance(payload["count"], str)


# ---------------------------------------------------------------------------
# Tests – boundary payloads
# ---------------------------------------------------------------------------


class TestBoundaryPayloads:
    def test_generates_boundary_values(self):
        ep = _ep(parameters=[{"name": "val", "type": "string"}])
        results = _generate_boundary_payloads(ep)
        assert len(results) >= 1

    def test_integer_boundaries(self):
        ep = _ep(parameters=[{"name": "n", "type": "integer"}])
        results = _generate_boundary_payloads(ep)
        values = [r[0]["n"] for r in results]
        assert 0 in values
        assert -1 in values


# ---------------------------------------------------------------------------
# Tests – oversized payloads
# ---------------------------------------------------------------------------


class TestOversizedPayloads:
    def test_generates_oversized(self):
        ep = _ep(parameters=[{"name": "data", "type": "string"}])
        results = _generate_oversized_payloads(ep)
        assert len(results) >= 1
        payload = results[0][0]
        assert len(payload["data"]) >= 100_000

    def test_integer_oversized(self):
        ep = _ep(parameters=[{"name": "n", "type": "integer"}])
        results = _generate_oversized_payloads(ep)
        assert len(results) >= 1
        assert results[0][0]["n"] >= 2**63


# ---------------------------------------------------------------------------
# Tests – auth test cases
# ---------------------------------------------------------------------------


class TestAuthTestCases:
    def test_generates_no_cred_and_invalid_cred(self):
        ep = _ep(requires_auth=True)
        cases = _generate_auth_test_cases(ep)
        types = {c.test_type for c in cases}
        assert "auth_none" in types
        assert "auth_invalid" in types

    def test_no_cred_has_empty_headers(self):
        ep = _ep(requires_auth=True)
        cases = _generate_auth_test_cases(ep)
        none_case = [c for c in cases if c.test_type == "auth_none"][0]
        assert none_case.headers == {}

    def test_invalid_cred_has_auth_header(self):
        ep = _ep(requires_auth=True)
        cases = _generate_auth_test_cases(ep)
        invalid_case = [c for c in cases if c.test_type == "auth_invalid"][0]
        assert "Authorization" in invalid_case.headers


# ---------------------------------------------------------------------------
# Tests – authz test cases
# ---------------------------------------------------------------------------


class TestAuthzTestCases:
    def test_generates_insufficient_privilege(self):
        ep = _ep(requires_auth=True)
        cases = _generate_authz_test_cases(ep)
        assert len(cases) == 1
        assert cases[0].test_type == "authz_insufficient"

    def test_has_low_privilege_header(self):
        ep = _ep(requires_auth=True)
        cases = _generate_authz_test_cases(ep)
        assert "Authorization" in cases[0].headers


# ---------------------------------------------------------------------------
# Tests – _has_authz_controls
# ---------------------------------------------------------------------------


class TestHasAuthzControls:
    def test_no_auth_means_no_authz(self):
        ep = _ep(requires_auth=False)
        assert _has_authz_controls(ep) is False

    def test_auth_endpoint_defaults_to_authz(self):
        ep = _ep(requires_auth=True)
        assert _has_authz_controls(ep) is True

    def test_role_param_detected(self):
        ep = _ep(
            requires_auth=True,
            parameters=[{"name": "role_id", "type": "string"}],
        )
        assert _has_authz_controls(ep) is True


# ---------------------------------------------------------------------------
# Tests – generate_test_cases (integration)
# ---------------------------------------------------------------------------


class TestGenerateTestCases:
    def test_empty_catalog(self):
        catalog = _catalog()
        cases = generate_test_cases(catalog)
        assert cases == []

    def test_single_endpoint_generates_multiple_types(self):
        ep = _ep()
        catalog = _catalog(ep)
        cases = generate_test_cases(catalog)
        types = {c.test_type for c in cases}
        assert "valid" in types
        assert "invalid_missing" in types
        assert "invalid_type" in types
        assert "boundary" in types
        assert "oversized" in types

    def test_auth_endpoint_generates_auth_cases(self):
        ep = _ep(requires_auth=True)
        catalog = _catalog(ep)
        cases = generate_test_cases(catalog)
        types = {c.test_type for c in cases}
        assert "auth_none" in types
        assert "auth_invalid" in types
        assert "authz_insufficient" in types

    def test_no_auth_endpoint_skips_auth_cases(self):
        ep = _ep(requires_auth=False)
        catalog = _catalog(ep)
        cases = generate_test_cases(catalog)
        types = {c.test_type for c in cases}
        assert "auth_none" not in types
        assert "auth_invalid" not in types

    def test_all_cases_have_unique_ids(self):
        ep = _ep(requires_auth=True)
        catalog = _catalog(ep)
        cases = generate_test_cases(catalog)
        ids = [c.test_id for c in cases]
        assert len(ids) == len(set(ids))

    def test_all_cases_reference_correct_endpoint(self):
        ep = _ep()
        catalog = _catalog(ep)
        cases = generate_test_cases(catalog)
        for c in cases:
            assert c.endpoint is ep

    def test_multiple_endpoints(self):
        ep1 = _ep(url="/api/users", method="GET", parameters=[])
        ep2 = _ep(url="/api/items", method="POST")
        catalog = _catalog(ep1, ep2)
        cases = generate_test_cases(catalog)
        urls = {c.endpoint.url for c in cases}
        assert "/api/users" in urls
        assert "/api/items" in urls

    def test_endpoint_no_params_still_generates_valid(self):
        ep = _ep(parameters=[])
        catalog = _catalog(ep)
        cases = generate_test_cases(catalog)
        assert any(c.test_type == "valid" for c in cases)


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

from hypothesis import given, settings, assume
from hypothesis import strategies as st


# ---------------------------------------------------------------------------
# Helpers for property tests
# ---------------------------------------------------------------------------

_PARAM_TYPES = ["string", "integer", "number", "boolean", "array", "object"]


def _param_strategy(required: bool | None = None):
    """Strategy for a single endpoint parameter dict."""
    name = st.text(
        alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd"), whitelist_characters="_"),
        min_size=1,
        max_size=20,
    )
    ptype = st.sampled_from(_PARAM_TYPES)
    if required is None:
        req = st.booleans()
    else:
        req = st.just(required)
    return st.fixed_dictionaries({"name": name, "type": ptype, "required": req})


def _endpoint_with_required_fields(min_fields: int = 1, max_fields: int = 5):
    """Strategy for an Endpoint with 1–5 required fields of various types."""
    return st.builds(
        Endpoint,
        url=st.just("/api/test"),
        method=st.just("POST"),
        parameters=st.lists(
            _param_strategy(required=True),
            min_size=min_fields,
            max_size=max_fields,
        ),
        requires_auth=st.just(False),
        response_schema=st.just(None),
    )


# ---------------------------------------------------------------------------
# Property 13: Invalid payload mutation coverage
# Feature: autoqa-secops-agent, Property 13: Invalid payload mutation coverage
# Validates: Requirements 6.2
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(endpoint=_endpoint_with_required_fields(min_fields=1, max_fields=5))
def test_property_13_invalid_payload_mutation_coverage(endpoint: Endpoint):
    """**Validates: Requirements 6.2**

    For any endpoint schema with required fields and typed parameters, the
    mutation generator SHALL produce payloads with missing required fields,
    incorrect data types, boundary values, and oversized inputs.
    """
    # All parameters are required in this strategy
    required_params = [p for p in endpoint.parameters if p.get("required", False)]
    assume(len(required_params) >= 1)

    # Missing required fields
    missing_results = _generate_missing_field_payloads(endpoint)
    assert len(missing_results) >= 1, "Must produce at least one missing-field payload"
    missing_payloads = [r[0] for r in missing_results]
    required_names = {p["name"] for p in required_params}
    # Each required field must be absent in at least one payload
    for name in required_names:
        assert any(name not in payload for payload in missing_payloads), (
            f"No payload with missing required field '{name}'"
        )

    # Incorrect types
    wrong_type_results = _generate_wrong_type_payloads(endpoint)
    assert len(wrong_type_results) >= 1, "Must produce at least one wrong-type payload"
    for payload, _desc in wrong_type_results:
        # Each wrong-type payload must still contain all parameter names
        for param in endpoint.parameters:
            assert param["name"] in payload

    # Boundary values
    boundary_results = _generate_boundary_payloads(endpoint)
    assert len(boundary_results) >= 1, "Must produce at least one boundary-value payload"

    # Oversized inputs
    oversized_results = _generate_oversized_payloads(endpoint)
    assert len(oversized_results) >= 1, "Must produce at least one oversized payload"
    for payload, _desc in oversized_results:
        # At least one field in the oversized payload must be large
        has_oversized = False
        for param in endpoint.parameters:
            val = payload.get(param["name"])
            ptype = param.get("type", "string")
            if ptype == "string" and isinstance(val, str) and len(val) >= 100_000:
                has_oversized = True
            elif ptype == "integer" and isinstance(val, int) and val >= 2**63:
                has_oversized = True
            elif ptype == "array" and isinstance(val, list) and len(val) >= 1_000:
                has_oversized = True
        assert has_oversized, "Oversized payload must contain at least one oversized value"


# ---------------------------------------------------------------------------
# Property 16: Auth/authz test case generation
# Feature: autoqa-secops-agent, Property 16: Auth/authz test case generation
# Validates: Requirements 6.6, 6.7
# ---------------------------------------------------------------------------


def _authenticated_endpoint_strategy():
    """Strategy for an authenticated endpoint (requires_auth=True)."""
    return st.builds(
        Endpoint,
        url=st.just("/api/secure"),
        method=st.sampled_from(["GET", "POST", "PUT", "DELETE"]),
        parameters=st.lists(
            _param_strategy(),
            min_size=0,
            max_size=4,
        ),
        requires_auth=st.just(True),
        response_schema=st.just(None),
    )


@settings(max_examples=100)
@given(endpoint=_authenticated_endpoint_strategy())
def test_property_16_auth_authz_test_case_generation(endpoint: Endpoint):
    """**Validates: Requirements 6.6, 6.7**

    For any authenticated endpoint, the test case generator SHALL produce at
    least one no-credential variant and one invalid-credential variant. For
    any endpoint with authorization controls, it SHALL additionally produce
    at least one insufficient-privilege variant.
    """
    # Auth test cases
    auth_cases = _generate_auth_test_cases(endpoint)
    auth_types = {c.test_type for c in auth_cases}

    assert "auth_none" in auth_types, (
        "Must produce at least one no-credential (auth_none) variant"
    )
    assert "auth_invalid" in auth_types, (
        "Must produce at least one invalid-credential (auth_invalid) variant"
    )

    # No-credential variant must have empty headers
    none_cases = [c for c in auth_cases if c.test_type == "auth_none"]
    assert len(none_cases) >= 1
    assert none_cases[0].headers == {}, "auth_none case must have empty headers"

    # Invalid-credential variant must carry an Authorization header
    invalid_cases = [c for c in auth_cases if c.test_type == "auth_invalid"]
    assert len(invalid_cases) >= 1
    assert "Authorization" in invalid_cases[0].headers, (
        "auth_invalid case must include an Authorization header"
    )

    # Authz test cases (all authenticated endpoints have authz controls by default)
    if _has_authz_controls(endpoint):
        authz_cases = _generate_authz_test_cases(endpoint)
        authz_types = {c.test_type for c in authz_cases}
        assert "authz_insufficient" in authz_types, (
            "Must produce at least one insufficient-privilege (authz_insufficient) variant"
        )
        insuf_cases = [c for c in authz_cases if c.test_type == "authz_insufficient"]
        assert len(insuf_cases) >= 1
        assert "Authorization" in insuf_cases[0].headers, (
            "authz_insufficient case must include an Authorization header"
        )
