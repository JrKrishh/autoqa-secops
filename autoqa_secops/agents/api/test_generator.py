"""API test case generation from an endpoint catalog.

Generates valid, invalid (missing fields, wrong types, boundary, oversized),
and edge-case payloads for each endpoint.  Uses template-based generation
with an LLM placeholder for future enhancement.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from autoqa_secops.models.core import Endpoint, EndpointCatalog

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class APITestCase:
    """A single API test case to execute against an endpoint."""

    test_id: str
    endpoint: Endpoint
    payload: Optional[dict[str, Any]]
    test_type: str  # "valid", "invalid_missing", "invalid_type", "boundary", "oversized", "auth_none", "auth_invalid", "authz_insufficient"
    expected_behavior: str  # human-readable description of expected outcome
    headers: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Sensitive-field patterns (shared with executor)
# ---------------------------------------------------------------------------

SENSITIVE_PATTERNS: list[str] = [
    "password",
    "passwd",
    "token",
    "secret",
    "ssn",
    "social_security",
    "credit_card",
    "card_number",
    "cvv",
    "api_key",
    "apikey",
    "private_key",
]


# ---------------------------------------------------------------------------
# Template-based payload generators
# ---------------------------------------------------------------------------

# Type → sample valid value mapping
_TYPE_SAMPLES: dict[str, Any] = {
    "string": "test_value",
    "integer": 42,
    "number": 3.14,
    "boolean": True,
    "array": [1, 2, 3],
    "object": {"key": "value"},
}

_BOUNDARY_VALUES: dict[str, list[Any]] = {
    "string": ["", "a" * 255],
    "integer": [0, -1, 2**31 - 1, -(2**31)],
    "number": [0.0, -0.001, 1e308],
    "boolean": [True, False],
    "array": [[], list(range(100))],
    "object": [{}, {"k" + str(i): i for i in range(50)}],
}

_WRONG_TYPE_VALUES: dict[str, Any] = {
    "string": 12345,
    "integer": "not_a_number",
    "number": "not_a_number",
    "boolean": "not_a_bool",
    "array": "not_an_array",
    "object": "not_an_object",
}

_OVERSIZED_VALUES: dict[str, Any] = {
    "string": "x" * 100_000,
    "integer": 2**63,
    "number": 1e309,
    "array": list(range(10_000)),
    "object": {"k" + str(i): "v" * 1000 for i in range(100)},
}


def _param_type(param: dict) -> str:
    """Extract the type string from a parameter dict, defaulting to 'string'."""
    schema = param.get("schema", {})
    return schema.get("type", param.get("type", "string"))


def _is_required(param: dict) -> bool:
    """Check whether a parameter is marked as required."""
    return param.get("required", False)


# ---------------------------------------------------------------------------
# Per-endpoint generators
# ---------------------------------------------------------------------------


def _generate_valid_payload(endpoint: Endpoint) -> dict[str, Any]:
    """Build a valid payload using sample values for each parameter."""
    payload: dict[str, Any] = {}
    for param in endpoint.parameters:
        name = param.get("name", "unknown")
        ptype = _param_type(param)
        payload[name] = _TYPE_SAMPLES.get(ptype, "test_value")
    return payload


def _generate_missing_field_payloads(endpoint: Endpoint) -> list[tuple[dict[str, Any], str]]:
    """Generate payloads with each required field removed in turn."""
    required_params = [p for p in endpoint.parameters if _is_required(p)]
    if not required_params:
        # If no explicit required fields, treat all params as required
        required_params = endpoint.parameters

    results: list[tuple[dict[str, Any], str]] = []
    base = _generate_valid_payload(endpoint)

    for param in required_params:
        name = param.get("name", "unknown")
        payload = {k: v for k, v in base.items() if k != name}
        results.append((payload, f"Missing required field: {name}"))

    return results


def _generate_wrong_type_payloads(endpoint: Endpoint) -> list[tuple[dict[str, Any], str]]:
    """Generate payloads with wrong types for each parameter."""
    results: list[tuple[dict[str, Any], str]] = []
    base = _generate_valid_payload(endpoint)

    for param in endpoint.parameters:
        name = param.get("name", "unknown")
        ptype = _param_type(param)
        wrong_val = _WRONG_TYPE_VALUES.get(ptype, 99999)
        payload = {**base, name: wrong_val}
        results.append((payload, f"Wrong type for field '{name}': expected {ptype}"))

    return results


def _generate_boundary_payloads(endpoint: Endpoint) -> list[tuple[dict[str, Any], str]]:
    """Generate payloads with boundary values for each parameter."""
    results: list[tuple[dict[str, Any], str]] = []
    base = _generate_valid_payload(endpoint)

    for param in endpoint.parameters:
        name = param.get("name", "unknown")
        ptype = _param_type(param)
        for bval in _BOUNDARY_VALUES.get(ptype, []):
            payload = {**base, name: bval}
            results.append((payload, f"Boundary value for '{name}': {repr(bval)[:60]}"))

    return results


def _generate_oversized_payloads(endpoint: Endpoint) -> list[tuple[dict[str, Any], str]]:
    """Generate payloads with oversized values for each parameter."""
    results: list[tuple[dict[str, Any], str]] = []
    base = _generate_valid_payload(endpoint)

    for param in endpoint.parameters:
        name = param.get("name", "unknown")
        ptype = _param_type(param)
        oversized = _OVERSIZED_VALUES.get(ptype)
        if oversized is not None:
            payload = {**base, name: oversized}
            results.append((payload, f"Oversized value for '{name}'"))

    return results


def _generate_auth_test_cases(endpoint: Endpoint) -> list[APITestCase]:
    """Generate auth test cases for authenticated endpoints."""
    cases: list[APITestCase] = []
    payload = _generate_valid_payload(endpoint)

    # No credentials
    cases.append(
        APITestCase(
            test_id=str(uuid.uuid4()),
            endpoint=endpoint,
            payload=payload,
            test_type="auth_none",
            expected_behavior="Should return 401 Unauthorized when no credentials provided",
            headers={},
        )
    )

    # Invalid credentials
    cases.append(
        APITestCase(
            test_id=str(uuid.uuid4()),
            endpoint=endpoint,
            payload=payload,
            test_type="auth_invalid",
            expected_behavior="Should return 401 Unauthorized with invalid credentials",
            headers={"Authorization": "Bearer invalid_token_12345"},
        )
    )

    return cases


def _generate_authz_test_cases(endpoint: Endpoint) -> list[APITestCase]:
    """Generate authorization test cases for endpoints with authz controls."""
    payload = _generate_valid_payload(endpoint)

    return [
        APITestCase(
            test_id=str(uuid.uuid4()),
            endpoint=endpoint,
            payload=payload,
            test_type="authz_insufficient",
            expected_behavior="Should return 403 Forbidden with insufficient privileges",
            headers={"Authorization": "Bearer low_privilege_token"},
        )
    ]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_test_cases(catalog: EndpointCatalog) -> list[APITestCase]:
    """Generate API test cases for every endpoint in the catalog.

    For each endpoint, generates:
    - Valid payloads based on parameter types/schemas
    - Invalid payloads: missing required fields, wrong types, boundary
      values, oversized inputs
    - Auth test cases (no-credential, invalid-credential) for
      authenticated endpoints
    - Authz test cases (insufficient-privilege) for authorization-
      controlled endpoints

    Uses template-based generation.  An LLM placeholder is available
    for future enhancement.

    Parameters
    ----------
    catalog:
        The endpoint catalog to generate test cases for.

    Returns
    -------
    list[APITestCase]
        Generated test cases.
    """
    # Try LLM first, fall back to templates
    cases = _try_llm_generation(catalog)
    if cases is None:
        cases = _template_generation(catalog)
    return cases


def _try_llm_generation(catalog: EndpointCatalog) -> list[APITestCase] | None:
    """Placeholder for LLM-based test case generation.

    Returns ``None`` to signal fallback to template-based generation.
    """
    logger.debug("LLM test-case generation not available; falling back to templates.")
    return None


def _template_generation(catalog: EndpointCatalog) -> list[APITestCase]:
    """Generate test cases using template-based heuristics."""
    cases: list[APITestCase] = []

    for endpoint in catalog.endpoints:
        # 1. Valid payload
        valid_payload = _generate_valid_payload(endpoint)
        cases.append(
            APITestCase(
                test_id=str(uuid.uuid4()),
                endpoint=endpoint,
                payload=valid_payload,
                test_type="valid",
                expected_behavior="Should return a successful response (2xx)",
            )
        )

        # 2. Missing required fields
        for payload, desc in _generate_missing_field_payloads(endpoint):
            cases.append(
                APITestCase(
                    test_id=str(uuid.uuid4()),
                    endpoint=endpoint,
                    payload=payload,
                    test_type="invalid_missing",
                    expected_behavior=f"Should return 4xx error. {desc}",
                )
            )

        # 3. Wrong types
        for payload, desc in _generate_wrong_type_payloads(endpoint):
            cases.append(
                APITestCase(
                    test_id=str(uuid.uuid4()),
                    endpoint=endpoint,
                    payload=payload,
                    test_type="invalid_type",
                    expected_behavior=f"Should return 4xx error. {desc}",
                )
            )

        # 4. Boundary values
        for payload, desc in _generate_boundary_payloads(endpoint):
            cases.append(
                APITestCase(
                    test_id=str(uuid.uuid4()),
                    endpoint=endpoint,
                    payload=payload,
                    test_type="boundary",
                    expected_behavior=f"Should handle gracefully. {desc}",
                )
            )

        # 5. Oversized inputs
        for payload, desc in _generate_oversized_payloads(endpoint):
            cases.append(
                APITestCase(
                    test_id=str(uuid.uuid4()),
                    endpoint=endpoint,
                    payload=payload,
                    test_type="oversized",
                    expected_behavior=f"Should return 4xx error or handle gracefully. {desc}",
                )
            )

        # 6. Auth test cases
        if endpoint.requires_auth:
            cases.extend(_generate_auth_test_cases(endpoint))

        # 7. Authz test cases (endpoints with authorization params/config)
        if _has_authz_controls(endpoint):
            cases.extend(_generate_authz_test_cases(endpoint))

    return cases


def _has_authz_controls(endpoint: Endpoint) -> bool:
    """Determine if an endpoint has authorization controls.

    Checks for authorization-related parameters or response schema
    indicators.  Endpoints that require auth are assumed to also have
    authz controls.
    """
    if not endpoint.requires_auth:
        return False

    # Check for role/permission parameters
    for param in endpoint.parameters:
        name = param.get("name", "").lower()
        if any(kw in name for kw in ("role", "permission", "scope", "privilege")):
            return True

    # Default: authenticated endpoints are assumed to have authz
    return True
