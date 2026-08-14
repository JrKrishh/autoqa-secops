"""API test case execution and finding classification.

Sends generated test cases to endpoints via httpx, classifies responses
(server errors, sensitive data leaks, auth/authz failures), and returns
findings.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx

from autoqa_secops.models.core import Endpoint, Finding
from autoqa_secops.models.enums import FindingCategory, Severity

from .test_generator import APITestCase, SENSITIVE_PATTERNS

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Sensitive data detection
# ---------------------------------------------------------------------------

# Compiled regex patterns for sensitive field names.
# Uses a simple substring match (case-insensitive) so that compound names
# like "access_token", "password_hash", "client_secret" are detected.
_SENSITIVE_RE = re.compile(
    "|".join(re.escape(p) for p in SENSITIVE_PATTERNS),
    re.IGNORECASE,
)


def classify_status_code(status_code: int) -> bool:
    """Return ``True`` if the status code is a server error (500-599)."""
    return 500 <= status_code <= 599


def detect_sensitive_data(
    response_body: Any,
    expected_schema: Optional[dict] = None,
) -> list[str]:
    """Detect sensitive field names in a response body.

    Walks the response body (dict or nested dicts/lists) and returns
    field names that match known sensitive patterns and are NOT present
    in the expected response schema.

    Parameters
    ----------
    response_body:
        The parsed JSON response body.
    expected_schema:
        Optional expected response schema.  Fields listed in the schema's
        ``properties`` are considered intentional and are not flagged.

    Returns
    -------
    list[str]
        Names of sensitive fields found in the response.
    """
    expected_fields: set[str] = set()
    if expected_schema and "properties" in expected_schema:
        expected_fields = set(expected_schema["properties"].keys())

    found: list[str] = []
    _walk_for_sensitive(response_body, expected_fields, found)
    return found


def _walk_for_sensitive(
    obj: Any,
    expected_fields: set[str],
    found: list[str],
) -> None:
    """Recursively walk a JSON-like structure looking for sensitive keys."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key.lower() not in {f.lower() for f in expected_fields}:
                if _SENSITIVE_RE.search(key):
                    found.append(key)
            _walk_for_sensitive(value, expected_fields, found)
    elif isinstance(obj, list):
        for item in obj:
            _walk_for_sensitive(item, expected_fields, found)


# ---------------------------------------------------------------------------
# Finding builders
# ---------------------------------------------------------------------------


def _build_server_error_finding(
    test_case: APITestCase,
    status_code: int,
    response_body: Any,
) -> Finding:
    """Create a Finding for a server error response."""
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.API_SERVER_ERROR,
        severity=Severity.HIGH,
        title=f"Server error {status_code} on {test_case.endpoint.method} {test_case.endpoint.url}",
        description=(
            f"Endpoint returned HTTP {status_code} for test type "
            f"'{test_case.test_type}'. This indicates an unhandled server-side error."
        ),
        evidence={
            "test_case_id": test_case.test_id,
            "test_type": test_case.test_type,
            "request_url": test_case.endpoint.url,
            "request_method": test_case.endpoint.method,
            "request_payload": test_case.payload,
            "status_code": status_code,
            "response_body": _truncate(response_body),
        },
        source_agent="api",
        affected_component=test_case.endpoint.url,
    )


def _build_data_leak_finding(
    test_case: APITestCase,
    sensitive_fields: list[str],
    response_body: Any,
) -> Finding:
    """Create a Finding for sensitive data detected in a response."""
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.API_DATA_LEAK,
        severity=Severity.MEDIUM,
        title=f"Potential data leak on {test_case.endpoint.method} {test_case.endpoint.url}",
        description=(
            f"Response contains sensitive fields not in expected schema: "
            f"{', '.join(sensitive_fields)}. These may expose confidential data."
        ),
        evidence={
            "test_case_id": test_case.test_id,
            "test_type": test_case.test_type,
            "request_url": test_case.endpoint.url,
            "request_method": test_case.endpoint.method,
            "sensitive_fields": sensitive_fields,
            "response_body": _truncate(response_body),
        },
        source_agent="api",
        affected_component=test_case.endpoint.url,
    )


def _build_auth_failure_finding(
    test_case: APITestCase,
    status_code: int,
    response_body: Any,
) -> Finding:
    """Create a Finding when an auth/authz test unexpectedly succeeds."""
    if test_case.test_type == "authz_insufficient":
        title = f"Authorization bypass on {test_case.endpoint.method} {test_case.endpoint.url}"
        desc = (
            f"Endpoint returned {status_code} (expected 403) when accessed "
            f"with insufficient privileges. Authorization may not be enforced."
        )
    elif test_case.test_type == "auth_none":
        title = f"Missing authentication on {test_case.endpoint.method} {test_case.endpoint.url}"
        desc = (
            f"Endpoint returned {status_code} (expected 401) when accessed "
            f"without credentials. Authentication may not be enforced."
        )
    else:
        title = f"Auth failure on {test_case.endpoint.method} {test_case.endpoint.url}"
        desc = (
            f"Endpoint returned {status_code} (expected 401) when accessed "
            f"with invalid credentials."
        )

    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.AUTH_FAILURE,
        severity=Severity.CRITICAL,
        title=title,
        description=desc,
        evidence={
            "test_case_id": test_case.test_id,
            "test_type": test_case.test_type,
            "request_url": test_case.endpoint.url,
            "request_method": test_case.endpoint.method,
            "request_headers": test_case.headers,
            "status_code": status_code,
            "response_body": _truncate(response_body),
        },
        source_agent="api",
        affected_component=test_case.endpoint.url,
    )


def _truncate(obj: Any, max_len: int = 2000) -> Any:
    """Truncate large response bodies for evidence storage."""
    s = str(obj)
    if len(s) > max_len:
        return s[:max_len] + "...[truncated]"
    return obj


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


async def execute_tests(
    test_cases: list[APITestCase],
    *,
    timeout: float = 30.0,
) -> list[Finding]:
    """Execute API test cases and collect findings.

    Sends each test case's payload to its endpoint via httpx, then
    classifies the response:

    - 500-599 status codes → server error finding
    - Sensitive data in response not in expected schema → data leak finding
    - Auth/authz tests that succeed unexpectedly → auth failure finding

    Parameters
    ----------
    test_cases:
        The test cases to execute.
    timeout:
        HTTP request timeout in seconds.

    Returns
    -------
    list[Finding]
        Findings discovered during test execution.
    """
    findings: list[Finding] = []

    async with httpx.AsyncClient(timeout=timeout, verify=False) as client:
        for tc in test_cases:
            try:
                response = await _send_request(client, tc)
                findings.extend(_classify_response(tc, response))
            except httpx.RequestError as exc:
                logger.warning(
                    "Request failed for %s %s: %s",
                    tc.endpoint.method,
                    tc.endpoint.url,
                    exc,
                )
            except Exception:
                logger.exception(
                    "Unexpected error executing test %s for %s %s",
                    tc.test_id,
                    tc.endpoint.method,
                    tc.endpoint.url,
                )

    return findings


async def _send_request(
    client: httpx.AsyncClient,
    test_case: APITestCase,
) -> httpx.Response:
    """Send an HTTP request for a test case."""
    method = test_case.endpoint.method.upper()
    url = test_case.endpoint.url
    headers = test_case.headers or {}

    if method in ("POST", "PUT", "PATCH"):
        return await client.request(
            method,
            url,
            json=test_case.payload,
            headers=headers,
        )
    else:
        return await client.request(
            method,
            url,
            params=test_case.payload,
            headers=headers,
        )


def _classify_response(
    test_case: APITestCase,
    response: httpx.Response,
) -> list[Finding]:
    """Classify an HTTP response and return any findings."""
    findings: list[Finding] = []
    status = response.status_code

    # Parse response body
    try:
        body = response.json()
    except Exception:
        body = response.text

    # 1. Server error classification (500-599)
    if classify_status_code(status):
        findings.append(_build_server_error_finding(test_case, status, body))

    # 2. Sensitive data leak detection
    if isinstance(body, (dict, list)):
        expected_schema = test_case.endpoint.response_schema
        sensitive = detect_sensitive_data(body, expected_schema)
        if sensitive:
            findings.append(_build_data_leak_finding(test_case, sensitive, body))

    # 3. Auth/authz failure detection
    if test_case.test_type in ("auth_none", "auth_invalid", "authz_insufficient"):
        if _is_auth_bypass(test_case, status):
            findings.append(_build_auth_failure_finding(test_case, status, body))

    return findings


def _is_auth_bypass(test_case: APITestCase, status_code: int) -> bool:
    """Check if an auth/authz test case indicates a bypass.

    Auth tests expect 401/403 responses.  If the endpoint returns a
    success (2xx) or other non-auth-error code, it's a potential bypass.
    """
    if test_case.test_type == "authz_insufficient":
        # Expect 403; anything 2xx is a bypass
        return 200 <= status_code < 300
    # auth_none / auth_invalid → expect 401
    return 200 <= status_code < 300
