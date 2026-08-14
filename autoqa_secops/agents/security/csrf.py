"""CSRF (Cross-Site Request Forgery) testing module for the Security Agent."""

from __future__ import annotations

import re
import uuid

from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# CSRF token detection patterns
# ---------------------------------------------------------------------------

CSRF_HEADER_NAMES = [
    "x-csrf-token",
    "x-xsrf-token",
    "csrf-token",
    "x-csrftoken",
]

CSRF_FORM_PATTERNS = [
    re.compile(r'<input[^>]+name=["\']?csrf', re.IGNORECASE),
    re.compile(r'<input[^>]+name=["\']?_token', re.IGNORECASE),
    re.compile(r'<input[^>]+name=["\']?authenticity_token', re.IGNORECASE),
    re.compile(r'<input[^>]+name=["\']?__RequestVerificationToken', re.IGNORECASE),
    re.compile(r'<input[^>]+name=["\']?csrfmiddlewaretoken', re.IGNORECASE),
]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _has_csrf_header(response_headers: dict) -> bool:
    """Check if any CSRF-related header is present in the response."""
    lower_headers = {k.lower(): v for k, v in response_headers.items()}
    return any(name in lower_headers for name in CSRF_HEADER_NAMES)


def _has_csrf_in_body(response_body: str) -> bool:
    """Check if a CSRF token input field is present in the response body."""
    return any(pattern.search(response_body) for pattern in CSRF_FORM_PATTERNS)


def _build_finding(url: str, method: str, reason: str) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.CSRF,
        severity=Severity.MEDIUM,
        title=f"Missing CSRF protection on {method} {url}",
        description=reason,
        evidence={"url": url, "method": method, "reason": reason},
        source_agent="security",
        affected_component=url,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_csrf_tests(targets: list[dict]) -> list[Finding]:
    """Check state-changing operations for CSRF token presence.

    Parameters
    ----------
    targets:
        Each dict should have ``url``, ``method``, ``response_headers``
        (dict), and ``response_body`` (str).

    Returns
    -------
    list[Finding]
        A finding for every target missing CSRF protection.
    """
    findings: list[Finding] = []

    for target in targets:
        url = target.get("url", "")
        method = target.get("method", "POST").upper()
        headers = target.get("response_headers", {})
        body = target.get("response_body", "")

        has_header = _has_csrf_header(headers)
        has_body_token = _has_csrf_in_body(body)

        if not has_header and not has_body_token:
            findings.append(
                _build_finding(
                    url,
                    method,
                    f"No CSRF token found in headers or form body for {method} {url}.",
                )
            )

    return findings
