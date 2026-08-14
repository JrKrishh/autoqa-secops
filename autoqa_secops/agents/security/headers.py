"""Security header scanning module for the Security Agent."""

from __future__ import annotations

import uuid

from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Required security headers
# ---------------------------------------------------------------------------

REQUIRED_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _build_finding(url: str, missing_header: str) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.MISSING_HEADER,
        severity=Severity.MEDIUM,
        title=f"Missing {missing_header} header on {url}",
        description=(
            f"The HTTP response from {url} is missing the "
            f"'{missing_header}' security header."
        ),
        evidence={
            "url": url,
            "missing_header": missing_header,
        },
        source_agent="security",
        affected_component=url,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def scan_headers(responses: list[dict]) -> list[Finding]:
    """Scan HTTP responses for missing security headers.

    Parameters
    ----------
    responses:
        Each dict should have ``url`` and ``headers`` (dict of header
        name → value).

    Returns
    -------
    list[Finding]
        A finding for each missing required header per response.
    """
    findings: list[Finding] = []

    for response in responses:
        url = response.get("url", "")
        headers = response.get("headers", {})
        # Normalise header names to lower-case for comparison
        lower_headers = {k.lower(): v for k, v in headers.items()}

        for required in REQUIRED_HEADERS:
            if required.lower() not in lower_headers:
                findings.append(_build_finding(url, required))

    return findings
