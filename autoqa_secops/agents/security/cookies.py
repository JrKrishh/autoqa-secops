"""Cookie security scanning module for the Security Agent."""

from __future__ import annotations

import uuid

from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Required cookie attributes
# ---------------------------------------------------------------------------

REQUIRED_ATTRIBUTES = ["secure", "httponly", "samesite"]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _build_finding(cookie_name: str, missing_attr: str) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.INSECURE_COOKIE,
        severity=Severity.MEDIUM,
        title=f"Cookie '{cookie_name}' missing {missing_attr} attribute",
        description=(
            f"The cookie '{cookie_name}' does not have the "
            f"'{missing_attr}' attribute set."
        ),
        evidence={
            "cookie_name": cookie_name,
            "missing_attribute": missing_attr,
        },
        source_agent="security",
        affected_component=cookie_name,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def scan_cookies(cookies: list[dict]) -> list[Finding]:
    """Scan cookies for missing security attributes.

    Parameters
    ----------
    cookies:
        Each dict should have ``name`` (str) and ``attributes`` (dict
        mapping attribute names to their values or booleans).

    Returns
    -------
    list[Finding]
        A finding for each missing required attribute per cookie.
    """
    findings: list[Finding] = []

    for cookie in cookies:
        name = cookie.get("name", "unknown")
        attributes = cookie.get("attributes", {})
        # Normalise attribute names to lower-case for comparison
        lower_attrs = {k.lower(): v for k, v in attributes.items()}

        for required in REQUIRED_ATTRIBUTES:
            if required not in lower_attrs:
                findings.append(_build_finding(name, required))

    return findings
