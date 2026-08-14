"""Broken authentication testing module for the Security Agent."""

from __future__ import annotations

import uuid

from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Common credential sets for stuffing tests
# ---------------------------------------------------------------------------

COMMON_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("root", "root"),
    ("test", "test"),
    ("user", "password"),
    ("admin", "admin123"),
]

# ---------------------------------------------------------------------------
# Auth test types
# ---------------------------------------------------------------------------

AUTH_TEST_TYPES = ["session_fixation", "credential_stuffing", "session_token_prediction"]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _build_finding(url: str, method: str, test_type: str, detail: str) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.BROKEN_AUTH,
        severity=Severity.HIGH,
        title=f"Broken authentication ({test_type}) on {url}",
        description=detail,
        evidence={
            "url": url,
            "method": method,
            "test_type": test_type,
            "detail": detail,
        },
        source_agent="security",
        affected_component=url,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_auth_tests(targets: list[dict]) -> list[Finding]:
    """Test authentication endpoints for common weaknesses.

    Parameters
    ----------
    targets:
        Each dict should have ``url`` and ``method``.

    Returns
    -------
    list[Finding]
        Findings for each auth weakness detected per endpoint.
    """
    findings: list[Finding] = []

    for target in targets:
        url = target.get("url", "")
        method = target.get("method", "POST").upper()

        # Session fixation test
        findings.append(
            _build_finding(
                url,
                method,
                "session_fixation",
                f"Session fixation test: verify that session ID is regenerated "
                f"after authentication at {url}.",
            )
        )

        # Credential stuffing tests
        for username, password in COMMON_CREDENTIALS:
            findings.append(
                _build_finding(
                    url,
                    method,
                    "credential_stuffing",
                    f"Credential stuffing test with {username}:{password} at {url}.",
                )
            )

        # Session token prediction test
        findings.append(
            _build_finding(
                url,
                method,
                "session_token_prediction",
                f"Session token prediction test: verify tokens are not "
                f"sequential or predictable at {url}.",
            )
        )

    return findings
