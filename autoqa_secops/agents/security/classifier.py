"""Vulnerability classification module for the Security Agent.

Maps findings to OWASP Top 10 categories and assigns severity ratings.
"""

from __future__ import annotations

from dataclasses import dataclass

from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# OWASP Top 10 (2021) category constants
# ---------------------------------------------------------------------------

A01_BROKEN_ACCESS_CONTROL = "A01_BROKEN_ACCESS_CONTROL"
A02_CRYPTOGRAPHIC_FAILURES = "A02_CRYPTOGRAPHIC_FAILURES"
A03_INJECTION = "A03_INJECTION"
A04_INSECURE_DESIGN = "A04_INSECURE_DESIGN"
A05_SECURITY_MISCONFIGURATION = "A05_SECURITY_MISCONFIGURATION"
A06_VULNERABLE_COMPONENTS = "A06_VULNERABLE_COMPONENTS"
A07_AUTH_FAILURES = "A07_AUTH_FAILURES"
A08_SOFTWARE_INTEGRITY_FAILURES = "A08_SOFTWARE_INTEGRITY_FAILURES"
A09_LOGGING_FAILURES = "A09_LOGGING_FAILURES"
A10_SSRF = "A10_SSRF"

OWASP_CATEGORIES = {
    A01_BROKEN_ACCESS_CONTROL,
    A02_CRYPTOGRAPHIC_FAILURES,
    A03_INJECTION,
    A04_INSECURE_DESIGN,
    A05_SECURITY_MISCONFIGURATION,
    A06_VULNERABLE_COMPONENTS,
    A07_AUTH_FAILURES,
    A08_SOFTWARE_INTEGRITY_FAILURES,
    A09_LOGGING_FAILURES,
    A10_SSRF,
}

# ---------------------------------------------------------------------------
# Mapping tables
# ---------------------------------------------------------------------------

_CATEGORY_TO_OWASP: dict[FindingCategory, str] = {
    FindingCategory.SQLI: A03_INJECTION,
    FindingCategory.XSS: A03_INJECTION,
    FindingCategory.CSRF: A07_AUTH_FAILURES,
    FindingCategory.BROKEN_AUTH: A07_AUTH_FAILURES,
    FindingCategory.AUTH_FAILURE: A07_AUTH_FAILURES,
    FindingCategory.MISSING_HEADER: A05_SECURITY_MISCONFIGURATION,
    FindingCategory.INSECURE_COOKIE: A05_SECURITY_MISCONFIGURATION,
    FindingCategory.VULNERABLE_DEPENDENCY: A06_VULNERABLE_COMPONENTS,
    FindingCategory.API_DATA_LEAK: A01_BROKEN_ACCESS_CONTROL,
    FindingCategory.API_SERVER_ERROR: A05_SECURITY_MISCONFIGURATION,
    FindingCategory.CONSOLE_ERROR: A05_SECURITY_MISCONFIGURATION,
    FindingCategory.UI_DEFECT: A04_INSECURE_DESIGN,
}

_CATEGORY_TO_SEVERITY: dict[FindingCategory, Severity] = {
    FindingCategory.SQLI: Severity.HIGH,
    FindingCategory.XSS: Severity.HIGH,
    FindingCategory.BROKEN_AUTH: Severity.HIGH,
    FindingCategory.AUTH_FAILURE: Severity.HIGH,
    FindingCategory.CSRF: Severity.MEDIUM,
    FindingCategory.MISSING_HEADER: Severity.MEDIUM,
    FindingCategory.INSECURE_COOKIE: Severity.MEDIUM,
    FindingCategory.VULNERABLE_DEPENDENCY: Severity.HIGH,
    FindingCategory.API_DATA_LEAK: Severity.HIGH,
    FindingCategory.API_SERVER_ERROR: Severity.MEDIUM,
    FindingCategory.CONSOLE_ERROR: Severity.LOW,
    FindingCategory.UI_DEFECT: Severity.LOW,
}


# ---------------------------------------------------------------------------
# Output model
# ---------------------------------------------------------------------------

@dataclass
class ClassifiedFinding:
    """A finding enriched with exactly one OWASP category and one severity."""

    finding: Finding
    owasp_category: str
    severity: Severity


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def classify_vulnerability(finding: Finding) -> ClassifiedFinding:
    """Classify a vulnerability finding with an OWASP Top 10 category and severity.

    Parameters
    ----------
    finding:
        The raw :class:`~autoqa_secops.models.core.Finding` to classify.

    Returns
    -------
    ClassifiedFinding
        A dataclass containing the original finding plus exactly one OWASP
        Top 10 category string and one :class:`~autoqa_secops.models.enums.Severity`
        value (never ``INFO``).
    """
    owasp_category = _CATEGORY_TO_OWASP.get(finding.category, A05_SECURITY_MISCONFIGURATION)
    severity = _CATEGORY_TO_SEVERITY.get(finding.category, Severity.MEDIUM)

    return ClassifiedFinding(
        finding=finding,
        owasp_category=owasp_category,
        severity=severity,
    )
