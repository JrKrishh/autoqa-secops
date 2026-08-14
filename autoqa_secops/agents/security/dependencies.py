"""Dependency vulnerability scanning module for the Security Agent."""

from __future__ import annotations

import os
import re
import uuid

from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Known vulnerable package patterns (simplified pattern-based approach)
# ---------------------------------------------------------------------------

VULNERABLE_PYTHON_PACKAGES: dict[str, dict] = {
    "django": {
        "pattern": re.compile(r"django\s*[=<>!]=?\s*(1\.\d|2\.[01])"),
        "description": "Django versions before 2.2 have known security vulnerabilities.",
        "severity": Severity.HIGH,
    },
    "flask": {
        "pattern": re.compile(r"flask\s*[=<>!]=?\s*0\."),
        "description": "Flask 0.x has known security issues.",
        "severity": Severity.MEDIUM,
    },
    "requests": {
        "pattern": re.compile(r"requests\s*[=<>!]=?\s*2\.[0-9]\."),
        "description": "Requests versions before 2.20.0 have CVE-2018-18074.",
        "severity": Severity.MEDIUM,
    },
    "pyyaml": {
        "pattern": re.compile(r"pyyaml\s*[=<>!]=?\s*[345]\."),
        "description": "PyYAML before 6.0 has arbitrary code execution vulnerabilities.",
        "severity": Severity.HIGH,
    },
    "urllib3": {
        "pattern": re.compile(r"urllib3\s*[=<>!]=?\s*1\.[012]\d?\."),
        "description": "urllib3 before 1.26.5 has known vulnerabilities.",
        "severity": Severity.MEDIUM,
    },
}

VULNERABLE_NPM_PACKAGES: dict[str, dict] = {
    "lodash": {
        "pattern": re.compile(r'"lodash"\s*:\s*"[<^~]?[0-3]\.'),
        "description": "Lodash before 4.17.21 has prototype pollution vulnerabilities.",
        "severity": Severity.HIGH,
    },
    "express": {
        "pattern": re.compile(r'"express"\s*:\s*"[<^~]?[0-3]\.'),
        "description": "Express before 4.x has known security issues.",
        "severity": Severity.MEDIUM,
    },
    "minimist": {
        "pattern": re.compile(r'"minimist"\s*:\s*"[<^~]?0\.'),
        "description": "Minimist before 1.2.6 has prototype pollution vulnerabilities.",
        "severity": Severity.HIGH,
    },
    "axios": {
        "pattern": re.compile(r'"axios"\s*:\s*"[<^~]?0\.[01]\d'),
        "description": "Axios before 0.21.1 has SSRF vulnerabilities.",
        "severity": Severity.MEDIUM,
    },
}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _build_finding(
    package_name: str,
    file_path: str,
    description: str,
    severity: Severity,
    matched_line: str,
) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.VULNERABLE_DEPENDENCY,
        severity=severity,
        title=f"Vulnerable dependency: {package_name}",
        description=description,
        evidence={
            "package": package_name,
            "file": file_path,
            "matched_line": matched_line.strip(),
        },
        source_agent="security",
        affected_component=file_path,
    )


def _scan_requirements_txt(file_path: str, content: str) -> list[Finding]:
    """Scan a requirements.txt file for vulnerable Python packages."""
    findings: list[Finding] = []
    for line in content.splitlines():
        stripped = line.strip().lower()
        if not stripped or stripped.startswith("#"):
            continue
        for pkg_name, info in VULNERABLE_PYTHON_PACKAGES.items():
            if info["pattern"].search(stripped):
                findings.append(
                    _build_finding(
                        pkg_name, file_path, info["description"],
                        info["severity"], line,
                    )
                )
    return findings


def _scan_package_json(file_path: str, content: str) -> list[Finding]:
    """Scan a package.json file for vulnerable npm packages."""
    findings: list[Finding] = []
    for line in content.splitlines():
        for pkg_name, info in VULNERABLE_NPM_PACKAGES.items():
            if info["pattern"].search(line):
                findings.append(
                    _build_finding(
                        pkg_name, file_path, info["description"],
                        info["severity"], line,
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def scan_dependencies(repo_path: str) -> list[Finding]:
    """Scan a repository for known vulnerable dependencies.

    Parameters
    ----------
    repo_path:
        Path to the repository root directory.

    Returns
    -------
    list[Finding]
        Findings for each vulnerable dependency detected.
    """
    findings: list[Finding] = []

    # Scan requirements.txt
    req_path = os.path.join(repo_path, "requirements.txt")
    if os.path.isfile(req_path):
        with open(req_path, "r", encoding="utf-8") as f:
            findings.extend(_scan_requirements_txt(req_path, f.read()))

    # Scan package.json
    pkg_path = os.path.join(repo_path, "package.json")
    if os.path.isfile(pkg_path):
        with open(pkg_path, "r", encoding="utf-8") as f:
            findings.extend(_scan_package_json(pkg_path, f.read()))

    return findings
