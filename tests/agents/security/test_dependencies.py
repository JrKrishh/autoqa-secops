"""Unit tests for the dependency vulnerability scanning module."""

from __future__ import annotations

import os
import tempfile

import pytest

from autoqa_secops.agents.security.dependencies import (
    scan_dependencies,
    _scan_requirements_txt,
    _scan_package_json,
)
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# _scan_requirements_txt
# ---------------------------------------------------------------------------

class TestScanRequirementsTxt:
    def test_detects_old_django(self):
        content = "django==1.11.29\nrequests==2.28.0\n"
        findings = _scan_requirements_txt("requirements.txt", content)
        assert len(findings) == 1
        assert findings[0].evidence["package"] == "django"

    def test_detects_old_pyyaml(self):
        content = "pyyaml==5.3.1\n"
        findings = _scan_requirements_txt("requirements.txt", content)
        assert len(findings) == 1
        assert findings[0].evidence["package"] == "pyyaml"

    def test_safe_versions_no_findings(self):
        content = "django==4.2.0\nflask==2.3.0\nrequests==2.28.0\n"
        findings = _scan_requirements_txt("requirements.txt", content)
        assert len(findings) == 0

    def test_skips_comments(self):
        content = "# django==1.11.29\nflask==2.3.0\n"
        findings = _scan_requirements_txt("requirements.txt", content)
        assert len(findings) == 0

    def test_empty_content(self):
        assert _scan_requirements_txt("requirements.txt", "") == []

    def test_category_is_vulnerable_dependency(self):
        content = "django==1.11.29\n"
        findings = _scan_requirements_txt("requirements.txt", content)
        assert findings[0].category == FindingCategory.VULNERABLE_DEPENDENCY


# ---------------------------------------------------------------------------
# _scan_package_json
# ---------------------------------------------------------------------------

class TestScanPackageJson:
    def test_detects_old_lodash(self):
        content = '{\n  "dependencies": {\n    "lodash": "3.10.1"\n  }\n}'
        findings = _scan_package_json("package.json", content)
        assert len(findings) == 1
        assert findings[0].evidence["package"] == "lodash"

    def test_detects_old_minimist(self):
        content = '{\n  "dependencies": {\n    "minimist": "0.2.1"\n  }\n}'
        findings = _scan_package_json("package.json", content)
        assert len(findings) == 1
        assert findings[0].evidence["package"] == "minimist"

    def test_safe_versions_no_findings(self):
        content = '{\n  "dependencies": {\n    "lodash": "4.17.21",\n    "express": "4.18.0"\n  }\n}'
        findings = _scan_package_json("package.json", content)
        assert len(findings) == 0

    def test_empty_content(self):
        assert _scan_package_json("package.json", "") == []


# ---------------------------------------------------------------------------
# scan_dependencies (integration with filesystem)
# ---------------------------------------------------------------------------

class TestScanDependencies:
    def test_scans_requirements_txt(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("django==1.11.29\n")
        findings = scan_dependencies(str(tmp_path))
        assert len(findings) == 1
        assert findings[0].evidence["package"] == "django"

    def test_scans_package_json(self, tmp_path):
        pkg_file = tmp_path / "package.json"
        pkg_file.write_text('{\n  "dependencies": {\n    "lodash": "3.10.1"\n  }\n}')
        findings = scan_dependencies(str(tmp_path))
        assert len(findings) == 1
        assert findings[0].evidence["package"] == "lodash"

    def test_scans_both_files(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("django==1.11.29\n")
        pkg_file = tmp_path / "package.json"
        pkg_file.write_text('{\n  "dependencies": {\n    "lodash": "3.10.1"\n  }\n}')
        findings = scan_dependencies(str(tmp_path))
        assert len(findings) == 2

    def test_no_dependency_files(self, tmp_path):
        findings = scan_dependencies(str(tmp_path))
        assert findings == []

    def test_source_agent_is_security(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("django==1.11.29\n")
        findings = scan_dependencies(str(tmp_path))
        assert all(f.source_agent == "security" for f in findings)

    def test_finding_id_is_uuid(self, tmp_path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("django==1.11.29\n")
        findings = scan_dependencies(str(tmp_path))
        assert all(len(f.finding_id) == 36 for f in findings)
