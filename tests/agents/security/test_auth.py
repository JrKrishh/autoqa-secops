"""Unit tests for the broken authentication testing module."""

from __future__ import annotations

import pytest

from autoqa_secops.agents.security.auth import (
    AUTH_TEST_TYPES,
    COMMON_CREDENTIALS,
    run_auth_tests,
)
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _target(url: str = "https://example.com/login", method: str = "POST") -> dict:
    return {"url": url, "method": method}


# ---------------------------------------------------------------------------
# run_auth_tests
# ---------------------------------------------------------------------------

class TestRunAuthTests:
    def test_single_target_produces_findings(self):
        findings = run_auth_tests([_target()])
        assert len(findings) > 0

    def test_all_test_types_present(self):
        findings = run_auth_tests([_target()])
        types = {f.evidence["test_type"] for f in findings}
        assert types == set(AUTH_TEST_TYPES)

    def test_credential_stuffing_count(self):
        findings = run_auth_tests([_target()])
        stuffing = [f for f in findings if f.evidence["test_type"] == "credential_stuffing"]
        assert len(stuffing) == len(COMMON_CREDENTIALS)

    def test_session_fixation_count(self):
        findings = run_auth_tests([_target()])
        fixation = [f for f in findings if f.evidence["test_type"] == "session_fixation"]
        assert len(fixation) == 1

    def test_session_token_prediction_count(self):
        findings = run_auth_tests([_target()])
        prediction = [f for f in findings if f.evidence["test_type"] == "session_token_prediction"]
        assert len(prediction) == 1

    def test_expected_total_per_target(self):
        findings = run_auth_tests([_target()])
        # 1 session_fixation + len(COMMON_CREDENTIALS) credential_stuffing + 1 session_token_prediction
        expected = 1 + len(COMMON_CREDENTIALS) + 1
        assert len(findings) == expected

    def test_multiple_targets(self):
        targets = [_target(url=f"https://example.com/login{i}") for i in range(3)]
        findings = run_auth_tests(targets)
        expected_per_target = 1 + len(COMMON_CREDENTIALS) + 1
        assert len(findings) == 3 * expected_per_target

    def test_empty_targets(self):
        assert run_auth_tests([]) == []

    def test_category_is_broken_auth(self):
        findings = run_auth_tests([_target()])
        assert all(f.category == FindingCategory.BROKEN_AUTH for f in findings)

    def test_severity_is_high(self):
        findings = run_auth_tests([_target()])
        assert all(f.severity == Severity.HIGH for f in findings)

    def test_source_agent_is_security(self):
        findings = run_auth_tests([_target()])
        assert all(f.source_agent == "security" for f in findings)

    def test_finding_id_is_uuid(self):
        findings = run_auth_tests([_target()])
        assert all(len(f.finding_id) == 36 for f in findings)

    def test_affected_component_is_url(self):
        findings = run_auth_tests([_target(url="https://example.com/auth")])
        assert all(f.affected_component == "https://example.com/auth" for f in findings)
