"""Tests for the CLI interface.

Includes:
- Unit tests for determine_exit_code (task 17.4)
- Property 34: exit code is non-zero iff at least one finding meets or
  exceeds the severity threshold (task 17.2)

Validates: Requirements 14.1, 14.3
"""

from __future__ import annotations

import uuid
from typing import List

import pytest
from click.testing import CliRunner
from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.cli.main import cli, determine_exit_code
from autoqa_secops.models.core import Finding
from autoqa_secops.models.enums import FindingCategory, Severity

# --------------------------------------------------------------------------- #
# Helpers                                                                      #
# --------------------------------------------------------------------------- #

_SEVERITY_ORDER: List[Severity] = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def _make_finding(severity: Severity) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=FindingCategory.XSS,
        severity=severity,
        title="Test finding",
        description="desc",
        evidence={"note": "test"},
        source_agent="test-agent",
        affected_component="component",
    )


# --------------------------------------------------------------------------- #
# Unit tests — determine_exit_code                                             #
# --------------------------------------------------------------------------- #

class TestDetermineExitCode:
    def test_no_findings_returns_zero(self):
        assert determine_exit_code([], Severity.HIGH) == 0

    def test_finding_at_threshold_returns_one(self):
        findings = [_make_finding(Severity.HIGH)]
        assert determine_exit_code(findings, Severity.HIGH) == 1

    def test_finding_above_threshold_returns_one(self):
        # CRITICAL is more severe than HIGH
        findings = [_make_finding(Severity.CRITICAL)]
        assert determine_exit_code(findings, Severity.HIGH) == 1

    def test_finding_below_threshold_returns_zero(self):
        # LOW is less severe than HIGH
        findings = [_make_finding(Severity.LOW)]
        assert determine_exit_code(findings, Severity.HIGH) == 0

    def test_mixed_findings_returns_one_when_any_meets_threshold(self):
        findings = [_make_finding(Severity.LOW), _make_finding(Severity.CRITICAL)]
        assert determine_exit_code(findings, Severity.HIGH) == 1

    def test_all_below_threshold_returns_zero(self):
        findings = [_make_finding(Severity.LOW), _make_finding(Severity.INFO)]
        assert determine_exit_code(findings, Severity.HIGH) == 0

    def test_info_threshold_any_finding_triggers(self):
        # INFO is the lowest threshold — any finding should trigger
        findings = [_make_finding(Severity.INFO)]
        assert determine_exit_code(findings, Severity.INFO) == 1

    def test_critical_threshold_only_critical_triggers(self):
        findings = [_make_finding(Severity.HIGH)]
        assert determine_exit_code(findings, Severity.CRITICAL) == 0
        findings_with_critical = [_make_finding(Severity.CRITICAL)]
        assert determine_exit_code(findings_with_critical, Severity.CRITICAL) == 1


# --------------------------------------------------------------------------- #
# Property 34: exit code is non-zero iff at least one finding meets threshold #
# Validates: Requirements 14.1, 14.3                                          #
# --------------------------------------------------------------------------- #

severity_strategy = st.sampled_from(_SEVERITY_ORDER)

finding_strategy = st.builds(
    _make_finding,
    severity=severity_strategy,
)

findings_strategy = st.lists(finding_strategy, min_size=0, max_size=20)


@given(findings=findings_strategy, threshold=severity_strategy)
@settings(max_examples=200)
def test_property_34_exit_code_iff_finding_meets_threshold(
    findings: List[Finding], threshold: Severity
) -> None:
    """Property 34: exit code is 1 iff at least one finding meets or exceeds threshold.

    **Validates: Requirements 14.1, 14.3**
    """
    threshold_rank = _SEVERITY_ORDER.index(threshold)
    expected_has_qualifying = any(
        _SEVERITY_ORDER.index(f.severity) <= threshold_rank for f in findings
    )

    exit_code = determine_exit_code(findings, threshold)

    if expected_has_qualifying:
        assert exit_code == 1, (
            f"Expected exit code 1 when a finding meets threshold {threshold.value}, got 0"
        )
    else:
        assert exit_code == 0, (
            f"Expected exit code 0 when no finding meets threshold {threshold.value}, got 1"
        )


# --------------------------------------------------------------------------- #
# Unit tests — CLI run command (task 17.4)                                    #
# --------------------------------------------------------------------------- #

class TestCliRun:
    def setup_method(self):
        self.runner = CliRunner()

    def test_run_no_findings_exits_zero(self):
        result = self.runner.invoke(cli, ["run", "--target", "http://example.com"])
        # Stub report has no findings; default threshold is HIGH → exit 0
        assert result.exit_code == 0

    def test_run_json_output_format(self):
        result = self.runner.invoke(
            cli,
            ["run", "--target", "http://example.com", "--output-format", "json"],
        )
        assert result.exit_code == 0
        # Output should be valid JSON containing session_id
        import json
        data = json.loads(result.output)
        assert "session_id" in data
        assert "findings" in data

    def test_run_human_output_format(self):
        result = self.runner.invoke(
            cli,
            ["run", "--target", "http://example.com", "--output-format", "human"],
        )
        assert result.exit_code == 0
        assert "Test Report" in result.output

    def test_run_requires_target(self):
        result = self.runner.invoke(cli, ["run"])
        assert result.exit_code != 0

    def test_run_invalid_severity_threshold(self):
        result = self.runner.invoke(
            cli,
            ["run", "--target", "http://example.com", "--severity-threshold", "extreme"],
        )
        assert result.exit_code != 0
