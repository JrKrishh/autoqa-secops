"""Unit tests for the AutoFix Engine (task 14.2)."""

import pytest

from autoqa_secops.autofix.engine import ValidationResult, create_pr, suggest_fix, validate_fix
from autoqa_secops.models.core import Finding, FixSuggestion
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_finding(category: FindingCategory, finding_id: str = "abc12345-0000-0000-0000-000000000000") -> Finding:
    return Finding(
        finding_id=finding_id,
        category=category,
        severity=Severity.HIGH,
        title="Test finding",
        description="Test description",
        evidence={},
        source_agent="security",
        affected_component="app",
    )


def _make_fix(fixed_code: str = "x = 1", finding_id: str = "abc12345") -> FixSuggestion:
    return FixSuggestion(
        finding_id=finding_id,
        file_path="app.py",
        original_code="",
        fixed_code=fixed_code,
        explanation="Test fix",
        regression_test="def test(): pass",
        validation_passed=False,
    )


# ---------------------------------------------------------------------------
# suggest_fix – known finding types return a FixSuggestion
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("category", [
    FindingCategory.SQLI,
    FindingCategory.XSS,
    FindingCategory.CSRF,
    FindingCategory.MISSING_HEADER,
    FindingCategory.INSECURE_COOKIE,
])
def test_suggest_fix_returns_fix_suggestion_for_known_types(category):
    finding = _make_finding(category)
    result = suggest_fix(finding)

    assert result is not None
    assert isinstance(result, FixSuggestion)
    assert result.finding_id == finding.finding_id
    assert result.fixed_code != ""
    assert result.explanation != ""
    assert result.regression_test != ""
    assert result.validation_passed is False


# ---------------------------------------------------------------------------
# suggest_fix – unknown/undeterminable types return None
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("category", [
    FindingCategory.UI_DEFECT,
    FindingCategory.CONSOLE_ERROR,
])
def test_suggest_fix_returns_none_for_unknown_types(category):
    finding = _make_finding(category)
    result = suggest_fix(finding)

    assert result is None


# ---------------------------------------------------------------------------
# validate_fix – valid Python code
# ---------------------------------------------------------------------------

def test_validate_fix_valid_python():
    fix = _make_fix("x = 1 + 2\nprint(x)")
    result = validate_fix(fix)

    assert result.valid is True
    assert result.errors == []


def test_validate_fix_valid_multiline_python():
    code = (
        "def greet(name):\n"
        "    return f'Hello, {name}'\n"
    )
    fix = _make_fix(code)
    result = validate_fix(fix)

    assert result.valid is True
    assert result.errors == []


# ---------------------------------------------------------------------------
# validate_fix – syntax errors
# ---------------------------------------------------------------------------

def test_validate_fix_syntax_error():
    fix = _make_fix("def broken(\n    pass")
    result = validate_fix(fix)

    assert result.valid is False
    assert len(result.errors) > 0


def test_validate_fix_syntax_error_message_is_string():
    fix = _make_fix("if True\n    pass")  # missing colon
    result = validate_fix(fix)

    assert result.valid is False
    assert isinstance(result.errors[0], str)


# ---------------------------------------------------------------------------
# validate_fix – empty fixed_code
# ---------------------------------------------------------------------------

def test_validate_fix_empty_code():
    fix = _make_fix("")
    result = validate_fix(fix)

    assert result.valid is False
    assert result.errors == ["No fix code provided"]


def test_validate_fix_whitespace_only_code():
    fix = _make_fix("   \n  ")
    result = validate_fix(fix)

    assert result.valid is False
    assert result.errors == ["No fix code provided"]


# ---------------------------------------------------------------------------
# create_pr – branch name format
# ---------------------------------------------------------------------------

def test_create_pr_branch_name_format():
    finding_id = "deadbeef-1234-5678-abcd-000000000000"
    fix = _make_fix(finding_id=finding_id)
    pr = create_pr(fix, repo_path="/repo")

    assert pr.branch_name == "fix/finding-deadbeef"


def test_create_pr_branch_name_uses_first_8_chars():
    finding_id = "12345678abcdef"
    fix = _make_fix(finding_id=finding_id)
    pr = create_pr(fix, repo_path="/repo")

    assert pr.branch_name == "fix/finding-12345678"


# ---------------------------------------------------------------------------
# create_pr – PullRequest contains the fix
# ---------------------------------------------------------------------------

def test_create_pr_includes_fix():
    fix = _make_fix()
    pr = create_pr(fix, repo_path="/repo")

    assert pr.fix is fix


def test_create_pr_has_title_and_description():
    fix = _make_fix()
    pr = create_pr(fix, repo_path="/repo")

    assert pr.title != ""
    assert pr.description != ""


def test_create_pr_url_is_none():
    fix = _make_fix()
    pr = create_pr(fix, repo_path="/repo")

    assert pr.url is None


def test_create_pr_description_contains_finding_id():
    finding_id = "abc12345"
    fix = _make_fix(finding_id=finding_id)
    pr = create_pr(fix, repo_path="/repo")

    assert finding_id in pr.description
