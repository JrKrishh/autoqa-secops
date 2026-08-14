"""AutoFix Engine: suggest, validate, and create PRs for security findings."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from autoqa_secops.models.core import Finding, FixSuggestion, PullRequest
from autoqa_secops.models.enums import FindingCategory

# Template-based fixes for known finding types
_FIX_TEMPLATES: dict[FindingCategory, dict] = {
    FindingCategory.SQLI: {
        "fixed_code": (
            "# Use parameterized queries to prevent SQL injection\n"
            "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))"
        ),
        "explanation": (
            "Replace string-formatted SQL queries with parameterized queries. "
            "This prevents user input from being interpreted as SQL."
        ),
        "regression_test": (
            "def test_no_sqli():\n"
            "    payload = \"' OR '1'='1\"\n"
            "    result = query_user(payload)\n"
            "    assert result is None or result == []\n"
        ),
    },
    FindingCategory.XSS: {
        "fixed_code": (
            "# Escape user-supplied output to prevent XSS\n"
            "from html import escape\n"
            "safe_output = escape(user_input)"
        ),
        "explanation": (
            "Escape all user-controlled data before rendering it in HTML. "
            "Use a templating engine with auto-escaping enabled."
        ),
        "regression_test": (
            "def test_no_xss():\n"
            "    payload = '<script>alert(1)</script>'\n"
            "    output = render(payload)\n"
            "    assert '<script>' not in output\n"
        ),
    },
    FindingCategory.CSRF: {
        "fixed_code": (
            "# Add CSRF token validation to state-changing endpoints\n"
            "from django.views.decorators.csrf import csrf_protect\n\n"
            "@csrf_protect\n"
            "def my_view(request):\n"
            "    pass"
        ),
        "explanation": (
            "Protect state-changing endpoints with CSRF tokens. "
            "Validate the token on every POST/PUT/DELETE request."
        ),
        "regression_test": (
            "def test_csrf_required():\n"
            "    response = client.post('/endpoint', data={}, headers={})\n"
            "    assert response.status_code == 403\n"
        ),
    },
    FindingCategory.MISSING_HEADER: {
        "fixed_code": (
            "# Add required security headers to HTTP responses\n"
            "response.headers['Content-Security-Policy'] = \"default-src 'self'\"\n"
            "response.headers['X-Content-Type-Options'] = 'nosniff'\n"
            "response.headers['X-Frame-Options'] = 'DENY'\n"
            "response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'"
        ),
        "explanation": (
            "Add missing security headers to all HTTP responses. "
            "These headers instruct browsers to enforce security policies."
        ),
        "regression_test": (
            "def test_security_headers_present():\n"
            "    response = client.get('/')\n"
            "    assert 'Content-Security-Policy' in response.headers\n"
            "    assert 'X-Content-Type-Options' in response.headers\n"
        ),
    },
    FindingCategory.INSECURE_COOKIE: {
        "fixed_code": (
            "# Set Secure, HttpOnly, and SameSite flags on cookies\n"
            "response.set_cookie(\n"
            "    'session',\n"
            "    value=session_token,\n"
            "    secure=True,\n"
            "    httponly=True,\n"
            "    samesite='Strict',\n"
            ")"
        ),
        "explanation": (
            "Set the Secure, HttpOnly, and SameSite attributes on all sensitive cookies. "
            "This prevents cookie theft via XSS and CSRF attacks."
        ),
        "regression_test": (
            "def test_cookie_flags():\n"
            "    response = client.post('/login', data=credentials)\n"
            "    cookie = response.cookies['session']\n"
            "    assert cookie['secure']\n"
            "    assert cookie['httponly']\n"
        ),
    },
}


@dataclass
class ValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)


def suggest_fix(finding: Finding) -> FixSuggestion | None:
    """Return a template-based FixSuggestion for known finding types, or None."""
    template = _FIX_TEMPLATES.get(finding.category)
    if template is None:
        return None

    return FixSuggestion(
        finding_id=finding.finding_id,
        file_path="",
        original_code="",
        fixed_code=template["fixed_code"],
        explanation=template["explanation"],
        regression_test=template["regression_test"],
        validation_passed=False,
    )


def validate_fix(fix: FixSuggestion) -> ValidationResult:
    """Validate fix code using Python AST parsing."""
    if not fix.fixed_code or not fix.fixed_code.strip():
        return ValidationResult(valid=False, errors=["No fix code provided"])

    try:
        ast.parse(fix.fixed_code)
        return ValidationResult(valid=True, errors=[])
    except SyntaxError as exc:
        return ValidationResult(valid=False, errors=[str(exc)])


def create_pr(fix: FixSuggestion, repo_path: str) -> PullRequest:
    """Create a PullRequest model for the given fix (no actual git operations)."""
    short_id = fix.finding_id[:8]
    branch_name = f"fix/finding-{short_id}"

    title = f"Fix security finding {short_id}"
    description = (
        f"## AutoFix: {fix.explanation}\n\n"
        f"**Finding ID:** {fix.finding_id}\n"
        f"**File:** {fix.file_path or 'N/A'}\n\n"
        f"### Regression Test\n```python\n{fix.regression_test}\n```"
    )

    return PullRequest(
        branch_name=branch_name,
        title=title,
        description=description,
        fix=fix,
        url=None,
    )
