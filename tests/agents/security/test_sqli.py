"""Unit tests for the SQL injection testing module."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from autoqa_secops.agents.security.sqli import (
    ALL_SQLI_PAYLOADS,
    generate_sqli_payloads,
    run_sqli_tests,
    _build_finding,
)
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _target(
    url: str = "https://example.com/search",
    param_name: str = "q",
    param_type: str = "query",
) -> dict:
    return {"url": url, "param_name": param_name, "param_type": param_type}


class FakeResponse:
    def __init__(self, status_code: int = 200):
        self.status_code = status_code


class FakeClient:
    """Records calls instead of making real HTTP requests."""

    def __init__(self, status_code: int = 200):
        self.calls: list[dict[str, Any]] = []
        self._status_code = status_code

    async def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        return FakeResponse(self._status_code)


class ErrorClient:
    """Always raises on request."""

    async def request(self, method: str, url: str, **kwargs: Any) -> Any:
        raise ConnectionError("simulated network failure")


# ---------------------------------------------------------------------------
# generate_sqli_payloads
# ---------------------------------------------------------------------------

class TestGenerateSqliPayloads:
    def test_single_target_produces_all_payloads(self):
        targets = [_target()]
        payloads = generate_sqli_payloads(targets)
        assert len(payloads) == len(ALL_SQLI_PAYLOADS)

    def test_multiple_targets_multiply_payloads(self):
        targets = [_target(), _target(url="https://other.com", param_name="id")]
        payloads = generate_sqli_payloads(targets)
        assert len(payloads) == 2 * len(ALL_SQLI_PAYLOADS)

    def test_empty_targets_returns_empty(self):
        assert generate_sqli_payloads([]) == []

    def test_payload_entry_structure(self):
        payloads = generate_sqli_payloads([_target()])
        entry = payloads[0]
        assert "target" in entry
        assert "payload" in entry
        assert "payload_type" in entry
        assert entry["target"]["url"] == "https://example.com/search"
        assert entry["target"]["param_name"] == "q"

    def test_all_payload_types_present(self):
        payloads = generate_sqli_payloads([_target()])
        types = {p["payload_type"] for p in payloads}
        assert types == {"classic", "union", "blind", "time-based"}

    def test_at_least_one_payload_per_target(self):
        targets = [
            _target(url=f"https://example.com/{i}", param_name=f"p{i}")
            for i in range(5)
        ]
        payloads = generate_sqli_payloads(targets)
        for t in targets:
            matching = [
                p for p in payloads
                if p["target"]["url"] == t["url"]
                and p["target"]["param_name"] == t["param_name"]
            ]
            assert len(matching) >= 1

    def test_default_param_type_is_query(self):
        payloads = generate_sqli_payloads([{"url": "http://x.com", "param_name": "a"}])
        assert all(p["target"]["param_type"] == "query" for p in payloads)


# ---------------------------------------------------------------------------
# _build_finding
# ---------------------------------------------------------------------------

class TestBuildFinding:
    def test_category_is_sqli(self):
        f = _build_finding({"url": "http://x.com", "param_name": "q"}, "' OR 1=1", "classic")
        assert f.category == FindingCategory.SQLI

    def test_severity_is_high(self):
        f = _build_finding({"url": "http://x.com", "param_name": "q"}, "' OR 1=1", "classic")
        assert f.severity == Severity.HIGH

    def test_source_agent_is_security(self):
        f = _build_finding({"url": "http://x.com", "param_name": "q"}, "' OR 1=1", "classic")
        assert f.source_agent == "security"

    def test_evidence_contains_payload(self):
        f = _build_finding({"url": "http://x.com", "param_name": "q"}, "' OR 1=1", "classic", 200)
        assert f.evidence["payload"] == "' OR 1=1"
        assert f.evidence["payload_type"] == "classic"
        assert f.evidence["response_status"] == 200

    def test_affected_component_is_url(self):
        f = _build_finding({"url": "http://x.com/login", "param_name": "q"}, "x", "blind")
        assert f.affected_component == "http://x.com/login"

    def test_finding_id_is_uuid(self):
        f = _build_finding({"url": "http://x.com", "param_name": "q"}, "x", "classic")
        assert len(f.finding_id) == 36  # UUID format


# ---------------------------------------------------------------------------
# run_sqli_tests (async)
# ---------------------------------------------------------------------------

class TestRunSqliTests:
    def test_returns_findings_without_client(self):
        findings = asyncio.get_event_loop().run_until_complete(
            run_sqli_tests([_target()])
        )
        assert len(findings) == len(ALL_SQLI_PAYLOADS)
        assert all(f.category == FindingCategory.SQLI for f in findings)

    def test_uses_client_when_provided(self):
        client = FakeClient(status_code=500)
        findings = asyncio.get_event_loop().run_until_complete(
            run_sqli_tests([_target()], client=client)
        )
        assert len(client.calls) == len(ALL_SQLI_PAYLOADS)
        assert all(f.evidence["response_status"] == 500 for f in findings)

    def test_body_param_sends_post(self):
        client = FakeClient()
        target = _target(param_type="body")
        asyncio.get_event_loop().run_until_complete(
            run_sqli_tests([target], client=client)
        )
        assert all(c["method"] == "POST" for c in client.calls)

    def test_query_param_sends_get(self):
        client = FakeClient()
        asyncio.get_event_loop().run_until_complete(
            run_sqli_tests([_target()], client=client)
        )
        assert all(c["method"] == "GET" for c in client.calls)

    def test_network_error_does_not_crash(self):
        client = ErrorClient()
        findings = asyncio.get_event_loop().run_until_complete(
            run_sqli_tests([_target()], client=client)
        )
        assert len(findings) == len(ALL_SQLI_PAYLOADS)
        assert all(f.evidence["response_status"] is None for f in findings)

    def test_empty_targets_returns_empty(self):
        findings = asyncio.get_event_loop().run_until_complete(
            run_sqli_tests([])
        )
        assert findings == []


# ---------------------------------------------------------------------------
# Property-based tests
# Feature: autoqa-secops-agent
# Property 17: Security attack payload coverage
# Validates: Requirements 7.1, 7.2
# ---------------------------------------------------------------------------

import asyncio

from hypothesis import given, settings, HealthCheck
from hypothesis import strategies as st


# Strategy: generate a single input target dict
_target_strategy = st.fixed_dictionaries(
    {
        "url": st.from_regex(r"https?://[a-z]{3,10}\.example\.com/[a-z]{1,10}", fullmatch=True),
        "param_name": st.from_regex(r"[a-z][a-z0-9_]{0,9}", fullmatch=True),
        "param_type": st.sampled_from(["query", "body", "path"]),
    }
)

# Strategy: generate a list of 1–10 distinct targets
_targets_strategy = st.lists(_target_strategy, min_size=1, max_size=10)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(targets=_targets_strategy)
def test_sqli_payload_coverage_per_target(targets):
    """**Property 17: Security attack payload coverage**

    For every input target, ``run_sqli_tests`` must produce at least one
    SecurityFinding whose evidence references that target's param_name.

    **Validates: Requirements 7.1, 7.2**
    """
    findings = asyncio.get_event_loop().run_until_complete(
        run_sqli_tests(targets)
    )

    for target in targets:
        param = target["param_name"]
        matching = [
            f for f in findings
            if f.evidence.get("param_name") == param
            and f.evidence.get("payload")  # non-empty payload
        ]
        assert len(matching) >= 1, (
            f"No SQLi finding with a payload found for target param '{param}'"
        )
