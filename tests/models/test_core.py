"""Unit tests for core data models and enums."""

from datetime import datetime, timezone

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.models.enums import (
    FindingCategory,
    Severity,
    TargetType,
    TaskStatus,
)
from autoqa_secops.models.core import (
    AgentTask,
    Endpoint,
    EndpointCatalog,
    Finding,
    FixSuggestion,
    PageInfo,
    PullRequest,
    Session,
    SiteMap,
    TargetInput,
    TestReport,
    TestStrategy,
    UserJourney,
)

# ---------------------------------------------------------------------------
# Hypothesis strategies for TestReport
# ---------------------------------------------------------------------------

_json_text = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs",),  # exclude surrogates
        blacklist_characters=("\x00",),
    ),
    min_size=0,
    max_size=50,
)

_json_value = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-1000, max_value=1000),
    _json_text,
)

_evidence_strategy = st.dictionaries(
    keys=_json_text.filter(lambda s: len(s) > 0),
    values=_json_value,
    max_size=5,
)

_finding_strategy = st.builds(
    Finding,
    finding_id=_json_text.filter(lambda s: len(s) > 0),
    category=st.sampled_from(FindingCategory),
    severity=st.sampled_from(Severity),
    title=_json_text,
    description=_json_text,
    evidence=_evidence_strategy,
    source_agent=_json_text,
    affected_component=_json_text,
    cluster_id=st.one_of(st.none(), _json_text.filter(lambda s: len(s) > 0)),
)

# datetime with microsecond precision (isoformat round-trips cleanly)
_datetime_strategy = st.datetimes(
    min_value=datetime(2000, 1, 1),
    max_value=datetime(2100, 12, 31),
    timezones=st.none(),  # naive datetimes only; fromisoformat handles these
)

_summary_strategy = st.dictionaries(
    keys=_json_text.filter(lambda s: len(s) > 0),
    values=st.integers(min_value=0, max_value=1000),
    max_size=10,
)

_test_report_strategy = st.builds(
    TestReport,
    session_id=_json_text.filter(lambda s: len(s) > 0),
    findings=st.lists(_finding_strategy, max_size=10),
    summary=_summary_strategy,
    generated_at=_datetime_strategy,
)


class TestEnums:
    def test_target_type_values(self):
        assert TargetType.URL.value == "url"
        assert TargetType.REPOSITORY.value == "repository"
        assert TargetType.API_DOCS.value == "api_docs"

    def test_severity_values(self):
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"

    def test_task_status_values(self):
        assert TaskStatus.PENDING.value == "pending"
        assert TaskStatus.RUNNING.value == "running"
        assert TaskStatus.COMPLETED.value == "completed"
        assert TaskStatus.FAILED.value == "failed"
        assert TaskStatus.RETRYING.value == "retrying"

    def test_finding_category_values(self):
        assert FindingCategory.UI_DEFECT.value == "ui_defect"
        assert FindingCategory.SQLI.value == "sqli"
        assert FindingCategory.XSS.value == "xss"
        assert FindingCategory.CSRF.value == "csrf"
        assert FindingCategory.VULNERABLE_DEPENDENCY.value == "vulnerable_dependency"
        # remaining members
        assert FindingCategory.CONSOLE_ERROR.value == "console_error"
        assert FindingCategory.API_SERVER_ERROR.value == "api_server_error"
        assert FindingCategory.API_DATA_LEAK.value == "api_data_leak"
        assert FindingCategory.AUTH_FAILURE.value == "auth_failure"
        assert FindingCategory.BROKEN_AUTH.value == "broken_auth"
        assert FindingCategory.MISSING_HEADER.value == "missing_header"
        assert FindingCategory.INSECURE_COOKIE.value == "insecure_cookie"

    def test_finding_category_count(self):
        assert len(FindingCategory) == 12

    def test_enum_membership(self):
        """All enum members are accessible by value via the enum constructor."""
        for member in TargetType:
            assert TargetType(member.value) is member
        for member in Severity:
            assert Severity(member.value) is member
        for member in TaskStatus:
            assert TaskStatus(member.value) is member
        for member in FindingCategory:
            assert FindingCategory(member.value) is member


class TestTargetInput:
    def test_creation(self):
        t = TargetInput(target_type=TargetType.URL, value="https://example.com")
        assert t.target_type == TargetType.URL
        assert t.value == "https://example.com"
        assert t.config == {}

    def test_with_config(self):
        t = TargetInput(
            target_type=TargetType.REPOSITORY,
            value="/path/to/repo",
            config={"branch": "main"},
        )
        assert t.config == {"branch": "main"}


class TestAgentTask:
    def test_defaults(self):
        task = AgentTask(
            task_id="t1",
            agent_type="ui",
            action="crawl",
            params={"url": "https://example.com"},
            status=TaskStatus.PENDING,
        )
        assert task.retry_count == 0
        assert task.max_retries == 3
        assert task.priority == 0


class TestFinding:
    def test_creation_with_optional_cluster(self):
        f = Finding(
            finding_id="f1",
            category=FindingCategory.XSS,
            severity=Severity.HIGH,
            title="XSS in search",
            description="Reflected XSS found",
            evidence={"payload": "<script>alert(1)</script>"},
            source_agent="security",
            affected_component="/search",
        )
        assert f.cluster_id is None

    def test_creation_with_cluster(self):
        f = Finding(
            finding_id="f1",
            category=FindingCategory.XSS,
            severity=Severity.HIGH,
            title="XSS in search",
            description="Reflected XSS found",
            evidence={"payload": "<script>alert(1)</script>"},
            source_agent="security",
            affected_component="/search",
            cluster_id="cluster-1",
        )
        assert f.cluster_id == "cluster-1"


class TestTestReport:
    def _make_report(self):
        findings = [
            Finding(
                finding_id="f1",
                category=FindingCategory.SQLI,
                severity=Severity.CRITICAL,
                title="SQL Injection",
                description="SQL injection in login",
                evidence={"request": "' OR 1=1 --"},
                source_agent="security",
                affected_component="/login",
            ),
            Finding(
                finding_id="f2",
                category=FindingCategory.MISSING_HEADER,
                severity=Severity.LOW,
                title="Missing CSP",
                description="No Content-Security-Policy header",
                evidence={"headers": {}},
                source_agent="security",
                affected_component="/",
                cluster_id="headers-cluster",
            ),
        ]
        return TestReport(
            session_id="sess-1",
            findings=findings,
            summary={"total": 2, "critical": 1, "low": 1},
            generated_at=datetime(2024, 1, 15, 10, 30, 0),
        )

    def test_serialize_returns_json_string(self):
        report = self._make_report()
        json_str = report.serialize()
        assert isinstance(json_str, str)
        assert "sess-1" in json_str
        assert "SQL Injection" in json_str

    def test_deserialize_round_trip(self):
        report = self._make_report()
        json_str = report.serialize()
        restored = TestReport.deserialize(json_str)

        assert restored.session_id == report.session_id
        assert restored.generated_at == report.generated_at
        assert restored.summary == report.summary
        assert len(restored.findings) == len(report.findings)

        for orig, rest in zip(report.findings, restored.findings):
            assert rest.finding_id == orig.finding_id
            assert rest.category == orig.category
            assert rest.severity == orig.severity
            assert rest.title == orig.title
            assert rest.description == orig.description
            assert rest.evidence == orig.evidence
            assert rest.source_agent == orig.source_agent
            assert rest.affected_component == orig.affected_component
            assert rest.cluster_id == orig.cluster_id

    def test_empty_findings_round_trip(self):
        report = TestReport(
            session_id="sess-empty",
            findings=[],
            summary={"total": 0},
            generated_at=datetime(2024, 6, 1, 0, 0, 0),
        )
        restored = TestReport.deserialize(report.serialize())
        assert restored.session_id == "sess-empty"
        assert restored.findings == []
        assert restored.summary == {"total": 0}


class TestEndpoint:
    def test_defaults(self):
        e = Endpoint(url="/api/users", method="GET", parameters=[])
        assert e.response_schema is None
        assert e.requires_auth is False
        assert e.source == "intercepted"


class TestFixSuggestion:
    def test_defaults(self):
        fix = FixSuggestion(
            finding_id="f1",
            file_path="app.py",
            original_code="x = input()",
            fixed_code="x = sanitize(input())",
            explanation="Sanitize user input",
            regression_test="def test_sanitize(): ...",
        )
        assert fix.validation_passed is False


class TestPullRequest:
    def test_optional_url(self):
        fix = FixSuggestion(
            finding_id="f1",
            file_path="app.py",
            original_code="x",
            fixed_code="y",
            explanation="fix",
            regression_test="test",
        )
        pr = PullRequest(
            branch_name="fix/f1",
            title="Fix SQL injection",
            description="Fixes finding f1",
            fix=fix,
        )
        assert pr.url is None

    def test_url_set(self):
        fix = FixSuggestion(
            finding_id="f2",
            file_path="app.py",
            original_code="a",
            fixed_code="b",
            explanation="fix",
            regression_test="test",
        )
        pr = PullRequest(
            branch_name="fix/f2",
            title="Fix XSS",
            description="Fixes finding f2",
            fix=fix,
            url="https://github.com/org/repo/pull/42",
        )
        assert pr.url == "https://github.com/org/repo/pull/42"


class TestSession:
    def test_optional_strategy_and_report_default_to_none(self):
        target = TargetInput(target_type=TargetType.URL, value="https://example.com")
        session = Session(
            session_id="s1",
            target=target,
            created_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
            status=TaskStatus.PENDING,
        )
        assert session.strategy is None
        assert session.report is None

    def test_strategy_and_report_can_be_set(self):
        target = TargetInput(target_type=TargetType.URL, value="https://example.com")
        strategy = TestStrategy(
            session_id="s1",
            agent_tasks=[],
            priority_areas=[],
            created_at=datetime(2024, 1, 1),
        )
        report = TestReport(
            session_id="s1",
            findings=[],
            summary={},
            generated_at=datetime(2024, 1, 1),
        )
        session = Session(
            session_id="s1",
            target=target,
            created_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
            status=TaskStatus.COMPLETED,
            strategy=strategy,
            report=report,
        )
        assert session.strategy is strategy
        assert session.report is report


class TestPageInfo:
    def test_creation(self):
        page = PageInfo(
            url="https://example.com",
            title="Home",
            dom_snapshot="<html></html>",
            links=["https://example.com/about"],
            forms=[{"action": "/submit", "method": "post"}],
            status_code=200,
        )
        assert page.url == "https://example.com"
        assert page.status_code == 200
        assert len(page.links) == 1

    def test_empty_links_and_forms(self):
        page = PageInfo(
            url="https://example.com/404",
            title="Not Found",
            dom_snapshot="",
            links=[],
            forms=[],
            status_code=404,
        )
        assert page.links == []
        assert page.forms == []


class TestSiteMap:
    def test_creation(self):
        page = PageInfo(
            url="https://example.com",
            title="Home",
            dom_snapshot="",
            links=[],
            forms=[],
            status_code=200,
        )
        sitemap = SiteMap(
            pages=[page],
            navigation_graph={"https://example.com": []},
        )
        assert len(sitemap.pages) == 1
        assert "https://example.com" in sitemap.navigation_graph

    def test_empty_sitemap(self):
        sitemap = SiteMap(pages=[], navigation_graph={})
        assert sitemap.pages == []
        assert sitemap.navigation_graph == {}


class TestUserJourney:
    def test_creation(self):
        journey = UserJourney(
            journey_id="j1",
            name="Login flow",
            steps=[
                {"action": "click", "selector": "#login-btn", "value": None, "description": "Click login"},
                {"action": "fill", "selector": "#username", "value": "user@example.com", "description": "Enter email"},
            ],
            functional_area="authentication",
        )
        assert journey.journey_id == "j1"
        assert len(journey.steps) == 2
        assert journey.functional_area == "authentication"

    def test_empty_steps(self):
        journey = UserJourney(
            journey_id="j2",
            name="Empty journey",
            steps=[],
            functional_area="misc",
        )
        assert journey.steps == []


class TestEndpointCatalog:
    def test_deduplicated_default(self):
        catalog = EndpointCatalog(endpoints=[])
        assert catalog.deduplicated is False

    def test_deduplicated_can_be_set(self):
        catalog = EndpointCatalog(endpoints=[], deduplicated=True)
        assert catalog.deduplicated is True


class TestEndpointResponseSchema:
    def test_response_schema_none_by_default(self):
        e = Endpoint(url="/api/items", method="POST", parameters=[{"name": "body"}])
        assert e.response_schema is None

    def test_response_schema_set(self):
        schema = {"type": "object", "properties": {"id": {"type": "integer"}}}
        e = Endpoint(url="/api/items", method="GET", parameters=[], response_schema=schema)
        assert e.response_schema == schema


# ---------------------------------------------------------------------------
# Property 35: Test report serialization round trip
# Validates: Requirements 14.4
# ---------------------------------------------------------------------------

class TestTestReportSerializationRoundTrip:
    """
    Feature: autoqa-secops-agent
    Property 35: Test report serialization round trip
    Validates: Requirements 14.4
    """

    @given(report=_test_report_strategy)
    @settings(max_examples=100)
    def test_serialize_deserialize_round_trip(self, report: TestReport):
        """
        **Validates: Requirements 14.4**

        Property 35: For any valid TestReport, deserialize(serialize(report)) == report.
        """
        json_str = report.serialize()
        restored = TestReport.deserialize(json_str)

        assert restored.session_id == report.session_id
        assert restored.generated_at == report.generated_at
        assert restored.summary == report.summary
        assert len(restored.findings) == len(report.findings)

        for orig, rest in zip(report.findings, restored.findings):
            assert rest.finding_id == orig.finding_id
            assert rest.category == orig.category
            assert rest.severity == orig.severity
            assert rest.title == orig.title
            assert rest.description == orig.description
            assert rest.evidence == orig.evidence
            assert rest.source_agent == orig.source_agent
            assert rest.affected_component == orig.affected_component
            assert rest.cluster_id == orig.cluster_id
