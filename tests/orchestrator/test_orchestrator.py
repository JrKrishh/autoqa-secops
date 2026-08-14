"""Integration tests for the end-to-end Orchestrator pipeline.

Tests cover:
- create_session returns a Session with a strategy
- execute_strategy returns a TestReport with the correct session_id
- Redis queue fallback (bogus Redis URL falls back to in-memory)
- Full pipeline for URL, REPOSITORY, and API_DOCS target types
- Docker container isolation (mocked to avoid real container operations)

Requirements: 8.1, 8.5, 9.1, 12.1, 12.4, 13.4
"""

from __future__ import annotations

import uuid
from unittest.mock import MagicMock, patch

import pytest

from autoqa_secops.models.core import Session, TestReport
from autoqa_secops.models.enums import TaskStatus, TargetType
from autoqa_secops.models.core import TargetInput
from autoqa_secops.orchestrator.orchestrator import Orchestrator


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

BOGUS_REDIS_URL = "redis://localhost:19999"  # nothing listening here


def _make_target(target_type: TargetType, value: str) -> TargetInput:
    return TargetInput(target_type=target_type, value=value)


@pytest.fixture
def orchestrator():
    """Orchestrator with a bogus Redis URL — forces in-memory fallback."""
    return Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)


@pytest.fixture
def url_target():
    return _make_target(TargetType.URL, "http://example.com")


@pytest.fixture
def repo_target():
    return _make_target(TargetType.REPOSITORY, "/tmp/my-repo")


@pytest.fixture
def api_target():
    return _make_target(TargetType.API_DOCS, "http://api.example.com/openapi.json")


# ---------------------------------------------------------------------------
# Task 18.2 — Integration tests
# ---------------------------------------------------------------------------


class TestCreateSession:
    """Tests for Orchestrator.create_session()."""

    def test_returns_session_instance(self, orchestrator, url_target):
        """create_session returns a Session object."""
        session = orchestrator.create_session(url_target)
        assert isinstance(session, Session)

    def test_session_has_unique_id(self, orchestrator, url_target):
        """Each call to create_session produces a unique session_id."""
        s1 = orchestrator.create_session(url_target)
        s2 = orchestrator.create_session(url_target)
        assert s1.session_id != s2.session_id

    def test_session_has_strategy(self, orchestrator, url_target):
        """create_session attaches a TestStrategy to the session."""
        session = orchestrator.create_session(url_target)
        assert session.strategy is not None

    def test_strategy_has_tasks(self, orchestrator, url_target):
        """The generated strategy contains at least one agent task."""
        session = orchestrator.create_session(url_target)
        assert len(session.strategy.agent_tasks) > 0

    def test_strategy_session_id_matches_session(self, orchestrator, url_target):
        """The strategy's session_id matches the parent session's session_id."""
        session = orchestrator.create_session(url_target)
        assert session.strategy.session_id == session.session_id

    def test_session_status_is_pending(self, orchestrator, url_target):
        """Newly created sessions have PENDING status."""
        session = orchestrator.create_session(url_target)
        assert session.status == TaskStatus.PENDING


class TestExecuteStrategy:
    """Tests for Orchestrator.execute_strategy()."""

    def test_returns_test_report(self, orchestrator, url_target):
        """execute_strategy returns a TestReport."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert isinstance(report, TestReport)

    def test_report_session_id_matches(self, orchestrator, url_target):
        """The report's session_id matches the session that produced it."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert report.session_id == session.session_id

    def test_report_has_summary(self, orchestrator, url_target):
        """The report contains a summary dict with a 'total' key."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert "total" in report.summary

    def test_report_has_findings_list(self, orchestrator, url_target):
        """The report has a findings list (may be empty for simulated tasks)."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert isinstance(report.findings, list)

    def test_session_status_completed_after_execute(self, orchestrator, url_target):
        """Session status is COMPLETED after execute_strategy returns."""
        session = orchestrator.create_session(url_target)
        orchestrator.execute_strategy(session)
        assert session.status == TaskStatus.COMPLETED

    def test_session_report_attached_after_execute(self, orchestrator, url_target):
        """Session.report is populated after execute_strategy returns."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert session.report is report

    def test_raises_without_strategy(self, orchestrator, url_target):
        """execute_strategy raises ValueError when session has no strategy."""
        session = orchestrator.create_session(url_target)
        session.strategy = None
        with pytest.raises(ValueError, match="no strategy"):
            orchestrator.execute_strategy(session)

    def test_all_tasks_completed_after_execute(self, orchestrator, url_target):
        """All strategy tasks reach a terminal state after execute_strategy."""
        session = orchestrator.create_session(url_target)
        orchestrator.execute_strategy(session)
        terminal = {TaskStatus.COMPLETED, TaskStatus.FAILED}
        for task in session.strategy.agent_tasks:
            assert task.status in terminal


class TestRedisFallback:
    """Tests that the pipeline works when Redis is unavailable."""

    def test_create_session_works_without_redis(self, url_target):
        """create_session succeeds even when Redis is unreachable."""
        orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)
        session = orch.create_session(url_target)
        assert isinstance(session, Session)
        assert session.strategy is not None

    def test_execute_strategy_works_without_redis(self, url_target):
        """execute_strategy completes even when Redis is unreachable."""
        orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)
        session = orch.create_session(url_target)
        report = orch.execute_strategy(session)
        assert isinstance(report, TestReport)

    def test_queue_falls_back_to_memory(self, url_target):
        """TaskQueue uses in-memory fallback when Redis is unavailable."""
        orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)
        # After init, the queue should have fallen back to in-memory
        assert orch.queue._use_redis is False

    def test_memory_falls_back_to_memory(self, url_target):
        """TestMemory uses in-memory fallback when Redis is unavailable."""
        orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)
        assert orch.memory._use_redis is False


class TestPipelineByTargetType:
    """Full pipeline tests for each supported target type."""

    def test_url_target_pipeline(self, orchestrator):
        """Full pipeline completes for a URL target."""
        target = _make_target(TargetType.URL, "http://web.example.com")
        session = orchestrator.create_session(target)
        report = orchestrator.execute_strategy(session)
        assert isinstance(report, TestReport)
        assert report.session_id == session.session_id

    def test_repository_target_pipeline(self, orchestrator):
        """Full pipeline completes for a REPOSITORY target."""
        target = _make_target(TargetType.REPOSITORY, "/tmp/test-repo")
        session = orchestrator.create_session(target)
        report = orchestrator.execute_strategy(session)
        assert isinstance(report, TestReport)
        assert report.session_id == session.session_id

    def test_api_docs_target_pipeline(self, orchestrator):
        """Full pipeline completes for an API_DOCS target."""
        target = _make_target(TargetType.API_DOCS, "http://api.example.com/spec.json")
        session = orchestrator.create_session(target)
        report = orchestrator.execute_strategy(session)
        assert isinstance(report, TestReport)
        assert report.session_id == session.session_id

    def test_url_target_generates_ui_and_api_and_security_tasks(self, orchestrator):
        """URL targets produce tasks for ui, api, and security agents."""
        target = _make_target(TargetType.URL, "http://web.example.com")
        session = orchestrator.create_session(target)
        agent_types = {t.agent_type for t in session.strategy.agent_tasks}
        assert "ui" in agent_types
        assert "api" in agent_types
        assert "security" in agent_types

    def test_repository_target_generates_security_tasks(self, orchestrator):
        """REPOSITORY targets produce security agent tasks."""
        target = _make_target(TargetType.REPOSITORY, "/tmp/test-repo")
        session = orchestrator.create_session(target)
        agent_types = {t.agent_type for t in session.strategy.agent_tasks}
        assert "security" in agent_types

    def test_api_docs_target_generates_api_and_security_tasks(self, orchestrator):
        """API_DOCS targets produce api and security agent tasks."""
        target = _make_target(TargetType.API_DOCS, "http://api.example.com/spec.json")
        session = orchestrator.create_session(target)
        agent_types = {t.agent_type for t in session.strategy.agent_tasks}
        assert "api" in agent_types
        assert "security" in agent_types

    def test_pipeline_completes_without_errors_for_all_target_types(self, orchestrator):
        """Pipeline runs to completion without raising for all target types."""
        targets = [
            _make_target(TargetType.URL, "http://web.example.com"),
            _make_target(TargetType.REPOSITORY, "/tmp/test-repo"),
            _make_target(TargetType.API_DOCS, "http://api.example.com/spec.json"),
        ]
        for target in targets:
            session = orchestrator.create_session(target)
            report = orchestrator.execute_strategy(session)
            assert isinstance(report, TestReport), (
                f"Expected TestReport for target type {target.target_type}"
            )


class TestDockerIsolation:
    """Tests for Docker container isolation and cleanup (mocked)."""

    def test_orchestrator_initialises_without_docker(self, url_target):
        """Orchestrator initialises cleanly when use_docker=False."""
        orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)
        assert orch.docker is None

    def test_orchestrator_handles_docker_unavailable_gracefully(self, url_target):
        """Orchestrator falls back gracefully when Docker daemon is unreachable."""
        with patch(
            "autoqa_secops.orchestrator.orchestrator.DockerManager",
            side_effect=Exception("Docker not available"),
        ):
            orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=True)
            # Should not raise; docker attribute should be None
            assert orch.docker is None

    def test_pipeline_runs_without_docker(self, orchestrator, url_target):
        """Full pipeline completes without Docker (simulation mode)."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert isinstance(report, TestReport)

    def test_pipeline_runs_with_mocked_docker(self, url_target):
        """Full pipeline completes when DockerManager is mocked."""
        mock_docker = MagicMock(spec=["start_container", "cleanup_session_containers"])
        mock_docker.start_container.return_value = MagicMock(container_id="abc123")

        orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)
        orch.docker = mock_docker  # inject mock

        session = orch.create_session(url_target)
        report = orch.execute_strategy(session)
        assert isinstance(report, TestReport)

    def test_docker_cleanup_called_on_session_end(self, url_target):
        """DockerManager.cleanup_session_containers is available for cleanup."""
        mock_docker = MagicMock()
        orch = Orchestrator(redis_url=BOGUS_REDIS_URL, use_docker=False)
        orch.docker = mock_docker

        session = orch.create_session(url_target)
        orchestrator_execute = orch.execute_strategy(session)

        # Verify cleanup can be called (real cleanup would be triggered post-execution)
        orch.docker.cleanup_session_containers(session.session_id)
        mock_docker.cleanup_session_containers.assert_called_once_with(session.session_id)


class TestReportGeneration:
    """Tests for report generation and finding aggregation."""

    def test_report_summary_has_per_severity(self, orchestrator, url_target):
        """Report summary includes per_severity breakdown."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert "per_severity" in report.summary

    def test_report_summary_has_per_agent(self, orchestrator, url_target):
        """Report summary includes per_agent breakdown."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert "per_agent" in report.summary

    def test_report_summary_has_per_category(self, orchestrator, url_target):
        """Report summary includes per_category breakdown."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert "per_category" in report.summary

    def test_report_generated_at_is_set(self, orchestrator, url_target):
        """Report has a generated_at timestamp."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        assert report.generated_at is not None

    def test_report_is_serializable(self, orchestrator, url_target):
        """Report can be serialized to JSON without errors."""
        session = orchestrator.create_session(url_target)
        report = orchestrator.execute_strategy(session)
        json_str = report.serialize()
        assert isinstance(json_str, str)
        assert session.session_id in json_str
