"""Tests for Docker container lifecycle management."""

from __future__ import annotations

import threading
import time
from unittest.mock import MagicMock, patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.orchestrator.docker_manager import (
    ContainerInfo,
    DockerManager,
    DockerUnavailableError,
    _NETWORK_MODES,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


class FakeContainer:
    """Minimal stand-in for a docker Container object."""

    def __init__(self, cid: str = "abc123def456"):
        self.id = cid
        self.short_id = cid[:12]
        self._stopped = False
        self._removed = False

    def stop(self, timeout=10):
        self._stopped = True

    def remove(self, force=False):
        self._removed = True

    def stats(self, stream=False):
        return {
            "cpu_stats": {"cpu_usage": {"total_usage": 100}},
            "memory_stats": {"usage": 1024},
        }


@pytest.fixture
def mock_docker_client():
    client = MagicMock()
    client.ping.return_value = True
    return client


@pytest.fixture
def manager(mock_docker_client):
    """Return a DockerManager with a mocked Docker client."""
    with patch(
        "autoqa_secops.orchestrator.docker_manager._get_docker_client",
        return_value=mock_docker_client,
    ):
        mgr = DockerManager()
    return mgr


# ---------------------------------------------------------------------------
# Tests: start_container
# ---------------------------------------------------------------------------


class TestStartContainer:
    def test_returns_container_info(self, manager, mock_docker_client):
        fake = FakeContainer("container-id-1")
        mock_docker_client.containers.run.return_value = fake

        info = manager.start_container("security", {"session_id": "sess-1"})

        assert isinstance(info, ContainerInfo)
        assert info.container_id == "container-id-1"
        assert info.agent_type == "security"
        assert info.session_id == "sess-1"

    def test_security_agent_gets_none_network(self, manager, mock_docker_client):
        fake = FakeContainer()
        mock_docker_client.containers.run.return_value = fake

        info = manager.start_container("security", {"session_id": "s1"})

        assert info.network_mode == "none"
        mock_docker_client.containers.run.assert_called_once()
        call_kwargs = mock_docker_client.containers.run.call_args[1]
        assert call_kwargs["network_mode"] == "none"

    def test_ui_agent_gets_bridge_network(self, manager, mock_docker_client):
        fake = FakeContainer()
        mock_docker_client.containers.run.return_value = fake

        info = manager.start_container("ui", {"session_id": "s1"})

        assert info.network_mode == "bridge"

    def test_api_agent_gets_bridge_network(self, manager, mock_docker_client):
        fake = FakeContainer()
        mock_docker_client.containers.run.return_value = fake

        info = manager.start_container("api", {"session_id": "s1"})

        assert info.network_mode == "bridge"

    def test_unknown_agent_defaults_to_none_network(self, manager, mock_docker_client):
        fake = FakeContainer()
        mock_docker_client.containers.run.return_value = fake

        info = manager.start_container("unknown", {"session_id": "s1"})

        assert info.network_mode == "none"

    def test_custom_resource_limits(self, manager, mock_docker_client):
        fake = FakeContainer()
        mock_docker_client.containers.run.return_value = fake

        config = {
            "session_id": "s1",
            "cpu_period": 200_000,
            "cpu_quota": 100_000,
            "mem_limit": "1g",
            "execution_time": 600,
        }
        info = manager.start_container("ui", config)

        assert info.cpu_period == 200_000
        assert info.cpu_quota == 100_000
        assert info.mem_limit == "1g"
        assert info.execution_time_limit == 600

        call_kwargs = mock_docker_client.containers.run.call_args[1]
        assert call_kwargs["cpu_period"] == 200_000
        assert call_kwargs["cpu_quota"] == 100_000
        assert call_kwargs["mem_limit"] == "1g"

    def test_docker_failure_raises_unavailable_error(self, manager, mock_docker_client):
        mock_docker_client.containers.run.side_effect = RuntimeError("no daemon")

        with pytest.raises(DockerUnavailableError, match="no daemon"):
            manager.start_container("security", {"session_id": "s1"})

    def test_container_tracked_by_session(self, manager, mock_docker_client):
        fake = FakeContainer("c1")
        mock_docker_client.containers.run.return_value = fake

        manager.start_container("ui", {"session_id": "sess-a"})

        assert "sess-a" in manager._containers
        assert len(manager._containers["sess-a"]) == 1


# ---------------------------------------------------------------------------
# Tests: stop_container
# ---------------------------------------------------------------------------


class TestStopContainer:
    def test_stop_removes_container(self, manager, mock_docker_client):
        fake = FakeContainer("c1")
        mock_docker_client.containers.run.return_value = fake
        mock_docker_client.containers.get.return_value = fake

        manager.start_container("ui", {"session_id": "s1"})
        manager.stop_container("c1")

        assert fake._stopped
        assert fake._removed

    def test_stop_unknown_container_does_not_raise(self, manager, mock_docker_client):
        mock_docker_client.containers.get.side_effect = Exception("not found")
        # Should not raise
        manager.stop_container("nonexistent")


# ---------------------------------------------------------------------------
# Tests: cleanup_session_containers
# ---------------------------------------------------------------------------


class TestCleanupSession:
    def test_cleanup_removes_all_session_containers(self, manager, mock_docker_client):
        fakes = [FakeContainer(f"c{i}") for i in range(3)]
        mock_docker_client.containers.run.side_effect = fakes
        mock_docker_client.containers.get.side_effect = lambda cid: {
            f.id: f for f in fakes
        }.get(cid, MagicMock())

        for f in fakes:
            manager.start_container("ui", {"session_id": "sess-x"})

        assert len(manager._containers.get("sess-x", [])) == 3

        manager.cleanup_session_containers("sess-x")

        assert manager._containers.get("sess-x") is None
        for f in fakes:
            assert f._stopped
            assert f._removed

    def test_cleanup_nonexistent_session_is_noop(self, manager):
        manager.cleanup_session_containers("no-such-session")


# ---------------------------------------------------------------------------
# Tests: check_resource_violation
# ---------------------------------------------------------------------------


class TestCheckResourceViolation:
    def test_no_violation_returns_none(self, manager, mock_docker_client):
        fake = FakeContainer("c1")
        mock_docker_client.containers.run.return_value = fake
        mock_docker_client.containers.get.return_value = fake

        info = manager.start_container("ui", {"session_id": "s1", "execution_time": 9999})

        result = manager.check_resource_violation(
            "c1", {"cpu_limit": 999_999, "memory_limit": 999_999}
        )
        assert result is None

    def test_execution_time_violation(self, manager, mock_docker_client):
        fake = FakeContainer("c1")
        mock_docker_client.containers.run.return_value = fake

        info = manager.start_container("ui", {"session_id": "s1", "execution_time": 9999})
        # Backdate started_at to simulate elapsed time
        info.started_at = time.monotonic() - 500

        result = manager.check_resource_violation("c1", {"execution_time_limit": 100})
        assert result is not None
        assert "Execution time" in result

    def test_unknown_container_returns_none(self, manager):
        result = manager.check_resource_violation("unknown", {})
        assert result is None


# ---------------------------------------------------------------------------
# Tests: DockerUnavailableError on init
# ---------------------------------------------------------------------------


class TestDockerUnavailable:
    def test_missing_docker_package(self):
        with patch(
            "autoqa_secops.orchestrator.docker_manager._get_docker_client",
            side_effect=DockerUnavailableError("not installed"),
        ):
            with pytest.raises(DockerUnavailableError, match="not installed"):
                DockerManager()

    def test_daemon_not_running(self):
        with patch(
            "autoqa_secops.orchestrator.docker_manager._get_docker_client",
            side_effect=DockerUnavailableError("not reachable"),
        ):
            with pytest.raises(DockerUnavailableError, match="not reachable"):
                DockerManager()


# ---------------------------------------------------------------------------
# Property-Based Tests: Container resource limit enforcement
# ---------------------------------------------------------------------------
# Feature: autoqa-secops-agent, Property 31: Container resource limit enforcement
# Validates: Requirements 12.3

def _make_resource_limits(cpu_percent, memory_mb, execution_time_seconds):
    """Convert human-readable metrics to the units used by check_resource_violation."""
    return {
        "cpu_limit": cpu_percent,
        "memory_limit": memory_mb * 1024 * 1024,  # MB -> bytes
        "execution_time_limit": execution_time_seconds,
    }


@settings(max_examples=100)
@given(
    # Resource usage metrics
    cpu_usage=st.floats(min_value=0.0, max_value=200.0, allow_nan=False, allow_infinity=False),
    memory_mb=st.integers(min_value=0, max_value=8192),
    elapsed_seconds=st.floats(min_value=0.0, max_value=3600.0, allow_nan=False, allow_infinity=False),
    # Resource limits
    cpu_limit=st.floats(min_value=0.0, max_value=200.0, allow_nan=False, allow_infinity=False),
    memory_limit_mb=st.integers(min_value=0, max_value=8192),
    time_limit=st.floats(min_value=0.0, max_value=3600.0, allow_nan=False, allow_infinity=False),
)
def test_property_31_resource_limit_enforcement(
    cpu_usage,
    memory_mb,
    elapsed_seconds,
    cpu_limit,
    memory_limit_mb,
    time_limit,
):
    """Property 31: violation is flagged iff any metric exceeds its limit.

    Feature: autoqa-secops-agent, Property 31: Container resource limit enforcement
    Validates: Requirements 12.3
    """
    memory_bytes = memory_mb * 1024 * 1024
    memory_limit_bytes = memory_limit_mb * 1024 * 1024

    mock_client = MagicMock()
    mock_client.ping.return_value = True

    fake = FakeContainer("prop31-container")
    fake.stats = lambda stream=False: {
        "cpu_stats": {"cpu_usage": {"total_usage": cpu_usage}},
        "memory_stats": {"usage": memory_bytes},
    }
    mock_client.containers.run.return_value = fake
    mock_client.containers.get.return_value = fake

    with patch(
        "autoqa_secops.orchestrator.docker_manager._get_docker_client",
        return_value=mock_client,
    ):
        mgr = DockerManager()

    # Use a large execution_time so the container's own timer doesn't interfere
    info = mgr.start_container("ui", {"session_id": "prop31-sess", "execution_time": 99999})

    # Backdate started_at to simulate elapsed time
    info.started_at = time.monotonic() - elapsed_seconds

    limits = {
        "cpu_limit": cpu_usage,  # will be overridden below
        "memory_limit": memory_limit_bytes,
        "execution_time_limit": time_limit,
    }
    # Override cpu_limit with the generated limit value
    limits["cpu_limit"] = cpu_limit

    result = mgr.check_resource_violation("prop31-container", limits)

    # Determine expected outcome: violation iff any metric exceeds its limit
    any_exceeded = (
        elapsed_seconds > time_limit
        or cpu_usage > cpu_limit
        or memory_bytes > memory_limit_bytes
    )

    if any_exceeded:
        assert result is not None, (
            f"Expected a violation but got None. "
            f"elapsed={elapsed_seconds:.2f}s > time_limit={time_limit:.2f}s: {elapsed_seconds > time_limit}, "
            f"cpu={cpu_usage} > cpu_limit={cpu_limit}: {cpu_usage > cpu_limit}, "
            f"mem={memory_bytes} > mem_limit={memory_limit_bytes}: {memory_bytes > memory_limit_bytes}"
        )
    else:
        assert result is None, (
            f"Expected no violation but got: {result!r}. "
            f"elapsed={elapsed_seconds:.2f}s, time_limit={time_limit:.2f}s, "
            f"cpu={cpu_usage}, cpu_limit={cpu_limit}, "
            f"mem={memory_bytes}, mem_limit={memory_limit_bytes}"
        )
