"""Docker container lifecycle management for the AutoQA + SecOps Agent system.

Manages container creation, resource limits, network isolation, and cleanup
for agent execution in sandboxed Docker environments.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# Network modes per agent type (Requirement 12.1, 12.2)
_NETWORK_MODES: dict[str, str] = {
    "security": "none",
    "ui": "bridge",
    "api": "bridge",
}

# Default resource limits
_DEFAULT_CPU_PERIOD = 100_000  # microseconds
_DEFAULT_CPU_QUOTA = 50_000  # 50% of one CPU
_DEFAULT_MEM_LIMIT = "512m"
_DEFAULT_EXECUTION_TIME = 300  # seconds


@dataclass
class ContainerInfo:
    """Metadata for a running Docker container."""

    container_id: str
    agent_type: str
    session_id: str
    network_mode: str
    cpu_period: int
    cpu_quota: int
    mem_limit: str
    execution_time_limit: int
    started_at: float = field(default_factory=time.monotonic)


class DockerUnavailableError(Exception):
    """Raised when the Docker daemon is not reachable."""


class DockerManager:
    """Manages Docker container lifecycle for agent execution.

    Tracks containers by session_id, applies network isolation and resource
    limits, monitors execution time, and provides session-level cleanup.
    """

    def __init__(self) -> None:
        self._client = _get_docker_client()
        # session_id -> list of ContainerInfo
        self._containers: dict[str, list[ContainerInfo]] = {}
        self._lock = threading.Lock()
        self._timers: dict[str, threading.Timer] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start_container(
        self,
        agent_type: str,
        config: dict,
    ) -> ContainerInfo:
        """Start a Docker container for the given agent type.

        Args:
            agent_type: One of "security", "ui", "api".
            config: Dict with optional keys:
                - session_id (str): Session that owns this container.
                - image (str): Docker image name (default: "autoqa-{agent_type}").
                - cpu_period (int): CPU period in microseconds.
                - cpu_quota (int): CPU quota in microseconds.
                - mem_limit (str): Memory limit (e.g. "512m").
                - execution_time (int): Max seconds before forced termination.
                - command (str | list): Container command override.

        Returns:
            ContainerInfo describing the started container.

        Raises:
            DockerUnavailableError: If Docker daemon is not reachable.
        """
        session_id: str = config.get("session_id", "default")
        image: str = config.get("image", f"autoqa-{agent_type}")
        cpu_period: int = config.get("cpu_period", _DEFAULT_CPU_PERIOD)
        cpu_quota: int = config.get("cpu_quota", _DEFAULT_CPU_QUOTA)
        mem_limit: str = config.get("mem_limit", _DEFAULT_MEM_LIMIT)
        execution_time: int = config.get("execution_time", _DEFAULT_EXECUTION_TIME)
        command = config.get("command")

        network_mode = _NETWORK_MODES.get(agent_type, "none")

        try:
            container = self._client.containers.run(
                image,
                command=command,
                detach=True,
                network_mode=network_mode,
                cpu_period=cpu_period,
                cpu_quota=cpu_quota,
                mem_limit=mem_limit,
            )
        except Exception as exc:
            logger.error("Failed to start container for %s: %s", agent_type, exc)
            raise DockerUnavailableError(
                f"Could not start container for agent '{agent_type}': {exc}"
            ) from exc

        info = ContainerInfo(
            container_id=container.id,
            agent_type=agent_type,
            session_id=session_id,
            network_mode=network_mode,
            cpu_period=cpu_period,
            cpu_quota=cpu_quota,
            mem_limit=mem_limit,
            execution_time_limit=execution_time,
        )

        with self._lock:
            self._containers.setdefault(session_id, []).append(info)

        # Schedule forced termination after execution_time seconds
        self._schedule_timeout(info)

        logger.info(
            "Started container %s for agent=%s session=%s network=%s",
            container.short_id,
            agent_type,
            session_id,
            network_mode,
        )
        return info

    def stop_container(self, container_id: str) -> None:
        """Stop and remove a container by its ID.

        Silently ignores containers that are already stopped or removed.
        """
        self._cancel_timer(container_id)
        try:
            container = self._client.containers.get(container_id)
            container.stop(timeout=10)
            container.remove(force=True)
            logger.info("Stopped and removed container %s", container_id[:12])
        except Exception as exc:
            logger.warning("Could not stop container %s: %s", container_id[:12], exc)

        self._remove_from_tracking(container_id)

    def cleanup_session_containers(self, session_id: str) -> None:
        """Stop and remove all containers associated with a session.

        Args:
            session_id: The session whose containers should be cleaned up.
        """
        with self._lock:
            infos = list(self._containers.get(session_id, []))

        for info in infos:
            self.stop_container(info.container_id)

        with self._lock:
            self._containers.pop(session_id, None)

        logger.info(
            "Cleaned up %d container(s) for session %s", len(infos), session_id
        )

    def check_resource_violation(
        self, container_id: str, limits: dict
    ) -> Optional[str]:
        """Check whether a container exceeds configured resource limits.

        Args:
            container_id: The container to inspect.
            limits: Dict with keys cpu_limit, memory_limit, execution_time_limit.

        Returns:
            A description of the violation, or None if within limits.
        """
        info = self._find_info(container_id)
        if info is None:
            return None

        cpu_limit = limits.get("cpu_limit")
        memory_limit = limits.get("memory_limit")
        time_limit = limits.get(
            "execution_time_limit", info.execution_time_limit
        )

        # Check execution time
        elapsed = time.monotonic() - info.started_at
        if elapsed > time_limit:
            return (
                f"Execution time {elapsed:.1f}s exceeds limit {time_limit}s"
            )

        # Check live stats from Docker (best-effort)
        try:
            container = self._client.containers.get(container_id)
            stats = container.stats(stream=False)
            cpu_usage = stats.get("cpu_stats", {}).get("cpu_usage", {}).get(
                "total_usage", 0
            )
            mem_usage = stats.get("memory_stats", {}).get("usage", 0)

            if cpu_limit is not None and cpu_usage > cpu_limit:
                return f"CPU usage {cpu_usage} exceeds limit {cpu_limit}"
            if memory_limit is not None and mem_usage > memory_limit:
                return f"Memory usage {mem_usage} exceeds limit {memory_limit}"
        except Exception as exc:
            logger.debug("Could not fetch stats for %s: %s", container_id[:12], exc)

        return None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _schedule_timeout(self, info: ContainerInfo) -> None:
        """Schedule forced termination after the execution time limit."""
        timer = threading.Timer(
            info.execution_time_limit,
            self._timeout_handler,
            args=(info.container_id, info.session_id),
        )
        timer.daemon = True
        timer.start()
        with self._lock:
            self._timers[info.container_id] = timer

    def _timeout_handler(self, container_id: str, session_id: str) -> None:
        """Forcefully stop a container that exceeded its execution time."""
        logger.warning(
            "Container %s exceeded execution time limit, terminating",
            container_id[:12],
        )
        self.stop_container(container_id)

    def _cancel_timer(self, container_id: str) -> None:
        with self._lock:
            timer = self._timers.pop(container_id, None)
        if timer is not None:
            timer.cancel()

    def _remove_from_tracking(self, container_id: str) -> None:
        with self._lock:
            for session_id, infos in self._containers.items():
                self._containers[session_id] = [
                    i for i in infos if i.container_id != container_id
                ]

    def _find_info(self, container_id: str) -> Optional[ContainerInfo]:
        with self._lock:
            for infos in self._containers.values():
                for info in infos:
                    if info.container_id == container_id:
                        return info
        return None


def _get_docker_client():
    """Create a Docker client, raising a descriptive error if unavailable."""
    try:
        import docker

        client = docker.from_env()
        client.ping()
        return client
    except ImportError:
        logger.warning("docker package not installed")
        raise DockerUnavailableError(
            "The 'docker' Python package is not installed. "
            "Install it with: pip install docker"
        )
    except Exception as exc:
        logger.warning("Docker daemon not reachable: %s", exc)
        raise DockerUnavailableError(
            f"Docker daemon is not reachable: {exc}. "
            "Ensure Docker is installed and running."
        ) from exc
