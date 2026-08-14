"""Redis-backed task queue with priority ordering and in-memory fallback."""

from __future__ import annotations

import heapq
import json
import logging
import threading
from dataclasses import asdict
from typing import Optional

from autoqa_secops.models.core import AgentTask
from autoqa_secops.models.enums import TaskStatus

logger = logging.getLogger(__name__)


class TaskQueue:
    """Task queue with Redis backend and in-memory fallback.

    Uses Redis sorted sets for priority-based ordering when available.
    Falls back to an in-memory heap queue when Redis is unavailable.
    Enforces a configurable concurrency limit on running tasks.
    """

    QUEUE_KEY = "autoqa:task_queue"

    def __init__(
        self,
        redis_url: str = "redis://localhost:6379",
        concurrency_limit: int = 10,
    ) -> None:
        self._concurrency_limit = concurrency_limit
        self._running_tasks: set[str] = set()
        self._lock = threading.Lock()
        self._use_redis = False
        self._redis = None

        try:
            import redis as redis_lib

            self._redis = redis_lib.Redis.from_url(
                redis_url, decode_responses=True, socket_connect_timeout=2
            )
            self._redis.ping()
            self._use_redis = True
            logger.info("Connected to Redis task queue at %s", redis_url)
        except Exception:
            logger.warning(
                "Redis unavailable at %s — falling back to in-memory queue. "
                "Task persistence and reliability are degraded.",
                redis_url,
            )
            self._use_redis = False
            # In-memory fallback: min-heap with negated priority for max-priority-first
            self._heap: list[tuple[int, int, str]] = []
            self._counter = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def enqueue(self, task: AgentTask) -> None:
        """Add a task to the queue."""
        task_data = self._serialize_task(task)

        if self._use_redis:
            try:
                # Sorted set score: negate priority so higher priority = lower score = dequeued first
                self._redis.zadd(self.QUEUE_KEY, {task_data: -task.priority})
                return
            except Exception:
                logger.warning(
                    "Redis write failed — falling back to in-memory queue."
                )
                self._fallback_to_memory()

        # In-memory path
        with self._lock:
            heapq.heappush(
                self._heap, (-task.priority, self._counter, task_data)
            )
            self._counter += 1

    def dequeue(self) -> Optional[AgentTask]:
        """Remove and return the highest-priority task, or None if empty.

        Returns None if the concurrency limit has been reached.
        """
        with self._lock:
            if len(self._running_tasks) >= self._concurrency_limit:
                return None

        task_data: Optional[str] = None

        if self._use_redis:
            try:
                # ZPOPMIN returns the member with the lowest score (highest priority)
                result = self._redis.zpopmin(self.QUEUE_KEY, count=1)
                if result:
                    task_data = result[0][0]
            except Exception:
                logger.warning(
                    "Redis read failed — falling back to in-memory queue."
                )
                self._fallback_to_memory()

        if task_data is None and not self._use_redis:
            with self._lock:
                if self._heap:
                    _, _, task_data = heapq.heappop(self._heap)

        if task_data is None:
            return None

        task = self._deserialize_task(task_data)
        with self._lock:
            self._running_tasks.add(task.task_id)
        return task

    def mark_complete(self, task_id: str) -> None:
        """Mark a task as no longer running, freeing a concurrency slot."""
        with self._lock:
            self._running_tasks.discard(task_id)

    def get_running_count(self) -> int:
        """Return the number of currently running tasks."""
        with self._lock:
            return len(self._running_tasks)

    @property
    def concurrency_limit(self) -> int:
        return self._concurrency_limit

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _fallback_to_memory(self) -> None:
        """Switch from Redis to in-memory mode.

        Drains any remaining Redis items into the heap so nothing is lost.
        """
        if not self._use_redis:
            return

        self._use_redis = False
        self._heap = []
        self._counter = 0

        if self._redis is not None:
            try:
                # Drain remaining items from Redis into the heap
                while True:
                    result = self._redis.zpopmin(self.QUEUE_KEY, count=1)
                    if not result:
                        break
                    task_data = result[0][0]
                    task = self._deserialize_task(task_data)
                    heapq.heappush(
                        self._heap,
                        (-task.priority, self._counter, task_data),
                    )
                    self._counter += 1
            except Exception:
                pass  # Best-effort drain

        logger.warning(
            "Switched to in-memory queue. Task persistence is degraded."
        )

    @staticmethod
    def _serialize_task(task: AgentTask) -> str:
        """Serialize an AgentTask to a JSON string."""
        data = asdict(task)
        data["status"] = task.status.value
        return json.dumps(data, sort_keys=True)

    @staticmethod
    def _deserialize_task(task_data: str) -> AgentTask:
        """Deserialize a JSON string back to an AgentTask."""
        data = json.loads(task_data)
        data["status"] = TaskStatus(data["status"])
        return AgentTask(**data)
