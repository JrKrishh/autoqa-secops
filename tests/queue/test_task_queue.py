"""Unit tests for the TaskQueue class."""

import logging

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.models.core import AgentTask
from autoqa_secops.models.enums import TaskStatus
from autoqa_secops.queue.task_queue import TaskQueue


def _make_task(task_id: str = "t1", priority: int = 0) -> AgentTask:
    return AgentTask(
        task_id=task_id,
        agent_type="ui",
        action="crawl",
        params={},
        status=TaskStatus.PENDING,
        priority=priority,
    )


def _make_memory_queue(concurrency_limit: int = 10) -> TaskQueue:
    """Create a TaskQueue that uses in-memory fallback (bogus Redis URL)."""
    return TaskQueue(
        redis_url="redis://localhost:59999",
        concurrency_limit=concurrency_limit,
    )


class TestTaskQueueInMemory:
    """Tests using the in-memory fallback (no Redis)."""

    def test_enqueue_dequeue_single_task(self):
        q = _make_memory_queue()
        task = _make_task("t1", priority=5)
        q.enqueue(task)
        result = q.dequeue()
        assert result is not None
        assert result.task_id == "t1"
        assert result.priority == 5

    def test_dequeue_empty_returns_none(self):
        q = _make_memory_queue()
        assert q.dequeue() is None

    def test_priority_ordering(self):
        q = _make_memory_queue()
        q.enqueue(_make_task("low", priority=1))
        q.enqueue(_make_task("high", priority=10))
        q.enqueue(_make_task("mid", priority=5))

        first = q.dequeue()
        second = q.dequeue()
        third = q.dequeue()

        assert first.task_id == "high"
        assert second.task_id == "mid"
        assert third.task_id == "low"

    def test_same_priority_fifo(self):
        q = _make_memory_queue()
        q.enqueue(_make_task("a", priority=5))
        q.enqueue(_make_task("b", priority=5))
        q.enqueue(_make_task("c", priority=5))

        assert q.dequeue().task_id == "a"
        assert q.dequeue().task_id == "b"
        assert q.dequeue().task_id == "c"

    def test_concurrency_limit_blocks_dequeue(self):
        q = _make_memory_queue(concurrency_limit=2)
        q.enqueue(_make_task("t1", priority=1))
        q.enqueue(_make_task("t2", priority=2))
        q.enqueue(_make_task("t3", priority=3))

        # Dequeue two tasks (fills concurrency slots)
        q.dequeue()
        q.dequeue()

        # Third dequeue should return None (limit reached)
        assert q.dequeue() is None

    def test_mark_complete_frees_slot(self):
        q = _make_memory_queue(concurrency_limit=1)
        q.enqueue(_make_task("t1", priority=5))
        q.enqueue(_make_task("t2", priority=3))

        task1 = q.dequeue()
        assert task1.task_id == "t1"

        # Limit reached
        assert q.dequeue() is None

        # Free the slot
        q.mark_complete("t1")
        task2 = q.dequeue()
        assert task2 is not None
        assert task2.task_id == "t2"

    def test_get_running_count(self):
        q = _make_memory_queue()
        assert q.get_running_count() == 0

        q.enqueue(_make_task("t1"))
        q.dequeue()
        assert q.get_running_count() == 1

        q.mark_complete("t1")
        assert q.get_running_count() == 0

    def test_concurrency_limit_property(self):
        q = _make_memory_queue(concurrency_limit=7)
        assert q.concurrency_limit == 7


class TestTaskQueueRedisFallback:
    """Tests verifying Redis fallback behavior."""

    def test_falls_back_to_memory_when_redis_unavailable(self, caplog):
        with caplog.at_level(logging.WARNING):
            q = TaskQueue(redis_url="redis://localhost:59999", concurrency_limit=5)

        assert q._use_redis is False
        assert "falling back to in-memory queue" in caplog.text.lower()

        # Should still work with in-memory
        q.enqueue(_make_task("t1", priority=3))
        result = q.dequeue()
        assert result is not None
        assert result.task_id == "t1"


class TestTaskSerialization:
    """Tests for task serialization round-trip."""

    def test_serialize_deserialize_round_trip(self):
        task = AgentTask(
            task_id="test-123",
            agent_type="security",
            action="run_sqli_tests",
            params={"target": "https://example.com"},
            status=TaskStatus.PENDING,
            retry_count=1,
            max_retries=5,
            priority=8,
        )
        data = TaskQueue._serialize_task(task)
        restored = TaskQueue._deserialize_task(data)

        assert restored.task_id == task.task_id
        assert restored.agent_type == task.agent_type
        assert restored.action == task.action
        assert restored.params == task.params
        assert restored.status == task.status
        assert restored.retry_count == task.retry_count
        assert restored.max_retries == task.max_retries
        assert restored.priority == task.priority


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

# Strategy for generating a single AgentTask with a Hypothesis-controlled priority
_agent_task_st = st.builds(
    AgentTask,
    task_id=st.uuids().map(str),
    agent_type=st.just("ui"),
    action=st.just("crawl"),
    params=st.just({}),
    status=st.just(TaskStatus.PENDING),
    priority=st.integers(min_value=0, max_value=100),
)


@settings(max_examples=100)
@given(tasks=st.lists(_agent_task_st, min_size=1, max_size=10))
def test_priority_queue_ordering(tasks: list[AgentTask]) -> None:
    """Property 33: Priority queue ordering.

    Validates: Requirements 13.3

    Feature: autoqa-secops-agent
    Property 33: Priority queue ordering

    Enqueue tasks with Hypothesis-generated priorities; verify dequeue order
    is non-increasing (descending) by priority.
    """
    # Use in-memory queue (bogus Redis URL forces fallback)
    q = TaskQueue(
        redis_url="redis://localhost:59999",
        concurrency_limit=len(tasks) + 1,
    )

    for task in tasks:
        q.enqueue(task)

    dequeued: list[AgentTask] = []
    while True:
        result = q.dequeue()
        if result is None:
            break
        dequeued.append(result)

    assert len(dequeued) == len(tasks), (
        f"Expected {len(tasks)} tasks dequeued, got {len(dequeued)}"
    )

    priorities = [t.priority for t in dequeued]
    for i in range(len(priorities) - 1):
        assert priorities[i] >= priorities[i + 1], (
            f"Priority order violated at index {i}: "
            f"{priorities[i]} < {priorities[i + 1]} in sequence {priorities}"
        )


@settings(max_examples=100)
@given(
    concurrency_limit=st.integers(min_value=1, max_value=10),
    tasks=st.lists(_agent_task_st, min_size=1, max_size=20),
)
def test_concurrency_limit_enforcement(
    concurrency_limit: int, tasks: list[AgentTask]
) -> None:
    """Property 32: Concurrency limit enforcement.

    Validates: Requirements 13.2

    Feature: autoqa-secops-agent
    Property 32: Concurrency limit enforcement

    Simulate task streams with Hypothesis-generated concurrency limits; verify
    running task count never exceeds the limit. Also verifies that after marking
    tasks complete, more tasks can be dequeued up to the limit again.
    """
    q = TaskQueue(
        redis_url="redis://localhost:59999",
        concurrency_limit=concurrency_limit,
    )

    for task in tasks:
        q.enqueue(task)

    # Phase 1: dequeue until blocked; running count must never exceed the limit
    dequeued: list[AgentTask] = []
    while True:
        result = q.dequeue()
        if result is None:
            break
        dequeued.append(result)
        running = q.get_running_count()
        assert running <= concurrency_limit, (
            f"Running count {running} exceeded concurrency limit {concurrency_limit}"
        )

    # At this point the queue is either empty or the limit is saturated
    assert q.get_running_count() <= concurrency_limit

    # Phase 2: mark all running tasks complete and verify more can be dequeued
    for task in dequeued:
        q.mark_complete(task.task_id)

    assert q.get_running_count() == 0

    # Any remaining tasks in the queue should now be dequeueable again
    second_round: list[AgentTask] = []
    while True:
        result = q.dequeue()
        if result is None:
            break
        second_round.append(result)
        running = q.get_running_count()
        assert running <= concurrency_limit, (
            f"Running count {running} exceeded concurrency limit {concurrency_limit} "
            "in second round"
        )

    # Together, both rounds must account for all enqueued tasks
    total_dequeued = len(dequeued) + len(second_round)
    assert total_dequeued == len(tasks), (
        f"Expected {len(tasks)} total tasks dequeued across both rounds, "
        f"got {total_dequeued}"
    )
