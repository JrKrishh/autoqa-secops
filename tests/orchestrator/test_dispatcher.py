"""Property-based tests for task dispatch, retry logic, and completion detection.

Property 22: Task dependency ordering
Property 23: Task retry logic
Property 24: Strategy completion detection

Feature: autoqa-secops-agent
"""

from __future__ import annotations

import uuid

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.models.core import AgentTask
from autoqa_secops.models.enums import TaskStatus
from autoqa_secops.orchestrator.dispatcher import check_completion, dispatch_task, retry_task

# ---------------------------------------------------------------------------
# Shared helpers / strategies
# ---------------------------------------------------------------------------

_TERMINAL_STATUSES = {TaskStatus.COMPLETED, TaskStatus.FAILED}
_NON_TERMINAL_STATUSES = {
    s for s in TaskStatus if s not in _TERMINAL_STATUSES
}


def _make_task(
    status: TaskStatus = TaskStatus.PENDING,
    retry_count: int = 0,
    max_retries: int = 3,
) -> AgentTask:
    return AgentTask(
        task_id=str(uuid.uuid4()),
        agent_type="ui",
        action="crawl",
        params={},
        status=status,
        retry_count=retry_count,
        max_retries=max_retries,
    )


_task_status_st = st.sampled_from(list(TaskStatus))
_terminal_status_st = st.sampled_from(list(_TERMINAL_STATUSES))
_non_terminal_status_st = st.sampled_from(list(_NON_TERMINAL_STATUSES))


def _task_with_status_st(status_st: st.SearchStrategy) -> st.SearchStrategy:
    return status_st.map(lambda s: _make_task(status=s))


# ---------------------------------------------------------------------------
# Unit tests for dispatch_task
# ---------------------------------------------------------------------------


class TestDispatchTask:
    def test_no_dependencies_dispatches_immediately(self):
        task = _make_task()
        result = dispatch_task(task)
        assert result is True
        assert task.status == TaskStatus.RUNNING

    def test_all_completed_dependencies_dispatches(self):
        dep1 = _make_task(status=TaskStatus.COMPLETED)
        dep2 = _make_task(status=TaskStatus.COMPLETED)
        task = _make_task()
        result = dispatch_task(task, dependencies=[dep1, dep2])
        assert result is True
        assert task.status == TaskStatus.RUNNING

    def test_pending_dependency_blocks_dispatch(self):
        dep = _make_task(status=TaskStatus.PENDING)
        task = _make_task()
        result = dispatch_task(task, dependencies=[dep])
        assert result is False
        assert task.status == TaskStatus.PENDING

    def test_running_dependency_blocks_dispatch(self):
        dep = _make_task(status=TaskStatus.RUNNING)
        task = _make_task()
        result = dispatch_task(task, dependencies=[dep])
        assert result is False

    def test_failed_dependency_blocks_dispatch(self):
        dep = _make_task(status=TaskStatus.FAILED)
        task = _make_task()
        result = dispatch_task(task, dependencies=[dep])
        assert result is False

    def test_mixed_dependencies_blocks_if_any_not_completed(self):
        dep_done = _make_task(status=TaskStatus.COMPLETED)
        dep_pending = _make_task(status=TaskStatus.PENDING)
        task = _make_task()
        result = dispatch_task(task, dependencies=[dep_done, dep_pending])
        assert result is False

    def test_empty_dependencies_list_dispatches(self):
        task = _make_task()
        result = dispatch_task(task, dependencies=[])
        assert result is True
        assert task.status == TaskStatus.RUNNING


# ---------------------------------------------------------------------------
# Unit tests for retry_task
# ---------------------------------------------------------------------------


class TestRetryTask:
    def test_retry_increments_count_and_sets_retrying(self):
        task = _make_task(retry_count=0, max_retries=3)
        result = retry_task(task)
        assert result is True
        assert task.retry_count == 1
        assert task.status == TaskStatus.RETRYING

    def test_retry_at_max_sets_failed(self):
        task = _make_task(retry_count=3, max_retries=3)
        result = retry_task(task)
        assert result is False
        assert task.status == TaskStatus.FAILED

    def test_retry_just_below_max_succeeds(self):
        task = _make_task(retry_count=2, max_retries=3)
        result = retry_task(task)
        assert result is True
        assert task.retry_count == 3
        assert task.status == TaskStatus.RETRYING

    def test_zero_max_retries_immediately_fails(self):
        task = _make_task(retry_count=0, max_retries=0)
        result = retry_task(task)
        assert result is False
        assert task.status == TaskStatus.FAILED


# ---------------------------------------------------------------------------
# Unit tests for check_completion
# ---------------------------------------------------------------------------


class TestCheckCompletion:
    def test_all_completed_returns_true(self):
        tasks = [_make_task(status=TaskStatus.COMPLETED) for _ in range(3)]
        assert check_completion(tasks) is True

    def test_all_failed_returns_true(self):
        tasks = [_make_task(status=TaskStatus.FAILED) for _ in range(3)]
        assert check_completion(tasks) is True

    def test_mixed_completed_and_failed_returns_true(self):
        tasks = [
            _make_task(status=TaskStatus.COMPLETED),
            _make_task(status=TaskStatus.FAILED),
        ]
        assert check_completion(tasks) is True

    def test_any_pending_returns_false(self):
        tasks = [
            _make_task(status=TaskStatus.COMPLETED),
            _make_task(status=TaskStatus.PENDING),
        ]
        assert check_completion(tasks) is False

    def test_any_running_returns_false(self):
        tasks = [
            _make_task(status=TaskStatus.COMPLETED),
            _make_task(status=TaskStatus.RUNNING),
        ]
        assert check_completion(tasks) is False

    def test_empty_task_list_returns_true(self):
        assert check_completion([]) is True


# ---------------------------------------------------------------------------
# Property 22: Task dependency ordering
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    dep_statuses=st.lists(_task_status_st, min_size=1, max_size=8),
)
def test_task_not_dispatched_before_dependencies_complete(
    dep_statuses: list[TaskStatus],
) -> None:
    """Property 22: Task dependency ordering.

    Feature: autoqa-secops-agent
    Property 22: Task dependency ordering
    **Validates: Requirements 8.2**

    For any set of dependencies, a task SHALL only be dispatched (return True)
    when ALL dependencies have status COMPLETED. If any dependency is not
    COMPLETED, dispatch SHALL return False and leave the task undispatched.
    """
    dependencies = [_make_task(status=s) for s in dep_statuses]
    task = _make_task(status=TaskStatus.PENDING)

    all_completed = all(s == TaskStatus.COMPLETED for s in dep_statuses)
    result = dispatch_task(task, dependencies=dependencies)

    if all_completed:
        assert result is True, (
            "Expected dispatch to succeed when all dependencies are COMPLETED"
        )
        assert task.status == TaskStatus.RUNNING
    else:
        assert result is False, (
            f"Expected dispatch to fail when some dependencies are not COMPLETED: "
            f"{dep_statuses}"
        )
        assert task.status == TaskStatus.PENDING


# ---------------------------------------------------------------------------
# Property 23: Task retry logic
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    max_retries=st.integers(min_value=0, max_value=10),
)
def test_task_retried_exactly_n_times_before_permanent_failure(
    max_retries: int,
) -> None:
    """Property 23: Task retry logic.

    Feature: autoqa-secops-agent
    Property 23: Task retry logic
    **Validates: Requirements 8.4**

    For any task with a configured max retry count N, if the task fails it
    SHALL be retried exactly N times before being marked as permanently FAILED.
    """
    task = _make_task(retry_count=0, max_retries=max_retries)

    successful_retries = 0
    for _ in range(max_retries + 1):  # attempt one more than max to confirm failure
        result = retry_task(task)
        if result:
            successful_retries += 1
        else:
            break

    assert successful_retries == max_retries, (
        f"Expected exactly {max_retries} successful retries but got {successful_retries}"
    )
    assert task.status == TaskStatus.FAILED, (
        f"Expected task to be FAILED after exhausting retries but got {task.status}"
    )
    assert task.retry_count == max_retries, (
        f"Expected retry_count == max_retries ({max_retries}) but got {task.retry_count}"
    )


@settings(max_examples=100)
@given(
    max_retries=st.integers(min_value=1, max_value=10),
    retries_done=st.integers(min_value=0, max_value=9),
)
def test_retry_returns_retrying_status_while_budget_remains(
    max_retries: int,
    retries_done: int,
) -> None:
    """Property 23 (corollary): retry_task sets RETRYING while budget remains.

    Feature: autoqa-secops-agent
    Property 23: Task retry logic
    **Validates: Requirements 8.4**
    """
    # Only test cases where retries_done < max_retries (budget remains)
    if retries_done >= max_retries:
        return

    task = _make_task(retry_count=retries_done, max_retries=max_retries)
    result = retry_task(task)

    assert result is True
    assert task.status == TaskStatus.RETRYING
    assert task.retry_count == retries_done + 1


# ---------------------------------------------------------------------------
# Property 24: Strategy completion detection
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    statuses=st.lists(_task_status_st, min_size=0, max_size=15),
)
def test_completion_detected_iff_all_tasks_terminal(
    statuses: list[TaskStatus],
) -> None:
    """Property 24: Strategy completion detection.

    Feature: autoqa-secops-agent
    Property 24: Strategy completion detection
    **Validates: Requirements 8.5**

    check_completion SHALL return True if and only if every task in the set
    has a status of either COMPLETED or FAILED. Any other status means the
    strategy is not yet complete.
    """
    tasks = [_make_task(status=s) for s in statuses]
    result = check_completion(tasks)

    all_terminal = all(s in _TERMINAL_STATUSES for s in statuses)

    assert result == all_terminal, (
        f"check_completion returned {result} but expected {all_terminal} "
        f"for statuses {statuses}"
    )


@settings(max_examples=100)
@given(
    terminal_statuses=st.lists(_terminal_status_st, min_size=1, max_size=10),
    non_terminal_statuses=st.lists(_non_terminal_status_st, min_size=1, max_size=5),
)
def test_completion_false_when_any_non_terminal_task_present(
    terminal_statuses: list[TaskStatus],
    non_terminal_statuses: list[TaskStatus],
) -> None:
    """Property 24 (corollary): completion is False when any non-terminal task exists.

    Feature: autoqa-secops-agent
    Property 24: Strategy completion detection
    **Validates: Requirements 8.5**
    """
    all_statuses = terminal_statuses + non_terminal_statuses
    tasks = [_make_task(status=s) for s in all_statuses]
    assert check_completion(tasks) is False, (
        "Expected False when non-terminal tasks are present"
    )
