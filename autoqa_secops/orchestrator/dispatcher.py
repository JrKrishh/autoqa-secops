"""Task dispatch with dependency ordering and retry logic.

Provides functions to dispatch agent tasks (enforcing dependency ordering),
retry failed tasks up to a configurable maximum, and detect when all tasks
in a strategy have reached a terminal state.
"""

from __future__ import annotations

from autoqa_secops.models.core import AgentTask
from autoqa_secops.models.enums import TaskStatus


def dispatch_task(
    task: AgentTask,
    dependencies: list[AgentTask] | None = None,
) -> bool:
    """Attempt to dispatch a task, enforcing dependency ordering.

    A task is only dispatched (set to RUNNING) when all of its dependencies
    have status COMPLETED. If any dependency is not yet COMPLETED the task
    is left in its current state and False is returned.

    Args:
        task: The AgentTask to dispatch.
        dependencies: Optional list of AgentTask objects that must be
            COMPLETED before this task may run. Defaults to no dependencies.

    Returns:
        True if the task was dispatched (status set to RUNNING).
        False if one or more dependencies are not yet COMPLETED.
    """
    if dependencies:
        for dep in dependencies:
            if dep.status != TaskStatus.COMPLETED:
                return False

    task.status = TaskStatus.RUNNING
    return True


def retry_task(task: AgentTask) -> bool:
    """Retry a failed task if it has remaining retry attempts.

    Increments the retry counter and sets the task status to RETRYING when
    retries remain. Sets the status to FAILED permanently when the retry
    budget is exhausted.

    Args:
        task: The AgentTask to retry.

    Returns:
        True if the task was queued for retry (retry_count < max_retries).
        False if the task has exhausted all retries (status set to FAILED).
    """
    if task.retry_count < task.max_retries:
        task.retry_count += 1
        task.status = TaskStatus.RETRYING
        return True

    task.status = TaskStatus.FAILED
    return False


def check_completion(tasks: list[AgentTask]) -> bool:
    """Return True iff every task has reached a terminal state.

    A terminal state is either COMPLETED or FAILED. When this function
    returns True the caller should trigger the Result Analyzer.

    Args:
        tasks: The full list of AgentTask objects for a strategy.

    Returns:
        True if all tasks are COMPLETED or FAILED; False otherwise.
        An empty task list is considered complete (vacuously true).
    """
    terminal = {TaskStatus.COMPLETED, TaskStatus.FAILED}
    return all(t.status in terminal for t in tasks)
