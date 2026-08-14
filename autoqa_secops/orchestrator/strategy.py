"""Test strategy generation with memory-informed prioritization.

Generates a TestStrategy for a given target, creating appropriate agent tasks
based on the target type and elevating priority for areas with prior bugs from
Test Memory.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from autoqa_secops.models.core import AgentTask, TargetInput, TestStrategy
from autoqa_secops.models.enums import TargetType, TaskStatus

# Priority constants
_DEFAULT_PRIORITY = 50
_PRIOR_BUG_PRIORITY = 100


def generate_strategy(
    target: TargetInput,
    prior_results: list[dict],
) -> TestStrategy:
    """Generate a TestStrategy for the given target.

    Creates agent tasks appropriate for the target type and assigns higher
    priority to tasks whose functional area matches a prior bug location
    extracted from Test Memory results.

    Args:
        target: Validated target input (URL, REPOSITORY, or API_DOCS).
        prior_results: List of prior session result dicts, each optionally
            containing an ``affected_component`` key identifying a past bug
            location.

    Returns:
        A TestStrategy with session_id, agent_tasks, priority_areas, and
        created_at populated.
    """
    prior_bug_areas = _extract_prior_bug_areas(prior_results)
    tasks = _build_tasks_for_target(target, prior_bug_areas)

    return TestStrategy(
        session_id=target.config.get("session_id", str(uuid.uuid4())),
        agent_tasks=tasks,
        priority_areas=list(prior_bug_areas),
        created_at=datetime.now(timezone.utc),
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _extract_prior_bug_areas(prior_results: list[dict]) -> set[str]:
    """Extract unique affected_component values from prior results."""
    areas: set[str] = set()
    for result in prior_results:
        component = result.get("affected_component")
        if component:
            areas.add(component)
    return areas


def _task_priority(action: str, prior_bug_areas: set[str]) -> int:
    """Return elevated priority if the action matches a prior bug area."""
    if action in prior_bug_areas:
        return _PRIOR_BUG_PRIORITY
    return _DEFAULT_PRIORITY


def _make_task(
    agent_type: str,
    action: str,
    params: dict,
    prior_bug_areas: set[str],
) -> AgentTask:
    return AgentTask(
        task_id=str(uuid.uuid4()),
        agent_type=agent_type,
        action=action,
        params=params,
        status=TaskStatus.PENDING,
        priority=_task_priority(action, prior_bug_areas),
    )


def _build_tasks_for_target(
    target: TargetInput,
    prior_bug_areas: set[str],
) -> list[AgentTask]:
    """Build the list of agent tasks appropriate for the target type."""
    if target.target_type == TargetType.URL:
        return _url_tasks(target, prior_bug_areas)
    elif target.target_type == TargetType.REPOSITORY:
        return _repository_tasks(target, prior_bug_areas)
    elif target.target_type == TargetType.API_DOCS:
        return _api_docs_tasks(target, prior_bug_areas)
    else:
        return []


def _url_tasks(target: TargetInput, prior_bug_areas: set[str]) -> list[AgentTask]:
    base_params = {"url": target.value}
    return [
        _make_task("ui", "crawl", base_params, prior_bug_areas),
        _make_task("ui", "execute_journey", base_params, prior_bug_areas),
        _make_task("api", "intercept_requests", base_params, prior_bug_areas),
        _make_task("security", "security_assessment", base_params, prior_bug_areas),
    ]


def _repository_tasks(target: TargetInput, prior_bug_areas: set[str]) -> list[AgentTask]:
    base_params = {"repo_path": target.value}
    return [
        _make_task("security", "dependency_scan", base_params, prior_bug_areas),
        _make_task("security", "code_analysis", base_params, prior_bug_areas),
    ]


def _api_docs_tasks(target: TargetInput, prior_bug_areas: set[str]) -> list[AgentTask]:
    base_params = {"url": target.value}
    return [
        _make_task("api", "parse_api_endpoints", base_params, prior_bug_areas),
        _make_task("api", "execute_api_tests", base_params, prior_bug_areas),
        _make_task("security", "security_assessment", base_params, prior_bug_areas),
    ]
