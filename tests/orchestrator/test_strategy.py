"""Property-based tests for test strategy generation.

Property 21: Test strategy generation with memory-informed prioritization

Feature: autoqa-secops-agent
"""

from __future__ import annotations

import uuid

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.models.core import AgentTask, TargetInput, TestStrategy
from autoqa_secops.models.enums import TargetType, TaskStatus
from autoqa_secops.orchestrator.strategy import (
    _DEFAULT_PRIORITY,
    _PRIOR_BUG_PRIORITY,
    generate_strategy,
)

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

_target_type_st = st.sampled_from(list(TargetType))

_target_input_st = st.builds(
    TargetInput,
    target_type=_target_type_st,
    value=st.text(min_size=1, max_size=100),
    config=st.just({}),
)

_component_name_st = st.text(
    alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), whitelist_characters="_"),
    min_size=1,
    max_size=30,
)

_prior_result_with_component_st = st.fixed_dictionaries(
    {"affected_component": _component_name_st}
)

_prior_result_without_component_st = st.fixed_dictionaries(
    {"other_key": st.text(min_size=0, max_size=20)}
)

_prior_result_st = st.one_of(
    _prior_result_with_component_st,
    _prior_result_without_component_st,
)


# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------


class TestGenerateStrategyUnit:
    def _make_target(self, target_type: TargetType = TargetType.URL) -> TargetInput:
        return TargetInput(target_type=target_type, value="http://example.com")

    def test_url_target_produces_expected_actions(self):
        target = self._make_target(TargetType.URL)
        strategy = generate_strategy(target, [])
        actions = {t.action for t in strategy.agent_tasks}
        assert "crawl" in actions
        assert "execute_journey" in actions
        assert "intercept_requests" in actions
        assert "security_assessment" in actions

    def test_repository_target_produces_expected_actions(self):
        target = TargetInput(target_type=TargetType.REPOSITORY, value="/repo")
        strategy = generate_strategy(target, [])
        actions = {t.action for t in strategy.agent_tasks}
        assert "dependency_scan" in actions
        assert "code_analysis" in actions

    def test_api_docs_target_produces_expected_actions(self):
        target = TargetInput(target_type=TargetType.API_DOCS, value="http://api.example.com/spec")
        strategy = generate_strategy(target, [])
        actions = {t.action for t in strategy.agent_tasks}
        assert "parse_api_endpoints" in actions
        assert "execute_api_tests" in actions
        assert "security_assessment" in actions

    def test_prior_bug_area_elevates_priority(self):
        target = self._make_target(TargetType.URL)
        prior_results = [{"affected_component": "crawl"}]
        strategy = generate_strategy(target, prior_results)
        crawl_tasks = [t for t in strategy.agent_tasks if t.action == "crawl"]
        assert crawl_tasks, "Expected at least one crawl task"
        assert crawl_tasks[0].priority == _PRIOR_BUG_PRIORITY

    def test_non_bug_area_has_default_priority(self):
        target = self._make_target(TargetType.URL)
        strategy = generate_strategy(target, [])
        for task in strategy.agent_tasks:
            assert task.priority == _DEFAULT_PRIORITY

    def test_priority_areas_populated_from_prior_results(self):
        target = self._make_target(TargetType.URL)
        prior_results = [
            {"affected_component": "crawl"},
            {"affected_component": "security_assessment"},
        ]
        strategy = generate_strategy(target, prior_results)
        assert "crawl" in strategy.priority_areas
        assert "security_assessment" in strategy.priority_areas

    def test_empty_prior_results_gives_empty_priority_areas(self):
        target = self._make_target(TargetType.URL)
        strategy = generate_strategy(target, [])
        assert strategy.priority_areas == []

    def test_returns_test_strategy_instance(self):
        target = self._make_target()
        strategy = generate_strategy(target, [])
        assert isinstance(strategy, TestStrategy)

    def test_all_tasks_start_pending(self):
        target = self._make_target()
        strategy = generate_strategy(target, [])
        for task in strategy.agent_tasks:
            assert task.status == TaskStatus.PENDING


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

# Expected actions per target type
_EXPECTED_ACTIONS: dict[TargetType, set[str]] = {
    TargetType.URL: {"crawl", "execute_journey", "intercept_requests", "security_assessment"},
    TargetType.REPOSITORY: {"dependency_scan", "code_analysis"},
    TargetType.API_DOCS: {"parse_api_endpoints", "execute_api_tests", "security_assessment"},
}


@settings(max_examples=100)
@given(
    target=_target_input_st,
    prior_results=st.lists(_prior_result_st, min_size=0, max_size=10),
)
def test_strategy_contains_appropriate_tasks_for_target_type(
    target: TargetInput,
    prior_results: list[dict],
) -> None:
    """Property 21 (part 1): Strategy contains appropriate tasks for the target type.

    Feature: autoqa-secops-agent
    Property 21: Test strategy generation with memory-informed prioritization
    **Validates: Requirements 8.1, 11.3**

    For any target input type, the generated strategy SHALL contain agent tasks
    appropriate for that target type.
    """
    strategy = generate_strategy(target, prior_results)

    assert isinstance(strategy, TestStrategy)
    assert len(strategy.agent_tasks) > 0, "Strategy must contain at least one task"

    expected_actions = _EXPECTED_ACTIONS[target.target_type]
    actual_actions = {t.action for t in strategy.agent_tasks}

    assert expected_actions == actual_actions, (
        f"For target type {target.target_type}, expected actions {expected_actions} "
        f"but got {actual_actions}"
    )


@settings(max_examples=100)
@given(
    target=_target_input_st,
    bug_components=st.lists(_component_name_st, min_size=1, max_size=5, unique=True),
)
def test_prior_bug_areas_have_higher_priority(
    target: TargetInput,
    bug_components: list[str],
) -> None:
    """Property 21 (part 2): Areas with prior bugs have higher priority scores.

    Feature: autoqa-secops-agent
    Property 21: Test strategy generation with memory-informed prioritization
    **Validates: Requirements 8.1, 11.3**

    For any set of prior bug locations from Test Memory, tasks whose action
    matches a prior bug area SHALL have higher priority than tasks that do not.
    """
    # Build prior_results using the bug_components as affected_component values
    prior_results = [{"affected_component": c} for c in bug_components]
    strategy = generate_strategy(target, prior_results)

    bug_area_set = set(bug_components)

    for task in strategy.agent_tasks:
        if task.action in bug_area_set:
            assert task.priority == _PRIOR_BUG_PRIORITY, (
                f"Task '{task.action}' is in prior bug areas {bug_area_set} "
                f"but has priority {task.priority} instead of {_PRIOR_BUG_PRIORITY}"
            )
        else:
            assert task.priority == _DEFAULT_PRIORITY, (
                f"Task '{task.action}' is NOT in prior bug areas {bug_area_set} "
                f"but has priority {task.priority} instead of {_DEFAULT_PRIORITY}"
            )


@settings(max_examples=100)
@given(
    target=_target_input_st,
    prior_results=st.lists(_prior_result_st, min_size=0, max_size=10),
)
def test_strategy_priority_areas_match_prior_bug_components(
    target: TargetInput,
    prior_results: list[dict],
) -> None:
    """Property 21 (part 3): priority_areas reflects all prior bug locations.

    Feature: autoqa-secops-agent
    Property 21: Test strategy generation with memory-informed prioritization
    **Validates: Requirements 8.1, 11.3**

    The strategy's priority_areas list SHALL contain exactly the set of
    affected_component values found in prior_results.
    """
    strategy = generate_strategy(target, prior_results)

    expected_areas = {
        r["affected_component"]
        for r in prior_results
        if "affected_component" in r
    }

    assert set(strategy.priority_areas) == expected_areas, (
        f"Expected priority_areas {expected_areas} but got {set(strategy.priority_areas)}"
    )
