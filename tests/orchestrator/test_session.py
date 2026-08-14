"""Unit tests for session creation and ID generation."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.models import Session, TargetInput, TargetType, TaskStatus
from autoqa_secops.orchestrator.session import create_session


class TestCreateSession:
    def _make_target(self, target_type: TargetType = TargetType.URL, value: str = "http://example.com") -> TargetInput:
        return TargetInput(target_type=target_type, value=value)

    def test_returns_session_instance(self):
        target = self._make_target()
        session = create_session(target)
        assert isinstance(session, Session)

    def test_session_id_is_valid_uuid4(self):
        target = self._make_target()
        session = create_session(target)
        parsed = uuid.UUID(session.session_id, version=4)
        assert str(parsed) == session.session_id

    def test_session_has_pending_status(self):
        target = self._make_target()
        session = create_session(target)
        assert session.status == TaskStatus.PENDING

    def test_session_preserves_target(self):
        target = self._make_target(TargetType.REPOSITORY, "/some/repo")
        session = create_session(target)
        assert session.target is target
        assert session.target.target_type == TargetType.REPOSITORY
        assert session.target.value == "/some/repo"

    def test_session_created_at_is_recent_utc(self):
        before = datetime.now(timezone.utc)
        session = create_session(self._make_target())
        after = datetime.now(timezone.utc)
        assert before <= session.created_at <= after

    def test_session_strategy_and_report_default_to_none(self):
        session = create_session(self._make_target())
        assert session.strategy is None
        assert session.report is None

    def test_unique_ids_across_multiple_sessions(self):
        target = self._make_target()
        ids = {create_session(target).session_id for _ in range(50)}
        assert len(ids) == 50

    def test_works_with_all_target_types(self):
        for tt in TargetType:
            session = create_session(TargetInput(target_type=tt, value="test"))
            assert session.target.target_type == tt
            assert session.status == TaskStatus.PENDING


# ---------------------------------------------------------------------------
# Property-based tests
# ---------------------------------------------------------------------------

# Strategy for generating TargetInput instances
_target_type_st = st.sampled_from(list(TargetType))
_target_value_st = st.text(min_size=1, max_size=200)

_target_input_st = st.builds(
    TargetInput,
    target_type=_target_type_st,
    value=_target_value_st,
)


class TestSessionIDUniqueness:
    """Property 3: Session ID uniqueness

    **Validates: Requirements 1.5**

    Feature: autoqa-secops-agent
    """

    @given(targets=st.lists(_target_input_st, min_size=2, max_size=20))
    @settings(max_examples=100)
    def test_session_ids_are_unique(self, targets: list[TargetInput]) -> None:
        """Creating N sessions always produces N distinct session IDs.

        Property 3: Session ID uniqueness
        **Validates: Requirements 1.5**
        """
        sessions = [create_session(t) for t in targets]
        session_ids = [s.session_id for s in sessions]
        assert len(session_ids) == len(set(session_ids)), (
            f"Duplicate session IDs found among {len(session_ids)} sessions: "
            f"{[sid for sid in session_ids if session_ids.count(sid) > 1]}"
        )
