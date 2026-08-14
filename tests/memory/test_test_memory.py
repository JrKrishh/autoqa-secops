"""Unit tests for TestMemory storage and retrieval.

Validates: Requirements 11.1, 11.2, 11.4
"""

from __future__ import annotations

import logging
import math
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from autoqa_secops.memory.test_memory import (
    TestMemory,
    _InMemoryVectorStore,
    _cosine_similarity,
    _deserialize_finding,
    _deserialize_session_summary,
    _serialize_finding,
    _serialize_session,
)
from autoqa_secops.models.core import Finding, Session, TargetInput
from autoqa_secops.models.enums import (
    FindingCategory,
    Severity,
    TaskStatus,
    TargetType,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_session(
    session_id: str = "sess-1",
    target_value: str = "https://example.com",
) -> Session:
    return Session(
        session_id=session_id,
        target=TargetInput(
            target_type=TargetType.URL,
            value=target_value,
        ),
        created_at=datetime(2024, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        status=TaskStatus.COMPLETED,
    )


def _make_finding(finding_id: str = "f-1", title: str = "XSS in login") -> Finding:
    return Finding(
        finding_id=finding_id,
        category=FindingCategory.XSS,
        severity=Severity.HIGH,
        title=title,
        description="Reflected XSS via username field",
        evidence={"payload": "<script>alert(1)</script>"},
        source_agent="security",
        affected_component="/login",
    )


def _make_memory_no_redis() -> TestMemory:
    """Return a TestMemory instance that always uses in-memory fallback."""
    return TestMemory(redis_url="redis://localhost:1")


# ---------------------------------------------------------------------------
# Cosine similarity helper
# ---------------------------------------------------------------------------

class TestCosineSimilarity:
    def test_identical_vectors(self):
        assert _cosine_similarity([1, 0, 0], [1, 0, 0]) == pytest.approx(1.0)

    def test_orthogonal_vectors(self):
        assert _cosine_similarity([1, 0], [0, 1]) == pytest.approx(0.0)

    def test_opposite_vectors(self):
        assert _cosine_similarity([1, 0], [-1, 0]) == pytest.approx(-1.0)

    def test_zero_vector_returns_zero(self):
        assert _cosine_similarity([0, 0], [1, 1]) == 0.0

    def test_both_zero_vectors(self):
        assert _cosine_similarity([0, 0], [0, 0]) == 0.0


# ---------------------------------------------------------------------------
# Serialisation round-trips
# ---------------------------------------------------------------------------

class TestSerialization:
    def test_session_round_trip(self):
        session = _make_session()
        raw = _serialize_session(session)
        summary = _deserialize_session_summary(raw)
        assert summary["session_id"] == "sess-1"
        assert summary["target"]["value"] == "https://example.com"
        assert summary["status"] == "completed"

    def test_finding_round_trip(self):
        finding = _make_finding()
        raw = _serialize_finding(finding)
        restored = _deserialize_finding(raw)
        assert restored.finding_id == finding.finding_id
        assert restored.category == finding.category
        assert restored.severity == finding.severity
        assert restored.title == finding.title
        assert restored.evidence == finding.evidence

    def test_finding_round_trip_with_cluster_id(self):
        finding = _make_finding()
        finding.cluster_id = "cluster-42"
        raw = _serialize_finding(finding)
        restored = _deserialize_finding(raw)
        assert restored.cluster_id == "cluster-42"

    def test_finding_round_trip_no_cluster_id(self):
        finding = _make_finding()
        raw = _serialize_finding(finding)
        restored = _deserialize_finding(raw)
        assert restored.cluster_id is None


# ---------------------------------------------------------------------------
# InMemoryVectorStore
# ---------------------------------------------------------------------------

class TestInMemoryVectorStore:
    def test_store_and_search_returns_closest(self):
        store = _InMemoryVectorStore()
        store.store([1, 0, 0], '{"id":"a"}')
        store.store([0, 1, 0], '{"id":"b"}')
        results = store.search([1, 0, 0], top_k=1)
        assert len(results) == 1
        assert '"a"' in results[0]

    def test_search_empty_store(self):
        store = _InMemoryVectorStore()
        assert store.search([1, 0], top_k=5) == []

    def test_top_k_limits_results(self):
        store = _InMemoryVectorStore()
        for i in range(10):
            store.store([float(i), 1.0], f'{{"id":"{i}"}}')
        results = store.search([9.0, 1.0], top_k=3)
        assert len(results) == 3

    def test_results_ordered_by_descending_similarity(self):
        store = _InMemoryVectorStore()
        store.store([1.0, 0.0], '{"id":"close"}')
        store.store([0.0, 1.0], '{"id":"far"}')
        results = store.search([1.0, 0.0], top_k=2)
        assert '"close"' in results[0]
        assert '"far"' in results[1]


# ---------------------------------------------------------------------------
# TestMemory — in-memory fallback (no Redis required)
# ---------------------------------------------------------------------------

class TestTestMemoryInMemory:
    """Tests using in-memory fallback (Redis intentionally unavailable).

    Validates: Requirements 11.1, 11.2
    """

    def test_store_and_retrieve_session_round_trip(self):
        """store_session() then get_prior_results() returns the stored session."""
        mem = _make_memory_no_redis()
        session = _make_session()
        mem.store_session(session)
        results = mem.get_prior_results("https://example.com")
        assert len(results) == 1
        assert results[0]["session_id"] == "sess-1"
        assert results[0]["target"]["value"] == "https://example.com"

    def test_get_prior_results_unknown_target_returns_empty(self):
        mem = _make_memory_no_redis()
        assert mem.get_prior_results("https://nonexistent.com") == []

    def test_multiple_sessions_same_target_all_retrieved(self):
        mem = _make_memory_no_redis()
        mem.store_session(_make_session("s1"))
        mem.store_session(_make_session("s2"))
        results = mem.get_prior_results("https://example.com")
        assert len(results) == 2
        ids = {r["session_id"] for r in results}
        assert ids == {"s1", "s2"}

    def test_sessions_for_different_targets_are_isolated(self):
        mem = _make_memory_no_redis()
        mem.store_session(_make_session("s1", "https://a.com"))
        mem.store_session(_make_session("s2", "https://b.com"))
        assert len(mem.get_prior_results("https://a.com")) == 1
        assert len(mem.get_prior_results("https://b.com")) == 1

    def test_session_status_preserved_in_round_trip(self):
        mem = _make_memory_no_redis()
        session = _make_session()
        session.status = TaskStatus.FAILED
        mem.store_session(session)
        results = mem.get_prior_results("https://example.com")
        assert results[0]["status"] == "failed"


# ---------------------------------------------------------------------------
# TestMemory — bug embeddings (Req 11.4)
# ---------------------------------------------------------------------------

class TestTestMemoryEmbeddings:
    """Tests for store_bug_embedding() / search_similar_bugs().

    Validates: Requirement 11.4
    """

    def test_store_and_search_returns_most_similar(self):
        """Known embeddings: query closest to f1 should return f1 first."""
        mem = _make_memory_no_redis()
        f1 = _make_finding("f1", "XSS in login")
        f2 = _make_finding("f2", "SQLi in search")
        mem.store_bug_embedding(f1, [1.0, 0.0, 0.0])
        mem.store_bug_embedding(f2, [0.0, 1.0, 0.0])
        results = mem.search_similar_bugs([1.0, 0.0, 0.0], top_k=1)
        assert len(results) == 1
        assert results[0].finding_id == "f1"

    def test_search_returns_findings_ordered_by_similarity(self):
        mem = _make_memory_no_redis()
        f1 = _make_finding("f1", "Close match")
        f2 = _make_finding("f2", "Far match")
        mem.store_bug_embedding(f1, [0.9, 0.1])
        mem.store_bug_embedding(f2, [0.1, 0.9])
        results = mem.search_similar_bugs([1.0, 0.0], top_k=2)
        assert results[0].finding_id == "f1"
        assert results[1].finding_id == "f2"

    def test_search_empty_store_returns_empty_list(self):
        mem = _make_memory_no_redis()
        assert mem.search_similar_bugs([1.0, 0.0], top_k=5) == []

    def test_top_k_limits_returned_findings(self):
        mem = _make_memory_no_redis()
        for i in range(5):
            f = _make_finding(f"f{i}", f"Bug {i}")
            mem.store_bug_embedding(f, [float(i), 1.0])
        results = mem.search_similar_bugs([4.0, 1.0], top_k=2)
        assert len(results) == 2

    def test_finding_fields_preserved_after_round_trip(self):
        mem = _make_memory_no_redis()
        original = _make_finding("f-orig", "CSRF on checkout")
        original.cluster_id = "cluster-7"
        mem.store_bug_embedding(original, [1.0, 0.0])
        results = mem.search_similar_bugs([1.0, 0.0], top_k=1)
        assert len(results) == 1
        r = results[0]
        assert r.finding_id == "f-orig"
        assert r.title == "CSRF on checkout"
        assert r.category == FindingCategory.XSS
        assert r.severity == Severity.HIGH
        assert r.cluster_id == "cluster-7"


# ---------------------------------------------------------------------------
# Graceful degradation — vector store unavailable
# ---------------------------------------------------------------------------

class TestGracefulDegradationVectorStore:
    """search_similar_bugs returns [] and logs a warning when vector store fails.

    Validates: Requirement 11.4
    """

    def test_returns_empty_list_when_vector_store_is_none(self):
        mem = _make_memory_no_redis()
        mem._vector_store = None  # type: ignore[assignment]
        result = mem.search_similar_bugs([1.0, 0.0], top_k=5)
        assert result == []

    def test_logs_warning_when_vector_store_is_none(self, caplog):
        mem = _make_memory_no_redis()
        mem._vector_store = None  # type: ignore[assignment]
        with caplog.at_level(logging.WARNING, logger="autoqa_secops.memory.test_memory"):
            mem.search_similar_bugs([1.0, 0.0], top_k=5)
        assert any("vector store" in msg.lower() for msg in caplog.messages)

    def test_returns_empty_list_when_vector_store_search_raises(self):
        mem = _make_memory_no_redis()
        broken_store = MagicMock()
        broken_store.search.side_effect = RuntimeError("disk full")
        mem._vector_store = broken_store
        result = mem.search_similar_bugs([1.0, 0.0], top_k=5)
        assert result == []

    def test_logs_warning_when_vector_store_search_raises(self, caplog):
        mem = _make_memory_no_redis()
        broken_store = MagicMock()
        broken_store.search.side_effect = RuntimeError("disk full")
        mem._vector_store = broken_store
        with caplog.at_level(logging.WARNING, logger="autoqa_secops.memory.test_memory"):
            mem.search_similar_bugs([1.0, 0.0], top_k=5)
        assert any("vector store" in msg.lower() for msg in caplog.messages)

    def test_store_bug_embedding_does_not_raise_on_failure(self):
        mem = _make_memory_no_redis()
        broken_store = MagicMock()
        broken_store.store.side_effect = RuntimeError("out of memory")
        mem._vector_store = broken_store
        # Should not raise
        mem.store_bug_embedding(_make_finding(), [1.0, 0.0])


# ---------------------------------------------------------------------------
# Graceful degradation — Redis unavailable
# ---------------------------------------------------------------------------

class TestGracefulDegradationRedis:
    """Operations don't raise and log warnings when Redis is unavailable.

    Validates: Requirements 11.1, 11.2
    """

    def test_init_with_bad_redis_url_does_not_raise(self):
        # Constructor must not raise even when Redis is unreachable
        mem = TestMemory(redis_url="redis://localhost:1")
        assert mem._use_redis is False

    def test_init_logs_warning_when_redis_unavailable(self, caplog):
        with caplog.at_level(logging.WARNING, logger="autoqa_secops.memory.test_memory"):
            TestMemory(redis_url="redis://localhost:1")
        assert any("redis" in msg.lower() for msg in caplog.messages)

    def test_store_session_falls_back_to_memory_when_redis_write_fails(self):
        """Redis write failure mid-operation falls back to in-memory store."""
        mock_redis = MagicMock()
        mock_redis.ping.return_value = True
        mock_redis.rpush.side_effect = ConnectionError("lost connection")

        with patch("redis.Redis.from_url", return_value=mock_redis):
            mem = TestMemory(redis_url="redis://localhost:6379")

        assert mem._use_redis is True
        session = _make_session()
        mem.store_session(session)  # should not raise
        # After failure, should have switched to in-memory
        assert mem._use_redis is False

    def test_get_prior_results_falls_back_to_memory_when_redis_read_fails(self):
        """Redis read failure falls back gracefully and returns stored data."""
        mock_redis = MagicMock()
        mock_redis.ping.return_value = True
        mock_redis.lrange.side_effect = ConnectionError("lost connection")

        with patch("redis.Redis.from_url", return_value=mock_redis):
            mem = TestMemory(redis_url="redis://localhost:6379")

        result = mem.get_prior_results("https://example.com")  # should not raise
        assert isinstance(result, list)

    def test_store_and_retrieve_via_mocked_redis(self):
        """Full round-trip through the Redis code path using a mock."""
        session = _make_session()
        session_json = _serialize_session(session)

        mock_redis = MagicMock()
        mock_redis.ping.return_value = True
        mock_redis.rpush.return_value = 1
        mock_redis.lrange.return_value = [session_json]

        with patch("redis.Redis.from_url", return_value=mock_redis):
            mem = TestMemory(redis_url="redis://localhost:6379")

        assert mem._use_redis is True
        mem.store_session(session)
        mock_redis.rpush.assert_called_once()

        results = mem.get_prior_results("https://example.com")
        mock_redis.lrange.assert_called_once()
        assert len(results) == 1
        assert results[0]["session_id"] == "sess-1"

    def test_store_session_logs_warning_on_redis_write_failure(self, caplog):
        mock_redis = MagicMock()
        mock_redis.ping.return_value = True
        mock_redis.rpush.side_effect = ConnectionError("lost connection")

        with patch("redis.Redis.from_url", return_value=mock_redis):
            mem = TestMemory(redis_url="redis://localhost:6379")

        with caplog.at_level(logging.WARNING, logger="autoqa_secops.memory.test_memory"):
            mem.store_session(_make_session())

        assert any("redis" in msg.lower() or "fallback" in msg.lower() for msg in caplog.messages)
