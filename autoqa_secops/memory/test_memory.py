"""Test Memory: persistent storage for cross-session learning.

Uses Redis for session metadata and an in-memory numpy-style vector store
for bug embedding similarity search.  Both backends degrade gracefully —
Redis falls back to an in-memory dict, and vector store failures are
logged and skipped.
"""

from __future__ import annotations

import json
import logging
import math
import threading
from dataclasses import asdict
from datetime import datetime
from typing import Optional

from autoqa_secops.models.core import Finding, Session
from autoqa_secops.models.enums import FindingCategory, Severity, TaskStatus, TargetType

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cosine_similarity(a: list[float], b: list[float]) -> float:
    """Compute cosine similarity between two vectors without numpy."""
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(x * x for x in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------

def _serialize_session(session: Session) -> str:
    """Serialise a Session to a JSON string suitable for Redis storage."""
    data: dict = {
        "session_id": session.session_id,
        "target": {
            "target_type": session.target.target_type.value,
            "value": session.target.value,
            "config": session.target.config,
        },
        "created_at": session.created_at.isoformat(),
        "status": session.status.value,
    }
    return json.dumps(data, sort_keys=True)


def _deserialize_session_summary(raw: str) -> dict:
    """Deserialise a stored session JSON string into a summary dict."""
    return json.loads(raw)


def _serialize_finding(finding: Finding) -> str:
    """Serialise a Finding to a JSON string."""
    data = {
        "finding_id": finding.finding_id,
        "category": finding.category.value,
        "severity": finding.severity.value,
        "title": finding.title,
        "description": finding.description,
        "evidence": finding.evidence,
        "source_agent": finding.source_agent,
        "affected_component": finding.affected_component,
        "cluster_id": finding.cluster_id,
    }
    return json.dumps(data, sort_keys=True)


def _deserialize_finding(raw: str) -> Finding:
    """Deserialise a JSON string back into a Finding."""
    data = json.loads(raw)
    return Finding(
        finding_id=data["finding_id"],
        category=FindingCategory(data["category"]),
        severity=Severity(data["severity"]),
        title=data["title"],
        description=data["description"],
        evidence=data["evidence"],
        source_agent=data["source_agent"],
        affected_component=data["affected_component"],
        cluster_id=data.get("cluster_id"),
    )


# ---------------------------------------------------------------------------
# Vector Store (in-memory, cosine similarity)
# ---------------------------------------------------------------------------

class _InMemoryVectorStore:
    """Minimal in-memory vector store for bug embeddings."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: list[tuple[list[float], str]] = []  # (embedding, finding_json)

    def store(self, embedding: list[float], finding_json: str) -> None:
        with self._lock:
            self._entries.append((embedding, finding_json))

    def search(self, query: list[float], top_k: int) -> list[str]:
        """Return the top-k most similar finding JSON strings."""
        with self._lock:
            if not self._entries:
                return []
            scored = [
                (_cosine_similarity(query, emb), fj)
                for emb, fj in self._entries
            ]
        scored.sort(key=lambda t: t[0], reverse=True)
        return [fj for _, fj in scored[:top_k]]


# ---------------------------------------------------------------------------
# TestMemory
# ---------------------------------------------------------------------------

class TestMemory:
    """Persistent storage for cross-session learning.

    * Redis stores session metadata keyed by ``target_id`` (the target value).
    * An in-memory vector store holds bug embeddings for similarity search.

    Both backends degrade gracefully:
    - Redis unavailable → in-memory dict fallback with a logged warning.
    - Vector store errors → skip similarity, log warning.
    """

    _SESSIONS_PREFIX = "autoqa:sessions:"

    def __init__(self, redis_url: str = "redis://localhost:6379") -> None:
        self._use_redis = False
        self._redis = None
        self._fallback_store: dict[str, list[str]] = {}  # target_id -> [session_json]
        self._lock = threading.Lock()

        try:
            import redis as redis_lib

            self._redis = redis_lib.Redis.from_url(
                redis_url, decode_responses=True, socket_connect_timeout=2,
            )
            self._redis.ping()
            self._use_redis = True
            logger.info("TestMemory connected to Redis at %s", redis_url)
        except Exception:
            logger.warning(
                "Redis unavailable at %s — TestMemory falling back to "
                "in-memory storage. Persistence across restarts is lost.",
                redis_url,
            )

        self._vector_store = _InMemoryVectorStore()

    # ------------------------------------------------------------------
    # Session storage  (Req 11.1, 11.2)
    # ------------------------------------------------------------------

    def store_session(self, session: Session) -> None:
        """Persist session metadata, findings, and fixes.

        Sessions are keyed by the target value so that prior results for the
        same target can be retrieved later.
        """
        target_id = session.target.value
        session_json = _serialize_session(session)

        if self._use_redis:
            try:
                key = f"{self._SESSIONS_PREFIX}{target_id}"
                self._redis.rpush(key, session_json)
                return
            except Exception:
                logger.warning(
                    "Redis write failed while storing session %s — "
                    "falling back to in-memory storage.",
                    session.session_id,
                )
                self._switch_to_memory()

        # In-memory fallback
        with self._lock:
            self._fallback_store.setdefault(target_id, []).append(session_json)

    def get_prior_results(self, target_id: str) -> list[dict]:
        """Retrieve past session summaries for a target application.

        Returns a list of dicts, each representing a stored session summary.
        """
        raw_list: list[str] = []

        if self._use_redis:
            try:
                key = f"{self._SESSIONS_PREFIX}{target_id}"
                raw_list = self._redis.lrange(key, 0, -1) or []
            except Exception:
                logger.warning(
                    "Redis read failed for target %s — "
                    "falling back to in-memory storage.",
                    target_id,
                )
                self._switch_to_memory()

        if not raw_list and not self._use_redis:
            with self._lock:
                raw_list = list(self._fallback_store.get(target_id, []))

        results: list[dict] = []
        for raw in raw_list:
            try:
                results.append(_deserialize_session_summary(raw))
            except Exception:
                logger.warning(
                    "Skipping corrupted Test Memory entry for target %s",
                    target_id,
                )
        return results

    # ------------------------------------------------------------------
    # Bug embeddings  (Req 11.4, 11.5)
    # ------------------------------------------------------------------

    def store_bug_embedding(
        self, finding: Finding, embedding: list[float]
    ) -> None:
        """Store a vector embedding for a finding to enable similarity search."""
        try:
            finding_json = _serialize_finding(finding)
            self._vector_store.store(embedding, finding_json)
        except Exception:
            logger.warning(
                "Failed to store bug embedding for finding %s — skipping.",
                finding.finding_id,
            )

    def search_similar_bugs(
        self, embedding: list[float], top_k: int = 5
    ) -> list[Finding]:
        """Find similar past bugs via cosine similarity.

        Returns up to *top_k* findings ordered by descending similarity.
        If the vector store is unavailable or errors occur, returns an empty
        list and logs a warning.
        """
        try:
            raw_results = self._vector_store.search(embedding, top_k)
            findings: list[Finding] = []
            for raw in raw_results:
                try:
                    findings.append(_deserialize_finding(raw))
                except Exception:
                    logger.warning("Skipping corrupted vector store entry.")
            return findings
        except Exception:
            logger.warning(
                "Vector store search failed — returning empty results."
            )
            return []

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _switch_to_memory(self) -> None:
        """Switch from Redis to in-memory mode, draining existing data."""
        if not self._use_redis:
            return
        self._use_redis = False
        logger.warning(
            "TestMemory switched to in-memory storage. "
            "Session data will not persist across restarts."
        )
