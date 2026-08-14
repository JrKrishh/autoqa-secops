"""Unit tests for the FastAPI REST API routes.

Tests:
- POST /sessions creates a session and returns session_id + status
- GET /sessions/{id} returns the session status
- GET /sessions/{id}/report returns 404 for unknown session
- GET /sessions/{id}/report returns 404 when report not yet available

Requirements: 14.2
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from autoqa_secops.api.routes import _sessions, create_app
from autoqa_secops.models.enums import TaskStatus


@pytest.fixture(autouse=True)
def clear_sessions():
    """Reset the in-memory session store before each test."""
    _sessions.clear()
    yield
    _sessions.clear()


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


class TestCreateSession:
    def test_post_sessions_returns_201(self, client):
        response = client.post("/sessions", json={"target": "http://example.com"})
        assert response.status_code == 201

    def test_post_sessions_returns_session_id_and_status(self, client):
        response = client.post("/sessions", json={"target": "http://example.com"})
        data = response.json()
        assert "session_id" in data
        assert "status" in data
        assert len(data["session_id"]) > 0

    def test_post_sessions_initial_status_is_pending(self, client):
        response = client.post("/sessions", json={"target": "http://example.com"})
        data = response.json()
        assert data["status"] == TaskStatus.PENDING.value

    def test_post_sessions_with_target_type(self, client):
        response = client.post(
            "/sessions",
            json={"target": "http://example.com", "target_type": "api_docs"},
        )
        assert response.status_code == 201

    def test_post_sessions_creates_unique_ids(self, client):
        r1 = client.post("/sessions", json={"target": "http://example.com"})
        r2 = client.post("/sessions", json={"target": "http://example.com"})
        assert r1.json()["session_id"] != r2.json()["session_id"]


class TestGetSession:
    def test_get_existing_session_returns_200(self, client):
        create_resp = client.post("/sessions", json={"target": "http://example.com"})
        session_id = create_resp.json()["session_id"]

        response = client.get(f"/sessions/{session_id}")
        assert response.status_code == 200

    def test_get_existing_session_returns_correct_id(self, client):
        create_resp = client.post("/sessions", json={"target": "http://example.com"})
        session_id = create_resp.json()["session_id"]

        response = client.get(f"/sessions/{session_id}")
        data = response.json()
        assert data["session_id"] == session_id

    def test_get_existing_session_returns_status(self, client):
        create_resp = client.post("/sessions", json={"target": "http://example.com"})
        session_id = create_resp.json()["session_id"]

        response = client.get(f"/sessions/{session_id}")
        data = response.json()
        assert "status" in data

    def test_get_unknown_session_returns_404(self, client):
        response = client.get("/sessions/nonexistent-id")
        assert response.status_code == 404


class TestGetReport:
    def test_get_report_unknown_session_returns_404(self, client):
        response = client.get("/sessions/nonexistent-id/report")
        assert response.status_code == 404

    def test_get_report_no_report_yet_returns_404(self, client):
        create_resp = client.post("/sessions", json={"target": "http://example.com"})
        session_id = create_resp.json()["session_id"]

        response = client.get(f"/sessions/{session_id}/report")
        assert response.status_code == 404

    def test_get_report_with_report_returns_200(self, client):
        create_resp = client.post("/sessions", json={"target": "http://example.com"})
        session_id = create_resp.json()["session_id"]

        # Manually inject a report into the session store
        _sessions[session_id]["report"] = {"session_id": session_id, "findings": []}

        response = client.get(f"/sessions/{session_id}/report")
        assert response.status_code == 200
        assert response.json()["session_id"] == session_id
