"""Unit tests for the network request interceptor."""

from __future__ import annotations

import asyncio
from typing import Optional

import pytest

from autoqa_secops.agents.api.interceptor import (
    _extract_parameters,
    _strip_query,
    intercept_requests,
)
from autoqa_secops.models.core import Endpoint


# ---------------------------------------------------------------------------
# Helpers – lightweight fakes for Playwright objects
# ---------------------------------------------------------------------------


class FakeRequest:
    """Minimal stand-in for a Playwright Request object."""

    def __init__(
        self,
        url: str,
        method: str = "GET",
        resource_type: str = "xhr",
        post_data: Optional[str] = None,
    ):
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.post_data = post_data


class FakePage:
    """Minimal stand-in for a Playwright Page / BrowserContext.

    Supports ``.on("request", handler)`` and a helper to fire fake requests.
    """

    def __init__(self) -> None:
        self._handlers: dict[str, list] = {}

    def on(self, event: str, handler) -> None:
        self._handlers.setdefault(event, []).append(handler)

    def fire(self, event: str, payload) -> None:
        for h in self._handlers.get(event, []):
            h(payload)


# ---------------------------------------------------------------------------
# Tests – intercept_requests
# ---------------------------------------------------------------------------


class TestInterceptRequests:
    @pytest.mark.asyncio
    async def test_captures_xhr_request(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire("request", FakeRequest("https://api.example.com/users", "GET", "xhr"))
        assert len(captured) == 1
        assert captured[0].url == "https://api.example.com/users"
        assert captured[0].method == "GET"
        assert captured[0].source == "intercepted"

    @pytest.mark.asyncio
    async def test_captures_fetch_request(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire("request", FakeRequest("https://api.example.com/items", "POST", "fetch"))
        assert len(captured) == 1
        assert captured[0].method == "POST"

    @pytest.mark.asyncio
    async def test_ignores_non_xhr_fetch(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire("request", FakeRequest("https://cdn.example.com/style.css", "GET", "stylesheet"))
        page.fire("request", FakeRequest("https://cdn.example.com/logo.png", "GET", "image"))
        page.fire("request", FakeRequest("https://example.com/", "GET", "document"))
        assert len(captured) == 0

    @pytest.mark.asyncio
    async def test_captures_multiple_requests(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire("request", FakeRequest("https://api.example.com/a", "GET", "xhr"))
        page.fire("request", FakeRequest("https://api.example.com/b", "POST", "fetch"))
        page.fire("request", FakeRequest("https://api.example.com/c", "DELETE", "xhr"))
        assert len(captured) == 3

    @pytest.mark.asyncio
    async def test_strips_query_string_from_url(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire(
            "request",
            FakeRequest("https://api.example.com/search?q=hello&page=1", "GET", "xhr"),
        )
        assert captured[0].url == "https://api.example.com/search"

    @pytest.mark.asyncio
    async def test_extracts_query_parameters(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire(
            "request",
            FakeRequest("https://api.example.com/items?limit=10&offset=20", "GET", "xhr"),
        )
        param_names = {p["name"] for p in captured[0].parameters}
        assert "limit" in param_names
        assert "offset" in param_names

    @pytest.mark.asyncio
    async def test_extracts_post_data(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire(
            "request",
            FakeRequest(
                "https://api.example.com/users",
                "POST",
                "fetch",
                post_data='{"name": "Alice"}',
            ),
        )
        body_params = [p for p in captured[0].parameters if p["in"] == "body"]
        assert len(body_params) == 1
        assert body_params[0]["value"] == '{"name": "Alice"}'

    @pytest.mark.asyncio
    async def test_returns_endpoint_instances(self):
        page = FakePage()
        captured = await intercept_requests(page)

        page.fire("request", FakeRequest("https://api.example.com/x", "GET", "xhr"))
        assert all(isinstance(ep, Endpoint) for ep in captured)


# ---------------------------------------------------------------------------
# Tests – helper functions
# ---------------------------------------------------------------------------


class TestStripQuery:
    def test_removes_query_string(self):
        assert _strip_query("https://example.com/path?a=1") == "https://example.com/path"

    def test_no_query_unchanged(self):
        assert _strip_query("https://example.com/path") == "https://example.com/path"

    def test_bare_path(self):
        assert _strip_query("/api/users") == "/api/users"

    def test_removes_fragment(self):
        assert _strip_query("https://example.com/path#section") == "https://example.com/path"


class TestExtractParameters:
    def test_query_params(self):
        req = FakeRequest("https://example.com/search?q=test", "GET", "xhr")
        params = _extract_parameters(req.url, req)
        assert any(p["name"] == "q" and p["value"] == "test" for p in params)

    def test_no_params(self):
        req = FakeRequest("https://example.com/health", "GET", "xhr")
        params = _extract_parameters(req.url, req)
        assert params == []

    def test_post_data_param(self):
        req = FakeRequest("https://example.com/data", "POST", "fetch", post_data="payload")
        params = _extract_parameters(req.url, req)
        body = [p for p in params if p["in"] == "body"]
        assert len(body) == 1
        assert body[0]["value"] == "payload"
