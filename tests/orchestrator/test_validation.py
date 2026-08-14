"""Unit tests for target input validation."""

from __future__ import annotations

import json
import os
from unittest.mock import patch

import httpx
import pytest

from autoqa_secops.models import TargetInput, TargetType
from autoqa_secops.orchestrator.validation import ErrorResult, validate_target


# ---------------------------------------------------------------------------
# URL validation
# ---------------------------------------------------------------------------


class TestURLValidation:
    def test_valid_url_returns_target_input(self):
        """A reachable HTTP URL should produce a TargetInput."""
        mock_response = httpx.Response(200, request=httpx.Request("HEAD", "http://example.com"))
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mock_client:
            mock_client.return_value.__enter__ = lambda s: s
            mock_client.return_value.__exit__ = lambda s, *a: None
            mock_client.return_value.head.return_value = mock_response
            result = validate_target("http://example.com", TargetType.URL)

        assert isinstance(result, TargetInput)
        assert result.target_type == TargetType.URL
        assert result.value == "http://example.com"

    def test_invalid_scheme_returns_error(self):
        result = validate_target("ftp://example.com", TargetType.URL)
        assert isinstance(result, ErrorResult)
        assert "scheme" in result.message.lower()

    def test_missing_host_returns_error(self):
        result = validate_target("http://", TargetType.URL)
        assert isinstance(result, ErrorResult)
        assert "host" in result.message.lower()

    def test_unreachable_url_returns_error(self):
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mock_client:
            mock_client.return_value.__enter__ = lambda s: s
            mock_client.return_value.__exit__ = lambda s, *a: None
            mock_client.return_value.head.side_effect = httpx.ConnectError("refused")
            result = validate_target("http://unreachable.invalid", TargetType.URL)

        assert isinstance(result, ErrorResult)
        assert "unreachable" in result.message.lower()

    def test_timeout_returns_error(self):
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mock_client:
            mock_client.return_value.__enter__ = lambda s: s
            mock_client.return_value.__exit__ = lambda s, *a: None
            mock_client.return_value.head.side_effect = httpx.ReadTimeout("timed out")
            result = validate_target("http://slow.example.com", TargetType.URL)

        assert isinstance(result, ErrorResult)
        assert "timed out" in result.message.lower()


    def test_http_error_status_returns_error(self):
        request = httpx.Request("HEAD", "http://example.com")
        response = httpx.Response(500, request=request)
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mock_client:
            mock_client.return_value.__enter__ = lambda s: s
            mock_client.return_value.__exit__ = lambda s, *a: None
            mock_client.return_value.head.return_value = response
            # raise_for_status will raise
            mock_client.return_value.head.return_value.raise_for_status = (
                lambda: (_ for _ in ()).throw(
                    httpx.HTTPStatusError("500", request=request, response=response)
                )
            )
            result = validate_target("http://example.com", TargetType.URL)

        assert isinstance(result, ErrorResult)
        assert "500" in result.message


# ---------------------------------------------------------------------------
# Repository validation
# ---------------------------------------------------------------------------


class TestRepositoryValidation:
    def test_existing_directory_returns_target_input(self, tmp_path):
        result = validate_target(str(tmp_path), TargetType.REPOSITORY)
        assert isinstance(result, TargetInput)
        assert result.target_type == TargetType.REPOSITORY
        assert result.value == str(tmp_path)

    def test_nonexistent_path_returns_error(self):
        result = validate_target("/nonexistent/path/xyz", TargetType.REPOSITORY)
        assert isinstance(result, ErrorResult)
        assert "not found" in result.message.lower()

    def test_file_path_returns_error(self, tmp_path):
        file_path = tmp_path / "file.txt"
        file_path.write_text("hello")
        result = validate_target(str(file_path), TargetType.REPOSITORY)
        assert isinstance(result, ErrorResult)
        assert "not a directory" in result.message.lower()

    def test_empty_path_returns_error(self):
        result = validate_target("", TargetType.REPOSITORY)
        assert isinstance(result, ErrorResult)
        assert "empty" in result.message.lower()


# ---------------------------------------------------------------------------
# API docs validation
# ---------------------------------------------------------------------------


class TestAPIDocsValidation:
    def _mock_client_get(self, mock_client, response):
        mock_client.return_value.__enter__ = lambda s: s
        mock_client.return_value.__exit__ = lambda s, *a: None
        mock_client.return_value.get.return_value = response

    def test_valid_openapi_json_returns_target_input(self):
        spec = json.dumps({"openapi": "3.0.0", "info": {"title": "Test"}, "paths": {"/health": {}}})
        response = httpx.Response(200, text=spec, request=httpx.Request("GET", "http://api.example.com/spec"))
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mc:
            self._mock_client_get(mc, response)
            result = validate_target("http://api.example.com/spec", TargetType.API_DOCS)

        assert isinstance(result, TargetInput)
        assert result.target_type == TargetType.API_DOCS

    def test_valid_swagger_yaml_returns_target_input(self):
        spec = "swagger: '2.0'\ninfo:\n  title: Test\npaths:\n  /health: {}"
        response = httpx.Response(200, text=spec, request=httpx.Request("GET", "http://api.example.com/spec"))
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mc:
            self._mock_client_get(mc, response)
            result = validate_target("http://api.example.com/spec", TargetType.API_DOCS)

        assert isinstance(result, TargetInput)

    def test_invalid_scheme_returns_error(self):
        result = validate_target("ftp://api.example.com/spec", TargetType.API_DOCS)
        assert isinstance(result, ErrorResult)
        assert "scheme" in result.message.lower()

    def test_missing_openapi_field_returns_error(self):
        spec = json.dumps({"info": {"title": "Test"}, "paths": {}})
        response = httpx.Response(200, text=spec, request=httpx.Request("GET", "http://api.example.com/spec"))
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mc:
            self._mock_client_get(mc, response)
            result = validate_target("http://api.example.com/spec", TargetType.API_DOCS)

        assert isinstance(result, ErrorResult)
        assert "openapi" in result.message.lower() or "swagger" in result.message.lower()

    def test_non_object_json_returns_error(self):
        response = httpx.Response(200, text="[1,2,3]", request=httpx.Request("GET", "http://api.example.com/spec"))
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mc:
            self._mock_client_get(mc, response)
            result = validate_target("http://api.example.com/spec", TargetType.API_DOCS)

        assert isinstance(result, ErrorResult)
        assert "not an object" in result.message.lower()

    def test_invalid_content_returns_error(self):
        response = httpx.Response(200, text="<<<not json or yaml>>>: ][", request=httpx.Request("GET", "http://api.example.com/spec"))
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mc:
            self._mock_client_get(mc, response)
            result = validate_target("http://api.example.com/spec", TargetType.API_DOCS)

        assert isinstance(result, ErrorResult)
        assert "json" in result.message.lower() or "yaml" in result.message.lower()

    def test_unreachable_api_docs_returns_error(self):
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mc:
            mc.return_value.__enter__ = lambda s: s
            mc.return_value.__exit__ = lambda s, *a: None
            mc.return_value.get.side_effect = httpx.ConnectError("refused")
            result = validate_target("http://api.example.com/spec", TargetType.API_DOCS)

        assert isinstance(result, ErrorResult)
        assert "unreachable" in result.message.lower()


# ---------------------------------------------------------------------------
# Property-based tests
# ---------------------------------------------------------------------------

from hypothesis import given, settings, assume
from hypothesis import strategies as st
from unittest.mock import patch, MagicMock

import httpx


class TestValidateTargetPartitioning:
    """
    Property 1: Target input validation partitions inputs correctly

    **Validates: Requirements 1.1, 1.4**

    For every arbitrary string and every TargetType, validate_target must
    return either:
      - a TargetInput with a non-empty value, OR
      - an ErrorResult with a non-empty error message.
    The result must never be None and error messages must never be empty.

    Feature: autoqa-secops-agent
    Property 1: Target input validation partitions inputs correctly
    """

    @settings(max_examples=100)
    @given(
        input_str=st.text(),
        target_type=st.sampled_from(list(TargetType)),
    )
    def test_validate_target_always_partitions(self, input_str, target_type):
        """Every (input, target_type) pair produces a valid TargetInput or a non-empty ErrorResult."""
        # Patch httpx.Client so no real network calls are made.
        # The mock simulates a ConnectError for all network-dependent paths,
        # ensuring the property holds without requiring live endpoints.
        with patch("autoqa_secops.orchestrator.validation.httpx.Client") as mock_client_cls:
            mock_client = MagicMock()
            mock_client_cls.return_value.__enter__ = lambda s: mock_client
            mock_client_cls.return_value.__exit__ = lambda s, *a: None
            mock_client.head.side_effect = httpx.ConnectError("mocked")
            mock_client.get.side_effect = httpx.ConnectError("mocked")

            result = validate_target(input_str, target_type)

        # The result must never be None
        assert result is not None, "validate_target returned None — silent ignore detected"

        if isinstance(result, TargetInput):
            # A successful result must carry a non-empty value
            assert result.value, (
                f"TargetInput.value is empty for input={input_str!r}, type={target_type}"
            )
        elif isinstance(result, ErrorResult):
            # A failure result must carry a non-empty, descriptive message
            assert result.message, (
                f"ErrorResult.message is empty for input={input_str!r}, type={target_type}"
            )
            assert result.message.strip(), (
                f"ErrorResult.message is blank/whitespace for input={input_str!r}, type={target_type}"
            )
        else:
            raise AssertionError(
                f"validate_target returned unexpected type {type(result).__name__!r} "
                f"for input={input_str!r}, type={target_type}"
            )
