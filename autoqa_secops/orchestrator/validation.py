"""Target input validation for the AutoQA + SecOps Agent system.

Validates URL reachability, repository path existence, and OpenAPI spec parsing.
Returns either a valid TargetInput or a descriptive ErrorResult.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
import yaml

from autoqa_secops.models import TargetInput, TargetType


@dataclass
class ErrorResult:
    """Describes a validation failure with a human-readable message."""

    message: str


def validate_target(
    input_value: str, target_type: TargetType
) -> TargetInput | ErrorResult:
    """Validate a target input string and return a TargetInput or ErrorResult.

    For URL targets: checks scheme (http/https) and reachability via HEAD request.
    For REPOSITORY targets: checks that the path exists on disk.
    For API_DOCS targets: fetches the spec and attempts JSON/YAML OpenAPI parsing.
    """
    if target_type == TargetType.URL:
        return _validate_url(input_value)
    elif target_type == TargetType.REPOSITORY:
        return _validate_repository(input_value)
    elif target_type == TargetType.API_DOCS:
        return _validate_api_docs(input_value)
    else:
        return ErrorResult(message=f"Unsupported target type: {target_type}")


def _validate_url(url: str) -> TargetInput | ErrorResult:
    """Validate that a URL has a valid scheme and is reachable."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return ErrorResult(
            message=f"Invalid URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are supported."
        )
    if not parsed.netloc:
        return ErrorResult(message="Invalid URL: missing host.")

    try:
        with httpx.Client(timeout=10, follow_redirects=True) as client:
            response = client.head(url)
            response.raise_for_status()
    except httpx.ConnectError as exc:
        return ErrorResult(message=f"URL unreachable: connection error for '{url}'. {exc}")
    except httpx.TimeoutException:
        return ErrorResult(message=f"URL unreachable: request timed out for '{url}'.")
    except httpx.HTTPStatusError as exc:
        return ErrorResult(
            message=f"URL returned error status {exc.response.status_code} for '{url}'."
        )
    except httpx.RequestError as exc:
        return ErrorResult(message=f"URL unreachable: {exc}")

    return TargetInput(target_type=TargetType.URL, value=url)


def _validate_repository(path: str) -> TargetInput | ErrorResult:
    """Validate that a repository path exists on disk."""
    if not path or not path.strip():
        return ErrorResult(message="Repository path is empty.")

    if not os.path.exists(path):
        return ErrorResult(message=f"Repository path not found: '{path}'.")

    if not os.path.isdir(path):
        return ErrorResult(message=f"Repository path is not a directory: '{path}'.")

    return TargetInput(target_type=TargetType.REPOSITORY, value=path)


def _validate_api_docs(url: str) -> TargetInput | ErrorResult:
    """Validate an OpenAPI/Swagger spec URL by fetching and parsing it."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return ErrorResult(
            message=f"Invalid API docs URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are supported."
        )
    if not parsed.netloc:
        return ErrorResult(message="Invalid API docs URL: missing host.")

    try:
        with httpx.Client(timeout=10, follow_redirects=True) as client:
            response = client.get(url)
            response.raise_for_status()
    except httpx.ConnectError as exc:
        return ErrorResult(
            message=f"API docs URL unreachable: connection error for '{url}'. {exc}"
        )
    except httpx.TimeoutException:
        return ErrorResult(
            message=f"API docs URL unreachable: request timed out for '{url}'."
        )
    except httpx.HTTPStatusError as exc:
        return ErrorResult(
            message=f"API docs URL returned error status {exc.response.status_code} for '{url}'."
        )
    except httpx.RequestError as exc:
        return ErrorResult(message=f"API docs URL unreachable: {exc}")

    spec = _parse_openapi_content(response.text)
    if isinstance(spec, ErrorResult):
        return spec

    return TargetInput(target_type=TargetType.API_DOCS, value=url)


def _parse_openapi_content(content: str) -> dict | ErrorResult:
    """Attempt to parse content as JSON or YAML OpenAPI spec."""
    # Try JSON first
    try:
        spec = json.loads(content)
        if isinstance(spec, dict):
            return _check_openapi_structure(spec)
        return ErrorResult(message="API docs content is valid JSON but not an object.")
    except json.JSONDecodeError:
        pass

    # Try YAML
    try:
        spec = yaml.safe_load(content)
        if isinstance(spec, dict):
            return _check_openapi_structure(spec)
        return ErrorResult(message="API docs content is valid YAML but not a mapping.")
    except yaml.YAMLError as exc:
        return ErrorResult(
            message=f"API docs content is neither valid JSON nor valid YAML. YAML error: {exc}"
        )


def _check_openapi_structure(spec: dict) -> dict | ErrorResult:
    """Verify the parsed dict looks like an OpenAPI/Swagger spec."""
    has_openapi = "openapi" in spec
    has_swagger = "swagger" in spec
    if not has_openapi and not has_swagger:
        return ErrorResult(
            message="Parsed document is not a valid OpenAPI/Swagger spec: "
            "missing 'openapi' or 'swagger' version field."
        )
    if "paths" not in spec and "channels" not in spec:
        return ErrorResult(
            message="Parsed document is missing 'paths' (or 'channels') section."
        )
    return spec
