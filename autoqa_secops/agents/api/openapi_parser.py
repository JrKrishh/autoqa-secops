"""OpenAPI/Swagger specification parser.

Parses both Swagger 2.0 (``swagger`` key) and OpenAPI 3.x (``openapi`` key)
specifications and extracts endpoint definitions.
"""

from __future__ import annotations

from autoqa_secops.models.core import Endpoint


def parse_openapi(spec: dict) -> list[Endpoint]:
    """Parse an OpenAPI/Swagger spec dict and return a list of :class:`Endpoint`.

    Supports Swagger 2.0 specs (identified by the ``"swagger"`` key) and
    OpenAPI 3.x specs (identified by the ``"openapi"`` key).

    Parameters
    ----------
    spec:
        A dictionary representing the parsed OpenAPI/Swagger JSON or YAML.

    Returns
    -------
    list[Endpoint]
        One :class:`Endpoint` per path + HTTP method combination found in the
        spec, with ``source="openapi"`` on every entry.
    """
    if "swagger" in spec:
        return _parse_swagger2(spec)
    return _parse_openapi3(spec)


# ---------------------------------------------------------------------------
# Swagger 2.0
# ---------------------------------------------------------------------------

def _parse_swagger2(spec: dict) -> list[Endpoint]:
    endpoints: list[Endpoint] = []
    base_path = spec.get("basePath", "")
    paths: dict = spec.get("paths", {})

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        # Collect path-level parameters (shared across methods)
        path_level_params: list[dict] = path_item.get("parameters", [])

        for method in _http_methods(path_item):
            operation: dict = path_item[method]
            if not isinstance(operation, dict):
                continue

            url = f"{base_path}{path}" if base_path else path

            # Merge path-level and operation-level parameters
            op_params = operation.get("parameters", [])
            merged = _merge_params(path_level_params, op_params)
            parameters = [_normalise_swagger2_param(p) for p in merged]

            response_schema = _first_success_schema_v2(operation.get("responses", {}))

            endpoints.append(
                Endpoint(
                    url=url,
                    method=method.upper(),
                    parameters=parameters,
                    response_schema=response_schema,
                    source="openapi",
                )
            )

    return endpoints


def _normalise_swagger2_param(param: dict) -> dict:
    """Return a normalised parameter dict from a Swagger 2.0 parameter."""
    result: dict = {
        "name": param.get("name", ""),
        "in": param.get("in", ""),
    }
    if "type" in param:
        result["type"] = param["type"]
    if "required" in param:
        result["required"] = param["required"]
    if "schema" in param:
        result["schema"] = param["schema"]
    return result


def _first_success_schema_v2(responses: dict) -> dict | None:
    """Return the schema of the first 2xx response, or ``None``."""
    for code in sorted(responses):
        code_str = str(code)
        if code_str.startswith("2"):
            resp = responses[code]
            if isinstance(resp, dict) and "schema" in resp:
                return resp["schema"]
    return None


# ---------------------------------------------------------------------------
# OpenAPI 3.x
# ---------------------------------------------------------------------------

def _parse_openapi3(spec: dict) -> list[Endpoint]:
    endpoints: list[Endpoint] = []
    paths: dict = spec.get("paths", {})

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_level_params: list[dict] = path_item.get("parameters", [])

        for method in _http_methods(path_item):
            operation: dict = path_item[method]
            if not isinstance(operation, dict):
                continue

            # Merge path-level and operation-level parameters
            op_params = operation.get("parameters", [])
            merged = _merge_params(path_level_params, op_params)
            parameters = [_normalise_openapi3_param(p) for p in merged]

            # Extract request body as an additional parameter entry
            request_body = operation.get("requestBody")
            if isinstance(request_body, dict):
                body_param = _request_body_to_param(request_body)
                if body_param:
                    parameters.append(body_param)

            response_schema = _first_success_schema_v3(operation.get("responses", {}))

            endpoints.append(
                Endpoint(
                    url=path,
                    method=method.upper(),
                    parameters=parameters,
                    response_schema=response_schema,
                    source="openapi",
                )
            )

    return endpoints


def _normalise_openapi3_param(param: dict) -> dict:
    """Return a normalised parameter dict from an OpenAPI 3.x parameter."""
    result: dict = {
        "name": param.get("name", ""),
        "in": param.get("in", ""),
    }
    if "schema" in param:
        result["schema"] = param["schema"]
    if "required" in param:
        result["required"] = param["required"]
    return result


def _request_body_to_param(body: dict) -> dict | None:
    """Convert an OpenAPI 3.x ``requestBody`` to a parameter-like dict."""
    content: dict = body.get("content", {})
    # Prefer application/json, fall back to first available media type
    media = content.get("application/json") or next(iter(content.values()), None)
    if not isinstance(media, dict):
        return None
    schema = media.get("schema")
    return {
        "name": "body",
        "in": "body",
        "required": body.get("required", False),
        "schema": schema,
    }


def _first_success_schema_v3(responses: dict) -> dict | None:
    """Return the schema of the first 2xx response, or ``None``."""
    for code in sorted(responses):
        code_str = str(code)
        if code_str.startswith("2"):
            resp = responses[code]
            if not isinstance(resp, dict):
                continue
            content: dict = resp.get("content", {})
            media = content.get("application/json") or next(iter(content.values()), None)
            if isinstance(media, dict) and "schema" in media:
                return media["schema"]
    return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def _http_methods(path_item: dict) -> list[str]:
    """Return the HTTP method keys present in a path item."""
    return [k for k in path_item if k in _METHODS]


def _merge_params(path_params: list[dict], op_params: list[dict]) -> list[dict]:
    """Merge path-level and operation-level parameters.

    Operation-level parameters override path-level parameters with the same
    ``name`` + ``in`` combination (per the OpenAPI spec).
    """
    merged: dict[tuple[str, str], dict] = {}
    for p in path_params:
        key = (p.get("name", ""), p.get("in", ""))
        merged[key] = p
    for p in op_params:
        key = (p.get("name", ""), p.get("in", ""))
        merged[key] = p
    return list(merged.values())
