"""Unit tests for the OpenAPI/Swagger parser."""

from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.agents.api.openapi_parser import parse_openapi
from autoqa_secops.models.core import Endpoint


class TestSwagger2Parsing:
    """Tests for Swagger 2.0 specs."""

    def test_basic_endpoint_extraction(self):
        spec = {
            "swagger": "2.0",
            "basePath": "/api",
            "paths": {
                "/users": {
                    "get": {
                        "parameters": [
                            {"name": "limit", "in": "query", "type": "integer"}
                        ],
                        "responses": {
                            "200": {"schema": {"type": "array"}}
                        },
                    }
                }
            },
        }
        endpoints = parse_openapi(spec)
        assert len(endpoints) == 1
        ep = endpoints[0]
        assert ep.url == "/api/users"
        assert ep.method == "GET"
        assert ep.source == "openapi"
        assert ep.parameters[0]["name"] == "limit"
        assert ep.response_schema == {"type": "array"}

    def test_multiple_methods_on_same_path(self):
        spec = {
            "swagger": "2.0",
            "paths": {
                "/items": {
                    "get": {"responses": {}},
                    "post": {
                        "parameters": [
                            {"name": "body", "in": "body", "schema": {"type": "object"}}
                        ],
                        "responses": {},
                    },
                }
            },
        }
        endpoints = parse_openapi(spec)
        methods = {ep.method for ep in endpoints}
        assert methods == {"GET", "POST"}
        assert len(endpoints) == 2

    def test_path_level_parameters_inherited(self):
        spec = {
            "swagger": "2.0",
            "paths": {
                "/users/{id}": {
                    "parameters": [
                        {"name": "id", "in": "path", "type": "integer", "required": True}
                    ],
                    "get": {"responses": {}},
                    "delete": {"responses": {}},
                }
            },
        }
        endpoints = parse_openapi(spec)
        assert len(endpoints) == 2
        for ep in endpoints:
            assert any(p["name"] == "id" for p in ep.parameters)

    def test_no_base_path(self):
        spec = {
            "swagger": "2.0",
            "paths": {
                "/health": {
                    "get": {"responses": {}}
                }
            },
        }
        endpoints = parse_openapi(spec)
        assert endpoints[0].url == "/health"

    def test_empty_paths(self):
        spec = {"swagger": "2.0", "paths": {}}
        assert parse_openapi(spec) == []

    def test_no_paths_key(self):
        spec = {"swagger": "2.0"}
        assert parse_openapi(spec) == []


class TestOpenAPI3Parsing:
    """Tests for OpenAPI 3.x specs."""

    def test_basic_endpoint_extraction(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/pets": {
                    "get": {
                        "parameters": [
                            {"name": "status", "in": "query", "schema": {"type": "string"}}
                        ],
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": {"type": "array"}
                                    }
                                }
                            }
                        },
                    }
                }
            },
        }
        endpoints = parse_openapi(spec)
        assert len(endpoints) == 1
        ep = endpoints[0]
        assert ep.url == "/pets"
        assert ep.method == "GET"
        assert ep.source == "openapi"
        assert ep.response_schema == {"type": "array"}

    def test_request_body_extracted_as_parameter(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/pets": {
                    "post": {
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": {"name": {"type": "string"}}}
                                }
                            },
                        },
                        "responses": {},
                    }
                }
            },
        }
        endpoints = parse_openapi(spec)
        assert len(endpoints) == 1
        body_params = [p for p in endpoints[0].parameters if p["in"] == "body"]
        assert len(body_params) == 1
        assert body_params[0]["required"] is True
        assert "schema" in body_params[0]

    def test_multiple_paths_and_methods(self):
        spec = {
            "openapi": "3.1.0",
            "paths": {
                "/users": {
                    "get": {"responses": {}},
                    "post": {"responses": {}},
                },
                "/users/{id}": {
                    "get": {"responses": {}},
                    "put": {"responses": {}},
                    "delete": {"responses": {}},
                },
            },
        }
        endpoints = parse_openapi(spec)
        assert len(endpoints) == 5

    def test_path_level_params_merged_with_operation(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/items/{id}": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                    ],
                    "get": {
                        "parameters": [
                            {"name": "fields", "in": "query", "schema": {"type": "string"}}
                        ],
                        "responses": {},
                    },
                }
            },
        }
        endpoints = parse_openapi(spec)
        assert len(endpoints) == 1
        param_names = {p["name"] for p in endpoints[0].parameters}
        assert param_names == {"id", "fields"}

    def test_operation_param_overrides_path_param(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/items/{id}": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "get": {
                        "parameters": [
                            {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                        ],
                        "responses": {},
                    },
                }
            },
        }
        endpoints = parse_openapi(spec)
        id_param = [p for p in endpoints[0].parameters if p["name"] == "id"][0]
        # Operation-level should override path-level
        assert id_param["schema"]["type"] == "integer"

    def test_empty_spec(self):
        spec = {"openapi": "3.0.0"}
        assert parse_openapi(spec) == []


class TestPropertyOpenAPIParsingExtractsAllEndpoints:
    """
    Property 2: OpenAPI parsing extracts all endpoints

    **Validates: Requirements 1.3, 5.2**

    Feature: autoqa-secops-agent
    Property 2: OpenAPI parsing extracts all endpoints
    """

    _path_segment = st.text(
        alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd"), whitelist_characters="-_"),
        min_size=1,
        max_size=12,
    )
    _http_methods_st = st.frozensets(
        st.sampled_from(["get", "post", "put", "delete", "patch"]),
        min_size=1,
        max_size=4,
    )

    @given(
        paths=st.dictionaries(
            keys=_path_segment.map(lambda s: f"/{s}"),
            values=_http_methods_st,
            min_size=1,
            max_size=10,
        )
    )
    @settings(max_examples=100)
    def test_all_endpoints_extracted(self, paths):
        """Every path+method combination in the spec appears in parse_openapi output."""
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Test", "version": "1.0.0"},
            "paths": {
                path: {method: {"responses": {}} for method in methods}
                for path, methods in paths.items()
            },
        }

        endpoints = parse_openapi(spec)

        # Build expected set of (path, METHOD) pairs
        expected = {
            (path, method.upper())
            for path, methods in paths.items()
            for method in methods
        }

        # Build actual set from parser output
        actual = {(ep.url, ep.method) for ep in endpoints}

        assert expected == actual, (
            f"Missing endpoints: {expected - actual}, "
            f"Extra endpoints: {actual - expected}"
        )

    @given(
        paths=st.dictionaries(
            keys=_path_segment.map(lambda s: f"/{s}"),
            values=_http_methods_st,
            min_size=1,
            max_size=10,
        )
    )
    @settings(max_examples=100)
    def test_output_methods_match_spec(self, paths):
        """HTTP methods in the output match exactly those defined in the spec."""
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Test", "version": "1.0.0"},
            "paths": {
                path: {method: {"responses": {}} for method in methods}
                for path, methods in paths.items()
            },
        }

        endpoints = parse_openapi(spec)

        for path, methods in paths.items():
            expected_methods = {m.upper() for m in methods}
            actual_methods = {ep.method for ep in endpoints if ep.url == path}
            assert expected_methods == actual_methods, (
                f"For path {path!r}: expected methods {expected_methods}, "
                f"got {actual_methods}"
            )


class TestEdgeCases:
    """Edge case tests."""

    def test_all_endpoints_have_source_openapi(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/a": {"get": {"responses": {}}, "post": {"responses": {}}},
                "/b": {"delete": {"responses": {}}},
            },
        }
        for ep in parse_openapi(spec):
            assert ep.source == "openapi"

    def test_returns_endpoint_instances(self):
        spec = {
            "swagger": "2.0",
            "paths": {"/x": {"get": {"responses": {}}}},
        }
        endpoints = parse_openapi(spec)
        assert all(isinstance(ep, Endpoint) for ep in endpoints)

    def test_non_dict_path_item_skipped(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/ok": {"get": {"responses": {}}},
                "/bad": "not a dict",
            },
        }
        endpoints = parse_openapi(spec)
        assert len(endpoints) == 1

    def test_no_response_schema_returns_none(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/no-schema": {
                    "get": {
                        "responses": {
                            "204": {"description": "No content"}
                        }
                    }
                }
            },
        }
        endpoints = parse_openapi(spec)
        assert endpoints[0].response_schema is None
