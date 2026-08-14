"""Unit tests for the endpoint catalog builder."""

from autoqa_secops.agents.api.catalog import (
    build_catalog,
    normalize_url_pattern,
)
from autoqa_secops.models.core import Endpoint, EndpointCatalog


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ep(url: str, method: str = "GET", source: str = "intercepted", **kw) -> Endpoint:
    return Endpoint(url=url, method=method, parameters=[], source=source, **kw)


# ---------------------------------------------------------------------------
# Tests – normalize_url_pattern
# ---------------------------------------------------------------------------


class TestNormalizeUrlPattern:
    def test_numeric_segment_replaced(self):
        assert normalize_url_pattern("/users/42/posts") == "/users/{id}/posts"

    def test_uuid_segment_replaced(self):
        url = "/orders/550e8400-e29b-41d4-a716-446655440000/items"
        assert normalize_url_pattern(url) == "/orders/{id}/items"

    def test_openapi_path_param_normalised(self):
        assert normalize_url_pattern("/users/{userId}") == "/users/{id}"

    def test_no_dynamic_segments(self):
        assert normalize_url_pattern("/api/health") == "/api/health"

    def test_full_url_with_scheme(self):
        result = normalize_url_pattern("https://api.example.com/users/123")
        assert result == "https://api.example.com/users/{id}"

    def test_multiple_dynamic_segments(self):
        result = normalize_url_pattern("/users/5/posts/99/comments")
        assert result == "/users/{id}/posts/{id}/comments"

    def test_empty_path(self):
        assert normalize_url_pattern("/") == "/"

    def test_uuid_uppercase(self):
        url = "/items/550E8400-E29B-41D4-A716-446655440000"
        assert normalize_url_pattern(url) == "/items/{id}"


# ---------------------------------------------------------------------------
# Tests – build_catalog
# ---------------------------------------------------------------------------


class TestBuildCatalog:
    def test_empty_inputs(self):
        catalog = build_catalog([], [])
        assert catalog.endpoints == []
        assert catalog.deduplicated is True

    def test_only_intercepted(self):
        intercepted = [_ep("/api/users", "GET"), _ep("/api/items", "POST")]
        catalog = build_catalog(intercepted, [])
        assert len(catalog.endpoints) == 2
        assert catalog.deduplicated is True

    def test_only_openapi(self):
        openapi = [_ep("/users", "GET", source="openapi")]
        catalog = build_catalog([], openapi)
        assert len(catalog.endpoints) == 1
        assert catalog.endpoints[0].source == "openapi"

    def test_deduplicates_same_url_and_method(self):
        intercepted = [_ep("/api/users", "GET")]
        openapi = [_ep("/api/users", "GET", source="openapi")]
        catalog = build_catalog(intercepted, openapi)
        assert len(catalog.endpoints) == 1

    def test_prefers_openapi_on_duplicate(self):
        intercepted = [_ep("/api/users", "GET")]
        openapi = [
            Endpoint(
                url="/api/users",
                method="GET",
                parameters=[{"name": "limit", "in": "query"}],
                response_schema={"type": "array"},
                source="openapi",
            )
        ]
        catalog = build_catalog(intercepted, openapi)
        assert len(catalog.endpoints) == 1
        ep = catalog.endpoints[0]
        assert ep.source == "openapi"
        assert len(ep.parameters) == 1
        assert ep.response_schema == {"type": "array"}

    def test_different_methods_not_deduplicated(self):
        intercepted = [_ep("/api/users", "GET")]
        openapi = [_ep("/api/users", "POST", source="openapi")]
        catalog = build_catalog(intercepted, openapi)
        assert len(catalog.endpoints) == 2

    def test_dedup_normalises_numeric_ids(self):
        intercepted = [_ep("/api/users/42", "GET")]
        openapi = [_ep("/api/users/{userId}", "GET", source="openapi")]
        catalog = build_catalog(intercepted, openapi)
        # Both normalise to /api/users/{id} GET → deduplicated
        assert len(catalog.endpoints) == 1
        assert catalog.endpoints[0].source == "openapi"

    def test_dedup_normalises_uuids(self):
        intercepted = [
            _ep("/orders/550e8400-e29b-41d4-a716-446655440000/items", "GET")
        ]
        openapi = [_ep("/orders/{orderId}/items", "GET", source="openapi")]
        catalog = build_catalog(intercepted, openapi)
        assert len(catalog.endpoints) == 1
        assert catalog.endpoints[0].source == "openapi"

    def test_preserves_unique_from_both_sources(self):
        intercepted = [_ep("/api/search", "GET")]
        openapi = [_ep("/api/health", "GET", source="openapi")]
        catalog = build_catalog(intercepted, openapi)
        assert len(catalog.endpoints) == 2
        urls = {ep.url for ep in catalog.endpoints}
        assert "/api/search" in urls
        assert "/api/health" in urls

    def test_returns_endpoint_catalog_instance(self):
        catalog = build_catalog([], [])
        assert isinstance(catalog, EndpointCatalog)

    def test_case_insensitive_method_dedup(self):
        intercepted = [_ep("/api/users", "get")]
        openapi = [_ep("/api/users", "GET", source="openapi")]
        catalog = build_catalog(intercepted, openapi)
        assert len(catalog.endpoints) == 1

    def test_multiple_intercepted_same_pattern(self):
        """Multiple intercepted requests to /users/1 and /users/2 should dedup."""
        intercepted = [
            _ep("/api/users/1", "GET"),
            _ep("/api/users/2", "GET"),
            _ep("/api/users/3", "GET"),
        ]
        catalog = build_catalog(intercepted, [])
        assert len(catalog.endpoints) == 1

    def test_full_url_dedup_with_path_pattern(self):
        intercepted = [_ep("https://api.example.com/users/42", "GET")]
        openapi = [_ep("https://api.example.com/users/{id}", "GET", source="openapi")]
        catalog = build_catalog(intercepted, openapi)
        assert len(catalog.endpoints) == 1


# ---------------------------------------------------------------------------
# Property-based tests – Property 12: Endpoint catalog construction with deduplication
# Validates: Requirements 5.3, 5.4
# Feature: autoqa-secops-agent
# ---------------------------------------------------------------------------

from hypothesis import given, settings
from hypothesis import strategies as st

from autoqa_secops.agents.api.catalog import normalize_url_pattern


# Strategy: generate a simple path-only URL (no dynamic segments to keep keys predictable)
_url_strategy = st.builds(
    lambda parts: "/" + "/".join(parts),
    st.lists(
        st.text(
            alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd"), whitelist_characters="-_"),
            min_size=1,
            max_size=10,
        ).filter(lambda s: not s.isdigit()),
        min_size=1,
        max_size=4,
    ),
)

_method_strategy = st.sampled_from(["GET", "POST", "PUT", "DELETE", "PATCH"])

_endpoint_strategy = st.builds(
    Endpoint,
    url=_url_strategy,
    method=_method_strategy,
    parameters=st.just([]),
    response_schema=st.none(),
    requires_auth=st.booleans(),
    source=st.sampled_from(["intercepted", "openapi"]),
)


@settings(max_examples=100)
@given(
    intercepted=st.lists(_endpoint_strategy, min_size=0, max_size=10),
    openapi_endpoints=st.lists(_endpoint_strategy, min_size=0, max_size=10),
)
def test_property_12_catalog_deduplication(
    intercepted: list,
    openapi_endpoints: list,
):
    """Property 12: Endpoint catalog construction with deduplication.

    **Validates: Requirements 5.3, 5.4**

    For any two lists of Endpoint objects:
    1. No two entries in the resulting catalog share the same URL+method key.
    2. Every unique URL+method combination from both input lists appears in the catalog.
    3. catalog.deduplicated is True.
    """
    catalog = build_catalog(intercepted, openapi_endpoints)

    # 1. catalog.deduplicated must be True
    assert catalog.deduplicated is True

    # Compute the dedup key the same way the implementation does
    def key(ep):
        return (normalize_url_pattern(ep.url), ep.method.upper())

    catalog_keys = [key(ep) for ep in catalog.endpoints]

    # 2. No duplicate URL+method combinations in the catalog
    assert len(catalog_keys) == len(set(catalog_keys)), (
        "Catalog contains duplicate URL+method entries"
    )

    # 3. All unique URL+method combinations from both inputs appear in the catalog
    all_input_keys = {key(ep) for ep in intercepted} | {key(ep) for ep in openapi_endpoints}
    catalog_key_set = set(catalog_keys)
    assert all_input_keys == catalog_key_set, (
        f"Catalog is missing keys: {all_input_keys - catalog_key_set} "
        f"or has extra keys: {catalog_key_set - all_input_keys}"
    )
