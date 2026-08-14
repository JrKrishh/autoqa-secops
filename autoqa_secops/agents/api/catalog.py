"""Endpoint catalog construction with deduplication.

Merges intercepted endpoints with OpenAPI-parsed endpoints, deduplicates
by normalised URL pattern + HTTP method, and preserves the richer data
source (OpenAPI is preferred over intercepted when duplicates exist).
"""

from __future__ import annotations

import re

from autoqa_secops.models.core import Endpoint, EndpointCatalog

# Patterns used to normalise path segments that look like dynamic values.
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_NUMERIC_RE = re.compile(r"^\d+$")


def build_catalog(
    intercepted: list[Endpoint],
    openapi_endpoints: list[Endpoint],
) -> EndpointCatalog:
    """Build a deduplicated :class:`EndpointCatalog` from two endpoint lists.

    Deduplication works by normalising each endpoint's URL (replacing UUIDs
    and numeric path segments with ``{id}`` placeholders) and combining with
    the HTTP method to form a unique key.  When two endpoints share the same
    key, the richer source is kept — OpenAPI data is preferred over
    intercepted data.

    Parameters
    ----------
    intercepted:
        Endpoints captured via network interception.
    openapi_endpoints:
        Endpoints parsed from an OpenAPI/Swagger specification.

    Returns
    -------
    EndpointCatalog
        A catalog with ``deduplicated=True``.
    """
    seen: dict[tuple[str, str], Endpoint] = {}

    # Insert OpenAPI endpoints first so they take precedence.
    for ep in openapi_endpoints:
        key = _dedup_key(ep)
        seen[key] = ep

    # Insert intercepted endpoints only when no OpenAPI duplicate exists.
    for ep in intercepted:
        key = _dedup_key(ep)
        if key not in seen:
            seen[key] = ep

    return EndpointCatalog(
        endpoints=list(seen.values()),
        deduplicated=True,
    )


def normalize_url_pattern(url: str) -> str:
    """Normalise a URL path by replacing dynamic segments with placeholders.

    * UUID segments → ``{id}``
    * Purely numeric segments → ``{id}``
    * Existing OpenAPI-style path parameters (e.g. ``{userId}``) → ``{id}``

    The scheme and host are preserved if present; only path segments are
    normalised.
    """
    # Split off scheme+host if present
    path = url
    prefix = ""
    if "://" in url:
        idx = url.index("://") + 3
        slash = url.find("/", idx)
        if slash == -1:
            return url  # no path to normalise
        prefix = url[:slash]
        path = url[slash:]

    segments = path.split("/")
    normalised = []
    for seg in segments:
        if _UUID_RE.fullmatch(seg):
            normalised.append("{id}")
        elif _NUMERIC_RE.fullmatch(seg) and seg:
            normalised.append("{id}")
        elif seg.startswith("{") and seg.endswith("}"):
            normalised.append("{id}")
        else:
            normalised.append(seg)

    return prefix + "/".join(normalised)


def _dedup_key(endpoint: Endpoint) -> tuple[str, str]:
    """Return a (normalised_url, METHOD) tuple used for deduplication."""
    return (normalize_url_pattern(endpoint.url), endpoint.method.upper())
