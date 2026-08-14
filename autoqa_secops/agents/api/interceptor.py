"""Network request interception for API endpoint discovery.

Uses Playwright's request interception to capture XHR/fetch requests
made by the frontend application during UI test execution.
"""

from __future__ import annotations

import asyncio
from typing import Union
from urllib.parse import parse_qs, urlparse

from autoqa_secops.models.core import Endpoint


async def intercept_requests(
    page_context: Union["BrowserContext", "Page"],  # noqa: F821
    *,
    timeout: float = 0,
) -> list[Endpoint]:
    """Intercept network requests on a Playwright Page or BrowserContext.

    Sets up a listener for all XHR and fetch requests, captures their URL,
    HTTP method, and visible query/post parameters, then returns them as
    :class:`Endpoint` objects with ``source="intercepted"``.

    Parameters
    ----------
    page_context:
        A Playwright ``BrowserContext`` or ``Page`` instance.
    timeout:
        Seconds to wait while collecting requests.  ``0`` means return
        immediately after attaching the listener (useful when the caller
        drives navigation externally and calls :func:`stop_interception`
        later).

    Returns
    -------
    list[Endpoint]
        Captured endpoints with ``source="intercepted"``.
    """
    captured: list[Endpoint] = []

    def _on_request(request: object) -> None:
        """Handle an intercepted request."""
        resource_type = getattr(request, "resource_type", "")
        if resource_type not in ("xhr", "fetch"):
            return

        url = getattr(request, "url", "")
        method = getattr(request, "method", "GET").upper()

        parameters = _extract_parameters(url, request)
        captured.append(
            Endpoint(
                url=_strip_query(url),
                method=method,
                parameters=parameters,
                source="intercepted",
            )
        )

    page_context.on("request", _on_request)

    if timeout > 0:
        await asyncio.sleep(timeout)

    return captured


def _strip_query(url: str) -> str:
    """Return the URL without query string or fragment."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.scheme else parsed.path


def _extract_parameters(url: str, request: object) -> list[dict]:
    """Extract visible parameters from the URL query string and post data."""
    params: list[dict] = []

    # Query parameters
    parsed = urlparse(url)
    if parsed.query:
        for name, values in parse_qs(parsed.query).items():
            params.append({
                "name": name,
                "in": "query",
                "value": values[0] if len(values) == 1 else values,
            })

    # Post data (if available)
    post_data = getattr(request, "post_data", None)
    if post_data:
        params.append({
            "name": "body",
            "in": "body",
            "value": post_data,
        })

    return params
