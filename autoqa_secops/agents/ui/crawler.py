"""Site crawler using Playwright for the UI Testing Agent.

Implements BFS crawling with configurable max depth, DOM snapshot capture,
link/form extraction, and graceful error handling.
"""

from __future__ import annotations

import logging
from collections import deque
from urllib.parse import urljoin, urlparse

from playwright.async_api import Browser, Page, async_playwright

from autoqa_secops.models.core import PageInfo, SiteMap

logger = logging.getLogger(__name__)


async def _extract_links(page: Page) -> list[str]:
    """Extract all href values from anchor tags on the page."""
    return await page.eval_on_selector_all(
        "a[href]", "elements => elements.map(e => e.getAttribute('href'))"
    )


async def _extract_forms(page: Page) -> list[dict]:
    """Extract form actions and methods from the page."""
    return await page.eval_on_selector_all(
        "form",
        """elements => elements.map(e => ({
            action: e.getAttribute('action') || '',
            method: (e.getAttribute('method') || 'get').toLowerCase()
        }))""",
    )


def _resolve_url(base_url: str, href: str) -> str | None:
    """Resolve a relative URL against a base, stripping fragments."""
    if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
        return None
    resolved = urljoin(base_url, href)
    parsed = urlparse(resolved)
    # Strip fragment
    return parsed._replace(fragment="").geturl()


def _same_domain(url: str, base_url: str) -> bool:
    """Check if url belongs to the same domain as base_url."""
    return urlparse(url).netloc == urlparse(base_url).netloc


async def _visit_page(page: Page, url: str) -> PageInfo:
    """Navigate to a URL and extract page information."""
    response = await page.goto(url, wait_until="domcontentloaded", timeout=30000)
    status_code = response.status if response else 0
    title = await page.title()
    dom_snapshot = await page.content()
    raw_links = await _extract_links(page)
    forms = await _extract_forms(page)

    resolved_links = []
    for href in raw_links:
        resolved = _resolve_url(url, href)
        if resolved is not None:
            resolved_links.append(resolved)

    return PageInfo(
        url=url,
        title=title,
        dom_snapshot=dom_snapshot,
        links=resolved_links,
        forms=forms,
        status_code=status_code,
    )


async def crawl(url: str, max_depth: int, browser: Browser | None = None) -> SiteMap:
    """Crawl a website starting from *url* using BFS up to *max_depth*.

    Parameters
    ----------
    url:
        The starting URL to crawl.
    max_depth:
        Maximum link-follow depth (0 means only the start page).
    browser:
        Optional Playwright ``Browser`` instance. When ``None`` a new
        Chromium browser is launched (and closed on completion).

    Returns
    -------
    SiteMap
        Contains all discovered ``PageInfo`` objects and a navigation graph.
    """
    own_browser = browser is None
    if own_browser:
        pw = await async_playwright().start()
        browser = await pw.chromium.launch(headless=True)

    try:
        pages: list[PageInfo] = []
        navigation_graph: dict[str, list[str]] = {}
        visited: set[str] = set()

        # BFS queue: (url, depth)
        queue: deque[tuple[str, int]] = deque()
        queue.append((url, 0))
        visited.add(url)

        context = await browser.new_context()
        page = await context.new_page()

        while queue:
            current_url, depth = queue.popleft()

            try:
                page_info = await _visit_page(page, current_url)
            except Exception:
                logger.warning("Failed to load page: %s", current_url, exc_info=True)
                # Record a minimal PageInfo for the failed page
                pages.append(
                    PageInfo(
                        url=current_url,
                        title="",
                        dom_snapshot="",
                        links=[],
                        forms=[],
                        status_code=0,
                    )
                )
                navigation_graph[current_url] = []
                continue

            pages.append(page_info)

            # Filter links to same domain
            same_domain_links = [
                link for link in page_info.links if _same_domain(link, url)
            ]
            navigation_graph[current_url] = same_domain_links

            # Enqueue undiscovered same-domain links if within depth
            if depth < max_depth:
                for link in same_domain_links:
                    if link not in visited:
                        visited.add(link)
                        queue.append((link, depth + 1))

        await context.close()
    finally:
        if own_browser:
            await browser.close()
            await pw.stop()

    return SiteMap(pages=pages, navigation_graph=navigation_graph)
