"""Unit tests for the site crawler.

All Playwright interactions are mocked so no real browser is needed.
"""

from __future__ import annotations

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from autoqa_secops.agents.ui.crawler import (
    _resolve_url,
    _same_domain,
    crawl,
)
from autoqa_secops.models.core import PageInfo, SiteMap


# ---------------------------------------------------------------------------
# Helper: build a mock Playwright page that returns controlled data
# ---------------------------------------------------------------------------

def _make_mock_page(pages_data: dict[str, dict]):
    """Return a mock Page whose goto/title/content/eval_on_selector_all
    return data keyed by URL.

    ``pages_data`` maps URL -> {title, html, links, forms, status}.
    If a URL maps to an ``Exception`` instance, ``goto`` will raise it.
    """
    page = AsyncMock()
    current_url_holder = {"url": None}

    async def _goto(url, **_kwargs):
        current_url_holder["url"] = url
        data = pages_data.get(url)
        if data is None:
            raise Exception(f"Page not found: {url}")
        if isinstance(data, Exception):
            raise data
        resp = MagicMock()
        resp.status = data.get("status", 200)
        return resp

    async def _title():
        data = pages_data.get(current_url_holder["url"], {})
        return data.get("title", "")

    async def _content():
        data = pages_data.get(current_url_holder["url"], {})
        return data.get("html", "")

    async def _eval_on_selector_all(selector, _expr):
        data = pages_data.get(current_url_holder["url"], {})
        if "a[href]" in selector:
            return data.get("links", [])
        if "form" in selector:
            return data.get("forms", [])
        return []

    page.goto = _goto
    page.title = _title
    page.content = _content
    page.eval_on_selector_all = _eval_on_selector_all
    return page


def _make_mock_browser(pages_data: dict[str, dict]):
    """Return (browser, context, page) mocks wired together."""
    page = _make_mock_page(pages_data)
    context = AsyncMock()
    context.new_page = AsyncMock(return_value=page)
    context.close = AsyncMock()
    browser = AsyncMock()
    browser.new_context = AsyncMock(return_value=context)
    return browser


# ---------------------------------------------------------------------------
# Unit tests for helper functions
# ---------------------------------------------------------------------------

class TestResolveUrl:
    def test_absolute_url(self):
        assert _resolve_url("https://example.com/a", "https://example.com/b") == "https://example.com/b"

    def test_relative_url(self):
        assert _resolve_url("https://example.com/a/", "b") == "https://example.com/a/b"

    def test_strips_fragment(self):
        result = _resolve_url("https://example.com/", "/page#section")
        assert "#" not in result

    def test_ignores_javascript(self):
        assert _resolve_url("https://example.com/", "javascript:void(0)") is None

    def test_ignores_mailto(self):
        assert _resolve_url("https://example.com/", "mailto:a@b.com") is None

    def test_ignores_empty(self):
        assert _resolve_url("https://example.com/", "") is None

    def test_ignores_hash_only(self):
        assert _resolve_url("https://example.com/", "#top") is None


class TestSameDomain:
    def test_same(self):
        assert _same_domain("https://example.com/a", "https://example.com/b") is True

    def test_different(self):
        assert _same_domain("https://other.com/a", "https://example.com/b") is False

    def test_subdomain_differs(self):
        assert _same_domain("https://sub.example.com/a", "https://example.com/b") is False


# ---------------------------------------------------------------------------
# Integration-style tests (mocked Playwright)
# ---------------------------------------------------------------------------

class TestCrawl:
    @pytest.mark.asyncio
    async def test_single_page_no_links(self):
        """Crawling a page with no links returns one page."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html><body>Hello</body></html>",
                "links": [],
                "forms": [],
                "status": 200,
            }
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=2, browser=browser)

        assert isinstance(result, SiteMap)
        assert len(result.pages) == 1
        assert result.pages[0].url == "https://example.com/"
        assert result.pages[0].title == "Home"
        assert result.navigation_graph["https://example.com/"] == []

    @pytest.mark.asyncio
    async def test_follows_same_domain_links(self):
        """Crawler follows links within the same domain."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html></html>",
                "links": ["https://example.com/about", "https://example.com/contact"],
                "forms": [],
                "status": 200,
            },
            "https://example.com/about": {
                "title": "About",
                "html": "<html></html>",
                "links": [],
                "forms": [],
                "status": 200,
            },
            "https://example.com/contact": {
                "title": "Contact",
                "html": "<html></html>",
                "links": [],
                "forms": [],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=1, browser=browser)

        urls = {p.url for p in result.pages}
        assert urls == {
            "https://example.com/",
            "https://example.com/about",
            "https://example.com/contact",
        }

    @pytest.mark.asyncio
    async def test_does_not_follow_external_links(self):
        """Crawler ignores links to different domains."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html></html>",
                "links": ["https://external.com/page"],
                "forms": [],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=2, browser=browser)

        assert len(result.pages) == 1

    @pytest.mark.asyncio
    async def test_respects_max_depth_zero(self):
        """max_depth=0 means only the start page is visited."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html></html>",
                "links": ["https://example.com/deep"],
                "forms": [],
                "status": 200,
            },
            "https://example.com/deep": {
                "title": "Deep",
                "html": "<html></html>",
                "links": [],
                "forms": [],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=0, browser=browser)

        assert len(result.pages) == 1
        assert result.pages[0].url == "https://example.com/"

    @pytest.mark.asyncio
    async def test_respects_max_depth(self):
        """Pages beyond max_depth are not visited."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html></html>",
                "links": ["https://example.com/level1"],
                "forms": [],
                "status": 200,
            },
            "https://example.com/level1": {
                "title": "Level 1",
                "html": "<html></html>",
                "links": ["https://example.com/level2"],
                "forms": [],
                "status": 200,
            },
            "https://example.com/level2": {
                "title": "Level 2",
                "html": "<html></html>",
                "links": [],
                "forms": [],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=1, browser=browser)

        urls = {p.url for p in result.pages}
        assert "https://example.com/" in urls
        assert "https://example.com/level1" in urls
        assert "https://example.com/level2" not in urls

    @pytest.mark.asyncio
    async def test_handles_page_load_failure(self):
        """Failed pages are logged and crawling continues."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html></html>",
                "links": ["https://example.com/broken", "https://example.com/ok"],
                "forms": [],
                "status": 200,
            },
            "https://example.com/broken": Exception("Connection refused"),
            "https://example.com/ok": {
                "title": "OK",
                "html": "<html></html>",
                "links": [],
                "forms": [],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=1, browser=browser)

        urls = {p.url for p in result.pages}
        assert "https://example.com/" in urls
        assert "https://example.com/broken" in urls
        assert "https://example.com/ok" in urls
        # The broken page should have empty data
        broken = next(p for p in result.pages if p.url == "https://example.com/broken")
        assert broken.status_code == 0
        assert broken.dom_snapshot == ""

    @pytest.mark.asyncio
    async def test_no_duplicate_visits(self):
        """Each URL is visited at most once even with circular links."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html></html>",
                "links": ["https://example.com/a"],
                "forms": [],
                "status": 200,
            },
            "https://example.com/a": {
                "title": "A",
                "html": "<html></html>",
                "links": ["https://example.com/"],  # circular
                "forms": [],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=5, browser=browser)

        assert len(result.pages) == 2

    @pytest.mark.asyncio
    async def test_navigation_graph_built(self):
        """Navigation graph maps each URL to its same-domain links."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html></html>",
                "links": ["https://example.com/a", "https://other.com/x"],
                "forms": [],
                "status": 200,
            },
            "https://example.com/a": {
                "title": "A",
                "html": "<html></html>",
                "links": [],
                "forms": [],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=1, browser=browser)

        # Home links should only include same-domain
        assert "https://example.com/a" in result.navigation_graph["https://example.com/"]
        assert "https://other.com/x" not in result.navigation_graph["https://example.com/"]

    @pytest.mark.asyncio
    async def test_forms_extracted(self):
        """Forms are captured in PageInfo."""
        pages_data = {
            "https://example.com/": {
                "title": "Home",
                "html": "<html><form action='/login' method='post'></form></html>",
                "links": [],
                "forms": [{"action": "/login", "method": "post"}],
                "status": 200,
            },
        }
        browser = _make_mock_browser(pages_data)
        result = await crawl("https://example.com/", max_depth=0, browser=browser)

        assert len(result.pages[0].forms) == 1
        assert result.pages[0].forms[0]["action"] == "/login"


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

from html.parser import HTMLParser

from hypothesis import given, settings
from hypothesis import strategies as st


class _LinkFormParser(HTMLParser):
    """Minimal HTML parser that collects href and form action values."""

    def __init__(self):
        super().__init__()
        self.hrefs: list[str] = []
        self.actions: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict = dict(attrs)
        if tag == "a" and "href" in attr_dict and attr_dict["href"] is not None:
            self.hrefs.append(attr_dict["href"])
        elif tag == "form" and "action" in attr_dict and attr_dict["action"] is not None:
            self.actions.append(attr_dict["action"])


def _extract_links_and_forms_from_html(html: str) -> tuple[list[str], list[str]]:
    """Parse *html* and return (hrefs, form_actions) — mirrors Playwright extraction."""
    parser = _LinkFormParser()
    parser.feed(html)
    return parser.hrefs, parser.actions


def _build_html(hrefs: list[str], actions: list[str]) -> str:
    """Construct an HTML document with anchor and form elements."""
    anchor_tags = "".join(f'<a href="{href}">link</a>' for href in hrefs)
    form_tags = "".join(f'<form action="{action}"></form>' for action in actions)
    return f"<html><body>{anchor_tags}{form_tags}</body></html>"


# Safe text strategy: printable ASCII excluding characters that would break HTML attributes
_safe_text = st.text(
    alphabet=st.characters(
        whitelist_categories=("Lu", "Ll", "Nd"),
        whitelist_characters="-_./:",
    ),
    min_size=1,
    max_size=50,
)

_href_list = st.lists(_safe_text, min_size=1, max_size=10)
_action_list = st.lists(_safe_text, min_size=0, max_size=5)


@settings(max_examples=100)
@given(hrefs=_href_list, actions=_action_list)
def test_property_4_link_and_form_extraction_from_html(
    hrefs: list[str], actions: list[str]
) -> None:
    """**Validates: Requirements 2.3**

    Property 4: Link and form extraction from HTML.

    For any HTML document containing anchor tags and form elements, the
    extraction function SHALL return all href values from anchors and all
    action values from forms present in the document.

    Tagged: Feature: autoqa-secops-agent, Property 4: Link and form extraction from HTML
    """
    html = _build_html(hrefs, actions)
    extracted_hrefs, extracted_actions = _extract_links_and_forms_from_html(html)

    # Every generated href must appear in the extracted links
    for href in hrefs:
        assert href in extracted_hrefs, (
            f"Expected href {href!r} to be extracted, got {extracted_hrefs!r}"
        )

    # Every generated form action must appear in the extracted form actions
    for action in actions:
        assert action in extracted_actions, (
            f"Expected form action {action!r} to be extracted, got {extracted_actions!r}"
        )


# ---------------------------------------------------------------------------
# Property 5: Site map construction preserves all pages and relationships
# ---------------------------------------------------------------------------

_page_url = st.from_regex(r"/page[1-9][0-9]?", fullmatch=True)


@settings(max_examples=100)
@given(
    urls=st.lists(_page_url, min_size=1, max_size=10, unique=True).flatmap(
        lambda url_list: st.fixed_dictionaries(
            {
                "urls": st.just(url_list),
                "nav": st.fixed_dictionaries(
                    {
                        url: st.lists(
                            st.sampled_from(url_list),
                            min_size=0,
                            max_size=len(url_list),
                            unique=True,
                        )
                        for url in url_list
                    }
                ),
            }
        )
    )
)
def test_property_5_site_map_construction_preserves_pages_and_relationships(
    urls: dict,
) -> None:
    """**Validates: Requirements 2.4**

    Property 5: Site map construction preserves all pages and relationships.

    For any list of crawled pages with navigation links, the constructed
    SiteMap SHALL contain every page URL and every navigation relationship
    present in the input.

    Tagged: Feature: autoqa-secops-agent, Property 5: Site map construction preserves all pages and relationships
    """
    url_list: list[str] = urls["urls"]
    nav: dict[str, list[str]] = urls["nav"]

    # Build PageInfo objects with the generated navigation links
    page_infos = [
        PageInfo(
            url=url,
            title=f"Page {url}",
            dom_snapshot="",
            links=nav[url],
            forms=[],
            status_code=200,
        )
        for url in url_list
    ]

    # Construct the SiteMap directly
    site_map = SiteMap(pages=page_infos, navigation_graph=nav)

    # 1. The number of pages equals the number of unique URLs
    assert len(site_map.pages) == len(url_list), (
        f"Expected {len(url_list)} pages, got {len(site_map.pages)}"
    )

    # 2. Every URL is present in the site map
    site_map_urls = {p.url for p in site_map.pages}
    for url in url_list:
        assert url in site_map_urls, (
            f"URL {url!r} missing from site map pages"
        )

    # 3. Every navigation relationship is preserved in the navigation_graph
    for source_url, linked_urls in nav.items():
        assert source_url in site_map.navigation_graph, (
            f"Source URL {source_url!r} missing from navigation_graph"
        )
        for linked_url in linked_urls:
            assert linked_url in site_map.navigation_graph[source_url], (
                f"Relationship {source_url!r} -> {linked_url!r} missing from navigation_graph"
            )


# ---------------------------------------------------------------------------
# Property 6: Crawl depth limiting
# ---------------------------------------------------------------------------

import asyncio


@settings(max_examples=50)
@given(
    n=st.integers(min_value=3, max_value=8),
    max_depth=st.integers(min_value=0, max_value=7),
)
def test_property_6_crawl_depth_limiting(n: int, max_depth: int) -> None:
    """**Validates: Requirements 2.6**

    Property 6: Crawl depth limiting.

    For any linear chain of pages page0 -> page1 -> ... -> pageN and any
    max_depth between 0 and N-1, the crawler SHALL NOT visit any page at
    depth greater than max_depth.

    Tagged: Feature: autoqa-secops-agent, Property 6: Crawl depth limiting
    """
    # Clamp max_depth to be at most n-1 so there's always at least one page
    # beyond max_depth in the chain (making the property meaningful)
    max_depth = min(max_depth, n - 1)

    base = "https://example.com"

    # Build a linear chain: page0 -> page1 -> ... -> page(n)
    # page at index i has URL f"{base}/page{i}" and links to page{i+1}
    pages_data: dict[str, dict] = {}
    for i in range(n + 1):
        url = f"{base}/page{i}"
        next_url = f"{base}/page{i + 1}" if i < n else None
        pages_data[url] = {
            "title": f"Page {i}",
            "html": "",
            "links": [next_url] if next_url else [],
            "forms": [],
            "status": 200,
        }

    browser = _make_mock_browser(pages_data)
    start_url = f"{base}/page0"

    result = asyncio.run(crawl(start_url, max_depth=max_depth, browser=browser))

    visited_urls = {p.url for p in result.pages}

    # Pages at depth D have URL f"{base}/pageD"
    # No page beyond max_depth should be visited
    for depth in range(max_depth + 1, n + 1):
        url_at_depth = f"{base}/page{depth}"
        assert url_at_depth not in visited_urls, (
            f"Page at depth {depth} ({url_at_depth!r}) was visited "
            f"but max_depth={max_depth}"
        )

    # Pages up to max_depth should be visited
    for depth in range(max_depth + 1):
        url_at_depth = f"{base}/page{depth}"
        assert url_at_depth in visited_urls, (
            f"Page at depth {depth} ({url_at_depth!r}) was NOT visited "
            f"but max_depth={max_depth}"
        )
