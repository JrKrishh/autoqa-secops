"""Unit tests for the user journey generator."""

from __future__ import annotations

import uuid

import pytest

from autoqa_secops.agents.ui.journey_generator import (
    _classify_page,
    _identify_functional_areas,
    _priority_for_area,
    generate_journeys,
)
from autoqa_secops.models.core import PageInfo, SiteMap, UserJourney


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _page(url: str, title: str = "", forms: list[dict] | None = None) -> PageInfo:
    return PageInfo(
        url=url,
        title=title,
        dom_snapshot="<html></html>",
        links=[],
        forms=forms or [],
        status_code=200,
    )


def _site_map(pages: list[PageInfo]) -> SiteMap:
    nav = {p.url: p.links for p in pages}
    return SiteMap(pages=pages, navigation_graph=nav)


# ---------------------------------------------------------------------------
# _classify_page
# ---------------------------------------------------------------------------

class TestClassifyPage:
    def test_login_page(self):
        assert _classify_page(_page("https://app.test/login")) == "auth"

    def test_signup_page(self):
        assert _classify_page(_page("https://app.test/signup")) == "auth"

    def test_register_page(self):
        assert _classify_page(_page("https://app.test/register")) == "auth"

    def test_checkout_page(self):
        assert _classify_page(_page("https://app.test/checkout")) == "transaction"

    def test_cart_page(self):
        assert _classify_page(_page("https://app.test/cart")) == "transaction"

    def test_contact_form_page(self):
        assert _classify_page(_page("https://app.test/contact")) == "data_input"

    def test_settings_page(self):
        assert _classify_page(_page("https://app.test/settings")) == "settings"

    def test_profile_page(self):
        assert _classify_page(_page("https://app.test/profile")) == "settings"

    def test_home_page(self):
        assert _classify_page(_page("https://app.test/home")) == "navigation"

    def test_page_with_form_defaults_to_data_input(self):
        page = _page("https://app.test/unknown", forms=[{"action": "/submit", "method": "post"}])
        assert _classify_page(page) == "data_input"

    def test_generic_page_defaults_to_navigation(self):
        assert _classify_page(_page("https://app.test/random-stuff")) == "navigation"

    def test_title_keyword_match(self):
        page = _page("https://app.test/page1", title="User Login Portal")
        assert _classify_page(page) == "auth"


# ---------------------------------------------------------------------------
# _identify_functional_areas
# ---------------------------------------------------------------------------

class TestIdentifyFunctionalAreas:
    def test_groups_pages_by_area(self):
        pages = [
            _page("https://app.test/login"),
            _page("https://app.test/signup"),
            _page("https://app.test/checkout"),
            _page("https://app.test/home"),
        ]
        areas = _identify_functional_areas(_site_map(pages))
        assert "auth" in areas
        assert len(areas["auth"]) == 2
        assert "transaction" in areas
        assert "navigation" in areas

    def test_empty_site_map(self):
        areas = _identify_functional_areas(_site_map([]))
        assert areas == {}


# ---------------------------------------------------------------------------
# _priority_for_area
# ---------------------------------------------------------------------------

class TestPriorityForArea:
    def test_auth_highest(self):
        assert _priority_for_area("auth") > _priority_for_area("navigation")

    def test_transaction_higher_than_navigation(self):
        assert _priority_for_area("transaction") > _priority_for_area("navigation")

    def test_data_input_higher_than_navigation(self):
        assert _priority_for_area("data_input") > _priority_for_area("navigation")

    def test_unknown_area_gets_default(self):
        assert _priority_for_area("unknown_area") == 30


# ---------------------------------------------------------------------------
# generate_journeys
# ---------------------------------------------------------------------------

class TestGenerateJourneys:
    def test_empty_site_map_returns_empty(self):
        sm = _site_map([])
        assert generate_journeys(sm) == []

    def test_one_journey_per_functional_area(self):
        pages = [
            _page("https://app.test/login"),
            _page("https://app.test/checkout"),
            _page("https://app.test/home"),
            _page("https://app.test/settings"),
        ]
        journeys = generate_journeys(_site_map(pages))
        areas_covered = {j.functional_area for j in journeys}
        assert "auth" in areas_covered
        assert "transaction" in areas_covered
        assert "navigation" in areas_covered
        assert "settings" in areas_covered
        assert len(journeys) >= len(areas_covered)

    def test_journeys_sorted_by_priority(self):
        pages = [
            _page("https://app.test/home"),
            _page("https://app.test/login"),
            _page("https://app.test/checkout"),
            _page("https://app.test/contact"),
        ]
        journeys = generate_journeys(_site_map(pages))
        priorities = [_priority_for_area(j.functional_area) for j in journeys]
        assert priorities == sorted(priorities, reverse=True)

    def test_auth_journey_first(self):
        pages = [
            _page("https://app.test/home"),
            _page("https://app.test/login"),
        ]
        journeys = generate_journeys(_site_map(pages))
        assert journeys[0].functional_area == "auth"

    def test_journey_ids_are_unique(self):
        pages = [
            _page("https://app.test/login"),
            _page("https://app.test/checkout"),
            _page("https://app.test/home"),
        ]
        journeys = generate_journeys(_site_map(pages))
        ids = [j.journey_id for j in journeys]
        assert len(ids) == len(set(ids))

    def test_journey_ids_are_valid_uuids(self):
        pages = [_page("https://app.test/login")]
        journeys = generate_journeys(_site_map(pages))
        for j in journeys:
            uuid.UUID(j.journey_id)  # raises if invalid

    def test_each_journey_has_steps(self):
        pages = [
            _page("https://app.test/login"),
            _page("https://app.test/checkout"),
            _page("https://app.test/home"),
        ]
        journeys = generate_journeys(_site_map(pages))
        for j in journeys:
            assert len(j.steps) > 0

    def test_step_structure(self):
        pages = [_page("https://app.test/login")]
        journeys = generate_journeys(_site_map(pages))
        for j in journeys:
            for step in j.steps:
                assert "action" in step
                assert "selector" in step
                assert "value" in step
                assert "description" in step

    def test_auth_journey_has_fill_and_click_steps(self):
        pages = [_page("https://app.test/login")]
        journeys = generate_journeys(_site_map(pages))
        auth_journeys = [j for j in journeys if j.functional_area == "auth"]
        assert len(auth_journeys) == 1
        actions = [s["action"] for s in auth_journeys[0].steps]
        assert "fill" in actions
        assert "click" in actions

    def test_data_input_journey_with_forms(self):
        pages = [
            _page("https://app.test/contact", forms=[{"action": "/submit", "method": "post"}]),
        ]
        journeys = generate_journeys(_site_map(pages))
        di_journeys = [j for j in journeys if j.functional_area == "data_input"]
        assert len(di_journeys) == 1
        actions = [s["action"] for s in di_journeys[0].steps]
        assert "fill" in actions
        assert "click" in actions

    def test_single_page_site_map(self):
        pages = [_page("https://app.test/")]
        journeys = generate_journeys(_site_map(pages))
        assert len(journeys) >= 1

    def test_multiple_pages_same_area(self):
        pages = [
            _page("https://app.test/login"),
            _page("https://app.test/signup"),
            _page("https://app.test/forgot-password"),
        ]
        journeys = generate_journeys(_site_map(pages))
        auth_journeys = [j for j in journeys if j.functional_area == "auth"]
        assert len(auth_journeys) == 1
        # All auth pages should be referenced in the journey steps
        step_values = [s.get("value", "") for s in auth_journeys[0].steps]
        step_descs = " ".join(s.get("description", "") for s in auth_journeys[0].steps)
        for page in pages:
            assert page.url in step_values or page.url in step_descs


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

# Feature: autoqa-secops-agent
# Property 7: User journey coverage and minimum count
#
# Validates: Requirements 3.2, 3.4

from hypothesis import given, settings
from hypothesis import strategies as st
from unittest.mock import patch

# Functional area names that map to distinct URL path segments the generator
# can classify.  Each name is paired with a URL keyword that _classify_page
# will recognise so that the generated SiteMap produces exactly N distinct
# functional areas.
_AREA_URL_KEYWORDS: dict[str, str] = {
    "auth": "login",
    "transaction": "checkout",
    "data_input": "contact",
    "settings": "settings",
    "navigation": "home",
}

_ALL_AREA_NAMES = list(_AREA_URL_KEYWORDS.keys())


def _make_page_for_area(area: str, index: int) -> PageInfo:
    """Return a PageInfo whose URL will be classified into *area*."""
    keyword = _AREA_URL_KEYWORDS[area]
    url = f"https://app.test/{keyword}-{index}"
    forms: list[dict] = []
    if area in ("data_input", "transaction"):
        forms = [{"action": f"/{keyword}/submit", "method": "post"}]
    return PageInfo(
        url=url,
        title=f"{area.title()} page {index}",
        dom_snapshot="<html></html>",
        links=[],
        forms=forms,
        status_code=200,
    )


@given(
    areas=st.lists(
        st.sampled_from(_ALL_AREA_NAMES),
        min_size=1,
        max_size=5,
        unique=True,
    )
)
@settings(max_examples=100)
def test_property7_journey_coverage_and_minimum_count(areas: list[str]) -> None:
    """Property 7: User journey coverage and minimum count.

    **Validates: Requirements 3.2, 3.4**

    For any SiteMap with N distinct functional areas, generate_journeys must:
    - Return at least N journeys (one per functional area).
    - Cover every functional area present in the SiteMap.
    """
    n = len(areas)

    # Build one page per functional area so the site map has exactly N areas.
    pages = [_make_page_for_area(area, idx) for idx, area in enumerate(areas)]
    nav_graph = {p.url: p.links for p in pages}
    site_map = SiteMap(pages=pages, navigation_graph=nav_graph)

    # LLM is unavailable in tests; ensure the generator uses template fallback.
    with patch(
        "autoqa_secops.agents.ui.journey_generator._try_llm_generation",
        return_value=None,
    ):
        journeys = generate_journeys(site_map)

    # At least one journey per functional area.
    assert len(journeys) >= n, (
        f"Expected at least {n} journeys for areas {areas}, got {len(journeys)}"
    )

    # Every functional area must be represented in the returned journeys.
    covered_areas = {j.functional_area for j in journeys}
    for area in areas:
        assert area in covered_areas, (
            f"Functional area '{area}' not covered in journeys. "
            f"Covered: {covered_areas}"
        )


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

# Feature: autoqa-secops-agent
# Property 8: User journey prioritization
#
# Validates: Requirements 3.3

_HIGH_PRIORITY_AREAS = ["auth", "data_input", "transaction"]
_LOW_PRIORITY_AREAS = ["navigation", "settings"]

_HIGH_AREA_URL_KEYWORDS: dict[str, str] = {
    "auth": "login",
    "data_input": "contact",
    "transaction": "checkout",
}

_LOW_AREA_URL_KEYWORDS: dict[str, str] = {
    "navigation": "home",
    "settings": "settings",
}


def _make_page_for_area_p8(area: str, index: int) -> PageInfo:
    """Return a PageInfo whose URL will be classified into *area*."""
    keywords = {**_HIGH_AREA_URL_KEYWORDS, **_LOW_AREA_URL_KEYWORDS}
    keyword = keywords[area]
    url = f"https://app.test/{keyword}-p8-{index}"
    forms: list[dict] = []
    if area in ("data_input", "transaction"):
        forms = [{"action": f"/{keyword}/submit", "method": "post"}]
    return PageInfo(
        url=url,
        title=f"{area.title()} page {index}",
        dom_snapshot="<html></html>",
        links=[],
        forms=forms,
        status_code=200,
    )


@given(
    high_areas=st.lists(
        st.sampled_from(_HIGH_PRIORITY_AREAS),
        min_size=1,
        max_size=3,
        unique=True,
    ),
    low_areas=st.lists(
        st.sampled_from(_LOW_PRIORITY_AREAS),
        min_size=1,
        max_size=2,
        unique=True,
    ),
)
@settings(max_examples=100)
def test_property8_journey_prioritization(
    high_areas: list[str], low_areas: list[str]
) -> None:
    """Property 8: User journey prioritization.

    **Validates: Requirements 3.3**

    For any SiteMap containing both high-priority areas (auth, data_input,
    transaction) and low-priority areas (navigation, settings), every journey
    exercising a high-priority area must have a priority score >= every journey
    exercising a low-priority area.
    """
    all_areas = high_areas + low_areas
    pages = [
        _make_page_for_area_p8(area, idx) for idx, area in enumerate(all_areas)
    ]
    nav_graph = {p.url: p.links for p in pages}
    site_map = SiteMap(pages=pages, navigation_graph=nav_graph)

    with patch(
        "autoqa_secops.agents.ui.journey_generator._try_llm_generation",
        return_value=None,
    ):
        journeys = generate_journeys(site_map)

    high_journeys = [j for j in journeys if j.functional_area in high_areas]
    low_journeys = [j for j in journeys if j.functional_area in low_areas]

    # Both groups must be present in the output.
    assert high_journeys, (
        f"No high-priority journeys found for areas {high_areas}. "
        f"Got: {[j.functional_area for j in journeys]}"
    )
    assert low_journeys, (
        f"No low-priority journeys found for areas {low_areas}. "
        f"Got: {[j.functional_area for j in journeys]}"
    )

    # Every high-priority journey must outrank every low-priority journey.
    for hi in high_journeys:
        for lo in low_journeys:
            hi_score = _priority_for_area(hi.functional_area)
            lo_score = _priority_for_area(lo.functional_area)
            assert hi_score >= lo_score, (
                f"High-priority journey '{hi.functional_area}' (score={hi_score}) "
                f"should be >= low-priority journey '{lo.functional_area}' "
                f"(score={lo_score})"
            )
