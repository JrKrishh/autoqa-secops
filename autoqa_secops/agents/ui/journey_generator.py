"""User journey generation from site maps.

Identifies functional areas from a SiteMap and generates UserJourney
sequences that cover authentication, data input, and transactional flows.
Uses template-based generation with an LLM placeholder for future enhancement.
"""

from __future__ import annotations

import logging
import uuid
from urllib.parse import urlparse

from autoqa_secops.models.core import PageInfo, SiteMap, UserJourney

logger = logging.getLogger(__name__)

# Keywords used to classify pages into functional areas.
_AREA_KEYWORDS: dict[str, list[str]] = {
    "auth": ["login", "signin", "sign-in", "signup", "sign-up", "register", "logout", "password", "forgot", "reset-password", "auth"],
    "data_input": ["form", "submit", "create", "new", "add", "edit", "update", "upload", "contact", "feedback", "survey"],
    "transaction": ["checkout", "cart", "payment", "order", "purchase", "billing", "subscribe", "invoice"],
    "navigation": ["home", "index", "about", "faq", "help", "search", "browse", "catalog", "products", "dashboard"],
    "settings": ["settings", "profile", "account", "preferences", "config"],
}

# Priority scores – higher means more important for testing.
_AREA_PRIORITY: dict[str, int] = {
    "auth": 100,
    "transaction": 90,
    "data_input": 80,
    "settings": 50,
    "navigation": 30,
}



def _classify_page(page: PageInfo) -> str:
    """Return the functional area for a page based on URL and title keywords."""
    path = urlparse(page.url).path.lower()
    title_lower = page.title.lower() if page.title else ""
    combined = f"{path} {title_lower}"

    for area, keywords in _AREA_KEYWORDS.items():
        for kw in keywords:
            if kw in combined:
                return area

    # Pages with forms default to data_input
    if page.forms:
        return "data_input"

    return "navigation"


def _identify_functional_areas(site_map: SiteMap) -> dict[str, list[PageInfo]]:
    """Group pages by functional area."""
    areas: dict[str, list[PageInfo]] = {}
    for page in site_map.pages:
        area = _classify_page(page)
        areas.setdefault(area, []).append(page)
    return areas


def _priority_for_area(area: str) -> int:
    """Return the priority score for a functional area."""
    return _AREA_PRIORITY.get(area, 30)


# ---------------------------------------------------------------------------
# Template-based journey builders per functional area
# ---------------------------------------------------------------------------

def _build_auth_journey(pages: list[PageInfo]) -> UserJourney:
    """Build an authentication journey from auth-related pages."""
    steps: list[dict] = []
    for page in pages:
        path_lower = urlparse(page.url).path.lower()
        if any(kw in path_lower for kw in ("login", "signin", "sign-in")):
            steps.extend([
                {"action": "navigate", "selector": "", "value": page.url, "description": f"Navigate to login page: {page.url}"},
                {"action": "fill", "selector": "input[name='username'], input[name='email'], input[type='email']", "value": "testuser@example.com", "description": "Enter username/email"},
                {"action": "fill", "selector": "input[name='password'], input[type='password']", "value": "TestPassword123!", "description": "Enter password"},
                {"action": "click", "selector": "button[type='submit'], input[type='submit']", "value": "", "description": "Submit login form"},
            ])
        elif any(kw in path_lower for kw in ("signup", "sign-up", "register")):
            steps.extend([
                {"action": "navigate", "selector": "", "value": page.url, "description": f"Navigate to registration page: {page.url}"},
                {"action": "fill", "selector": "input[name='email'], input[type='email']", "value": "newuser@example.com", "description": "Enter email"},
                {"action": "fill", "selector": "input[name='password'], input[type='password']", "value": "NewPassword123!", "description": "Enter password"},
                {"action": "click", "selector": "button[type='submit'], input[type='submit']", "value": "", "description": "Submit registration form"},
            ])
        elif any(kw in path_lower for kw in ("logout",)):
            steps.append(
                {"action": "navigate", "selector": "", "value": page.url, "description": f"Navigate to logout: {page.url}"},
            )
        else:
            steps.append(
                {"action": "navigate", "selector": "", "value": page.url, "description": f"Visit auth page: {page.url}"},
            )

    if not steps:
        steps.append({"action": "navigate", "selector": "", "value": pages[0].url, "description": f"Visit auth page: {pages[0].url}"})

    return UserJourney(
        journey_id=str(uuid.uuid4()),
        name="Authentication flow",
        steps=steps,
        functional_area="auth",
    )


def _build_data_input_journey(pages: list[PageInfo]) -> UserJourney:
    """Build a data-input journey exercising forms."""
    steps: list[dict] = []
    for page in pages:
        steps.append({"action": "navigate", "selector": "", "value": page.url, "description": f"Navigate to form page: {page.url}"})
        for form in page.forms:
            action = form.get("action", "")
            method = form.get("method", "get")
            steps.append({"action": "fill", "selector": "form input, form textarea, form select", "value": "test input", "description": f"Fill form fields (action={action}, method={method})"})
            steps.append({"action": "click", "selector": "button[type='submit'], input[type='submit']", "value": "", "description": "Submit form"})

    if not steps:
        steps.append({"action": "navigate", "selector": "", "value": pages[0].url, "description": f"Visit data input page: {pages[0].url}"})

    return UserJourney(
        journey_id=str(uuid.uuid4()),
        name="Data input flow",
        steps=steps,
        functional_area="data_input",
    )


def _build_transaction_journey(pages: list[PageInfo]) -> UserJourney:
    """Build a transactional journey (e.g. checkout)."""
    steps: list[dict] = []
    for page in pages:
        steps.append({"action": "navigate", "selector": "", "value": page.url, "description": f"Navigate to transaction page: {page.url}"})
        if page.forms:
            steps.append({"action": "fill", "selector": "form input", "value": "transaction data", "description": "Fill transaction form fields"})
            steps.append({"action": "click", "selector": "button[type='submit'], input[type='submit']", "value": "", "description": "Submit transaction"})

    if not steps:
        steps.append({"action": "navigate", "selector": "", "value": pages[0].url, "description": f"Visit transaction page: {pages[0].url}"})

    return UserJourney(
        journey_id=str(uuid.uuid4()),
        name="Transaction flow",
        steps=steps,
        functional_area="transaction",
    )


def _build_generic_journey(area: str, pages: list[PageInfo]) -> UserJourney:
    """Build a generic navigation journey for any functional area."""
    steps: list[dict] = []
    for page in pages:
        steps.append({"action": "navigate", "selector": "", "value": page.url, "description": f"Visit {area} page: {page.url}"})
        if page.forms:
            steps.append({"action": "fill", "selector": "form input", "value": "test", "description": f"Fill form on {page.url}"})
            steps.append({"action": "click", "selector": "button[type='submit']", "value": "", "description": "Submit form"})

    if not steps:
        steps.append({"action": "navigate", "selector": "", "value": pages[0].url, "description": f"Visit {area} page: {pages[0].url}"})

    return UserJourney(
        journey_id=str(uuid.uuid4()),
        name=f"{area.replace('_', ' ').title()} flow",
        steps=steps,
        functional_area=area,
    )


_AREA_BUILDERS: dict[str, callable] = {
    "auth": _build_auth_journey,
    "data_input": _build_data_input_journey,
    "transaction": _build_transaction_journey,
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_journeys(site_map: SiteMap) -> list[UserJourney]:
    """Generate user journeys from a site map.

    Uses template-based generation to produce at least one journey per
    functional area identified in the site map.  Journeys exercising
    authentication, data input, and transactional operations are
    prioritised (sorted first in the returned list).

    Falls back to template-based generation when LLM is unavailable.

    Parameters
    ----------
    site_map:
        The crawled site map containing pages and navigation graph.

    Returns
    -------
    list[UserJourney]
        Generated journeys sorted by priority (highest first).
    """
    if not site_map.pages:
        return []

    # Try LLM-based generation first, fall back to templates.
    journeys = _try_llm_generation(site_map)
    if journeys is None:
        journeys = _template_generation(site_map)

    # Sort by priority – auth / transaction / data_input first.
    journeys.sort(key=lambda j: _priority_for_area(j.functional_area), reverse=True)
    return journeys


def _try_llm_generation(site_map: SiteMap) -> list[UserJourney] | None:
    """Placeholder for LLM-based journey generation.

    Returns ``None`` to signal that the caller should fall back to
    template-based generation.
    """
    # TODO: integrate with LLM service when available
    logger.debug("LLM journey generation not available; falling back to templates.")
    return None


def _template_generation(site_map: SiteMap) -> list[UserJourney]:
    """Generate journeys using template-based heuristics."""
    areas = _identify_functional_areas(site_map)
    journeys: list[UserJourney] = []

    for area, pages in areas.items():
        builder = _AREA_BUILDERS.get(area, lambda p: _build_generic_journey(area, p))
        journey = builder(pages)
        journeys.append(journey)

    return journeys
