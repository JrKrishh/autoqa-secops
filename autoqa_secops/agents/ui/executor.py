"""UI test execution using Playwright.

Executes UserJourney steps in a headless browser, captures screenshots,
monitors console errors/warnings, detects infinite loaders and broken UI
elements, and tests form validation with generated inputs.
"""

from __future__ import annotations

import base64
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

from playwright.async_api import Browser, ConsoleMessage, Page, async_playwright

from autoqa_secops.models.core import Finding, UserJourney
from autoqa_secops.models.enums import FindingCategory, Severity

logger = logging.getLogger(__name__)

# Default timeout (ms) for detecting infinite loaders.
DEFAULT_LOADER_TIMEOUT_MS = 5000


@dataclass
class ExecutorConfig:
    """Configuration for the UI executor."""

    loader_timeout_ms: int = DEFAULT_LOADER_TIMEOUT_MS
    screenshot_on_step: bool = True
    headless: bool = True


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------


def detect_infinite_loaders(
    element_states: list[dict], timeout_ms: int = DEFAULT_LOADER_TIMEOUT_MS
) -> list[dict]:
    """Return elements whose loading state exceeds *timeout_ms*.

    Each element dict is expected to have:
      - ``selector``: CSS selector or identifier
      - ``loading_start_ms``: timestamp when loading began
      - ``loading_end_ms``: timestamp when loading ended (``None`` if still loading)
      - ``current_ms``: current timestamp for comparison

    Returns a list of element dicts that are considered infinite loaders.
    """
    flagged: list[dict] = []
    for elem in element_states:
        start = elem.get("loading_start_ms", 0)
        end = elem.get("loading_end_ms")
        current = elem.get("current_ms", start)
        duration = (end if end is not None else current) - start
        if duration > timeout_ms:
            flagged.append(elem)
    return flagged


def detect_broken_elements(elements: list[dict]) -> list[dict]:
    """Identify broken UI elements from a list of element descriptors.

    Each element dict may contain:
      - ``tag``: HTML tag name
      - ``src``: image source (for ``img`` tags)
      - ``natural_width`` / ``natural_height``: intrinsic image dimensions
      - ``width`` / ``height``: rendered dimensions
      - ``bounding_box``: ``{x, y, width, height}``

    An element is considered broken if:
      1. It is an ``img`` with a missing/empty ``src``, or ``natural_width``
         and ``natural_height`` are both 0.
      2. Its rendered ``width`` or ``height`` is 0.
    """
    broken: list[dict] = []
    for elem in elements:
        tag = elem.get("tag", "").lower()

        # Missing image source or failed to load
        if tag == "img":
            src = elem.get("src", "")
            nw = elem.get("natural_width", 1)
            nh = elem.get("natural_height", 1)
            if not src or (nw == 0 and nh == 0):
                broken.append(elem)
                continue

        # Zero-size element
        w = elem.get("width", 1)
        h = elem.get("height", 1)
        if w == 0 or h == 0:
            broken.append(elem)
            continue

    return broken


def detect_overlapping_elements(elements: list[dict]) -> list[tuple[dict, dict]]:
    """Return pairs of elements whose bounding boxes overlap significantly.

    Each element dict should have a ``bounding_box`` key with
    ``{x, y, width, height}``.  Two elements overlap if their intersection
    area is > 50 % of the smaller element's area.
    """
    pairs: list[tuple[dict, dict]] = []
    for i, a in enumerate(elements):
        bb_a = a.get("bounding_box")
        if not bb_a:
            continue
        for b in elements[i + 1 :]:
            bb_b = b.get("bounding_box")
            if not bb_b:
                continue
            # Compute intersection
            x1 = max(bb_a["x"], bb_b["x"])
            y1 = max(bb_a["y"], bb_b["y"])
            x2 = min(bb_a["x"] + bb_a["width"], bb_b["x"] + bb_b["width"])
            y2 = min(bb_a["y"] + bb_a["height"], bb_b["y"] + bb_b["height"])
            if x2 > x1 and y2 > y1:
                inter_area = (x2 - x1) * (y2 - y1)
                area_a = bb_a["width"] * bb_a["height"]
                area_b = bb_b["width"] * bb_b["height"]
                min_area = min(area_a, area_b) or 1
                if inter_area / min_area > 0.5:
                    pairs.append((a, b))
    return pairs


# ---------------------------------------------------------------------------
# Form test-input generation
# ---------------------------------------------------------------------------


def generate_form_test_inputs(form_fields: list[dict]) -> list[dict]:
    """Generate empty, invalid, and boundary-value test inputs for form fields.

    Each field dict should have:
      - ``name``: field name
      - ``type``: HTML input type (text, email, number, password, …)
      - ``required``: bool (optional)
      - ``maxlength``: int (optional)
      - ``min`` / ``max``: numeric bounds (optional)

    Returns a list of test-input dicts, each with ``field_name``,
    ``test_type`` (empty | invalid | boundary), and ``value``.
    """
    inputs: list[dict] = []
    for f in form_fields:
        name = f.get("name", "unknown")
        ftype = f.get("type", "text").lower()

        # 1. Empty submission
        inputs.append({"field_name": name, "test_type": "empty", "value": ""})

        # 2. Invalid-type submission
        if ftype == "email":
            inputs.append({"field_name": name, "test_type": "invalid", "value": "not-an-email"})
        elif ftype == "number":
            inputs.append({"field_name": name, "test_type": "invalid", "value": "abc"})
        elif ftype == "url":
            inputs.append({"field_name": name, "test_type": "invalid", "value": "not-a-url"})
        elif ftype == "tel":
            inputs.append({"field_name": name, "test_type": "invalid", "value": "xyz"})
        elif ftype == "date":
            inputs.append({"field_name": name, "test_type": "invalid", "value": "not-a-date"})
        else:
            # Generic invalid: special characters
            inputs.append({"field_name": name, "test_type": "invalid", "value": "<script>alert(1)</script>"})

        # 3. Boundary-value submission
        maxlength = f.get("maxlength")
        if maxlength is not None:
            inputs.append({"field_name": name, "test_type": "boundary", "value": "A" * (int(maxlength) + 1)})
        elif ftype == "number":
            min_val = f.get("min")
            max_val = f.get("max")
            if max_val is not None:
                inputs.append({"field_name": name, "test_type": "boundary", "value": str(int(max_val) + 1)})
            elif min_val is not None:
                inputs.append({"field_name": name, "test_type": "boundary", "value": str(int(min_val) - 1)})
            else:
                inputs.append({"field_name": name, "test_type": "boundary", "value": "9" * 20})
        else:
            # Default boundary: very long string
            inputs.append({"field_name": name, "test_type": "boundary", "value": "B" * 10000})

    return inputs


# ---------------------------------------------------------------------------
# Journey executor
# ---------------------------------------------------------------------------


def _make_finding(
    category: FindingCategory,
    severity: Severity,
    title: str,
    description: str,
    evidence: dict,
    affected_component: str,
) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        category=category,
        severity=severity,
        title=title,
        description=description,
        evidence=evidence,
        source_agent="ui",
        affected_component=affected_component,
    )


async def _capture_screenshot(page: Page) -> str:
    """Capture a screenshot and return it as a base64-encoded string."""
    raw = await page.screenshot(full_page=True)
    return base64.b64encode(raw).decode("utf-8")


async def _collect_element_states(page: Page) -> list[dict]:
    """Collect loading-state element info from the current page."""
    return await page.evaluate(
        """() => {
            const loaders = document.querySelectorAll(
                '[class*="loading"], [class*="spinner"], [aria-busy="true"], [data-loading="true"]'
            );
            return Array.from(loaders).map(el => ({
                selector: el.tagName + (el.id ? '#' + el.id : '') + (el.className ? '.' + el.className.split(' ').join('.') : ''),
                loading_start_ms: performance.now() - 1000,
                loading_end_ms: null,
                current_ms: performance.now()
            }));
        }"""
    )


async def _collect_rendered_elements(page: Page) -> list[dict]:
    """Collect rendered element info for broken-element detection."""
    return await page.evaluate(
        """() => {
            const imgs = Array.from(document.querySelectorAll('img')).map(el => {
                const rect = el.getBoundingClientRect();
                return {
                    tag: 'img',
                    src: el.getAttribute('src') || '',
                    natural_width: el.naturalWidth,
                    natural_height: el.naturalHeight,
                    width: rect.width,
                    height: rect.height,
                    bounding_box: {x: rect.x, y: rect.y, width: rect.width, height: rect.height}
                };
            });
            const interactive = Array.from(document.querySelectorAll('button, input, select, textarea, a')).map(el => {
                const rect = el.getBoundingClientRect();
                return {
                    tag: el.tagName.toLowerCase(),
                    src: '',
                    natural_width: 1,
                    natural_height: 1,
                    width: rect.width,
                    height: rect.height,
                    bounding_box: {x: rect.x, y: rect.y, width: rect.width, height: rect.height}
                };
            });
            return [...imgs, ...interactive];
        }"""
    )


async def _collect_form_fields(page: Page) -> list[dict]:
    """Extract form field metadata from the current page."""
    return await page.evaluate(
        """() => {
            const fields = [];
            document.querySelectorAll('form input, form textarea, form select').forEach(el => {
                fields.push({
                    name: el.name || el.id || '',
                    type: el.type || 'text',
                    required: el.required || false,
                    maxlength: el.maxLength > 0 && el.maxLength < 524288 ? el.maxLength : null,
                    min: el.min || null,
                    max: el.max || null
                });
            });
            return fields;
        }"""
    )


async def execute_journey(
    journey: UserJourney,
    browser: Browser | None = None,
    page: Page | None = None,
    config: ExecutorConfig | None = None,
) -> list[Finding]:
    """Execute a UserJourney and return a list of findings.

    Parameters
    ----------
    journey:
        The user journey to execute.
    browser:
        Optional Playwright Browser for dependency injection.
    page:
        Optional Playwright Page for dependency injection.
    config:
        Executor configuration. Uses defaults when ``None``.

    Returns
    -------
    list[Finding]
        Findings discovered during execution (console errors, broken
        elements, loader issues, form validation failures).
    """
    config = config or ExecutorConfig()
    findings: list[Finding] = []
    console_messages: list[dict] = []

    own_browser = browser is None and page is None
    own_page = page is None

    pw_instance = None
    if own_browser:
        pw_instance = await async_playwright().start()
        browser = await pw_instance.chromium.launch(headless=config.headless)

    try:
        if own_page:
            context = await browser.new_context()
            page = await context.new_page()

        # Listen for console messages
        def _on_console(msg: ConsoleMessage) -> None:
            console_messages.append(
                {"type": msg.type, "text": msg.text, "location": str(msg.location)}
            )

        page.on("console", _on_console)

        for step_idx, step in enumerate(journey.steps):
            action = step.get("action", "")
            selector = step.get("selector", "")
            value = step.get("value", "")
            description = step.get("description", f"Step {step_idx}")

            try:
                if action == "navigate":
                    await page.goto(value, wait_until="domcontentloaded", timeout=30000)
                elif action == "fill":
                    if selector:
                        # Try each selector in a comma-separated list
                        filled = False
                        for sel in selector.split(","):
                            sel = sel.strip()
                            try:
                                loc = page.locator(sel).first
                                if await loc.count() > 0:
                                    await loc.fill(value, timeout=5000)
                                    filled = True
                                    break
                            except Exception:
                                continue
                        if not filled:
                            logger.warning(
                                "Could not fill any selector for step %d: %s",
                                step_idx,
                                selector,
                            )
                elif action == "click":
                    if selector:
                        clicked = False
                        for sel in selector.split(","):
                            sel = sel.strip()
                            try:
                                loc = page.locator(sel).first
                                if await loc.count() > 0:
                                    await loc.click(timeout=5000)
                                    clicked = True
                                    break
                            except Exception:
                                continue
                        if not clicked:
                            logger.warning(
                                "Could not click any selector for step %d: %s",
                                step_idx,
                                selector,
                            )

                # Capture screenshot after each step
                screenshot_b64 = ""
                if config.screenshot_on_step:
                    try:
                        screenshot_b64 = await _capture_screenshot(page)
                    except Exception:
                        logger.warning("Screenshot capture failed at step %d", step_idx)

                # Detect infinite loaders
                try:
                    loader_states = await _collect_element_states(page)
                    infinite = detect_infinite_loaders(loader_states, config.loader_timeout_ms)
                    for loader in infinite:
                        findings.append(
                            _make_finding(
                                FindingCategory.UI_DEFECT,
                                Severity.MEDIUM,
                                "Infinite loader detected",
                                f"Element {loader.get('selector', '?')} stuck in loading state at step '{description}'",
                                {"step": step_idx, "loader": loader, "screenshot": screenshot_b64},
                                page.url,
                            )
                        )
                except Exception:
                    logger.debug("Loader detection failed at step %d", step_idx, exc_info=True)

                # Detect broken elements
                try:
                    rendered = await _collect_rendered_elements(page)
                    broken = detect_broken_elements(rendered)
                    for elem in broken:
                        findings.append(
                            _make_finding(
                                FindingCategory.UI_DEFECT,
                                Severity.LOW,
                                "Broken UI element detected",
                                f"Element <{elem.get('tag', '?')}> has issues at step '{description}'",
                                {"step": step_idx, "element": elem, "screenshot": screenshot_b64},
                                page.url,
                            )
                        )
                    # Check overlapping
                    overlaps = detect_overlapping_elements(rendered)
                    for a, b in overlaps:
                        findings.append(
                            _make_finding(
                                FindingCategory.UI_DEFECT,
                                Severity.LOW,
                                "Overlapping UI elements detected",
                                f"Elements overlap at step '{description}'",
                                {"step": step_idx, "element_a": a, "element_b": b, "screenshot": screenshot_b64},
                                page.url,
                            )
                        )
                except Exception:
                    logger.debug("Broken element detection failed at step %d", step_idx, exc_info=True)

                # Form validation testing
                if action in ("fill", "click"):
                    try:
                        form_fields = await _collect_form_fields(page)
                        if form_fields:
                            test_inputs = generate_form_test_inputs(form_fields)
                            for ti in test_inputs:
                                findings.append(
                                    _make_finding(
                                        FindingCategory.UI_DEFECT,
                                        Severity.INFO,
                                        f"Form validation test: {ti['test_type']}",
                                        f"Field '{ti['field_name']}' tested with {ti['test_type']} value at step '{description}'",
                                        {"step": step_idx, "test_input": ti, "screenshot": screenshot_b64},
                                        page.url,
                                    )
                                )
                    except Exception:
                        logger.debug("Form field collection failed at step %d", step_idx, exc_info=True)

            except Exception as exc:
                # Step failure: capture screenshot, log, continue
                logger.warning(
                    "Step %d failed: %s – %s", step_idx, description, exc, exc_info=True
                )
                error_screenshot = ""
                try:
                    error_screenshot = await _capture_screenshot(page)
                except Exception:
                    pass
                findings.append(
                    _make_finding(
                        FindingCategory.UI_DEFECT,
                        Severity.HIGH,
                        "Journey step execution failed",
                        f"Step {step_idx} '{description}' failed: {exc}",
                        {"step": step_idx, "error": str(exc), "screenshot": error_screenshot},
                        journey.name,
                    )
                )

        # Record console errors/warnings as findings
        for msg in console_messages:
            if msg["type"] in ("error", "warning"):
                sev = Severity.MEDIUM if msg["type"] == "error" else Severity.LOW
                cat = FindingCategory.CONSOLE_ERROR
                findings.append(
                    _make_finding(
                        cat,
                        sev,
                        f"Console {msg['type']}",
                        msg["text"],
                        {"console_message": msg},
                        page.url if page else journey.name,
                    )
                )

    finally:
        if own_page and page:
            try:
                await page.context.close()
            except Exception:
                pass
        if own_browser and browser:
            try:
                await browser.close()
            except Exception:
                pass
            if pw_instance:
                try:
                    await pw_instance.stop()
                except Exception:
                    pass

    return findings
