"""Unit tests for the UI test executor with mocked Playwright."""

from __future__ import annotations

import asyncio
import base64
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from autoqa_secops.agents.ui.executor import (
    ExecutorConfig,
    detect_broken_elements,
    detect_infinite_loaders,
    detect_overlapping_elements,
    execute_journey,
    generate_form_test_inputs,
)
from autoqa_secops.models.core import UserJourney
from autoqa_secops.models.enums import FindingCategory, Severity


# ---------------------------------------------------------------------------
# detect_infinite_loaders
# ---------------------------------------------------------------------------


class TestDetectInfiniteLoaders:
    def test_flags_element_exceeding_timeout(self):
        elements = [
            {"selector": "#spinner", "loading_start_ms": 0, "loading_end_ms": None, "current_ms": 6000},
        ]
        result = detect_infinite_loaders(elements, timeout_ms=5000)
        assert len(result) == 1
        assert result[0]["selector"] == "#spinner"

    def test_does_not_flag_element_within_timeout(self):
        elements = [
            {"selector": "#spinner", "loading_start_ms": 0, "loading_end_ms": None, "current_ms": 3000},
        ]
        result = detect_infinite_loaders(elements, timeout_ms=5000)
        assert len(result) == 0

    def test_flags_completed_loader_that_exceeded_timeout(self):
        elements = [
            {"selector": "#slow", "loading_start_ms": 0, "loading_end_ms": 7000, "current_ms": 8000},
        ]
        result = detect_infinite_loaders(elements, timeout_ms=5000)
        assert len(result) == 1

    def test_empty_list(self):
        assert detect_infinite_loaders([], timeout_ms=5000) == []

    def test_mixed_elements(self):
        elements = [
            {"selector": "#ok", "loading_start_ms": 0, "loading_end_ms": 1000, "current_ms": 2000},
            {"selector": "#slow", "loading_start_ms": 0, "loading_end_ms": None, "current_ms": 10000},
        ]
        result = detect_infinite_loaders(elements, timeout_ms=5000)
        assert len(result) == 1
        assert result[0]["selector"] == "#slow"


# ---------------------------------------------------------------------------
# detect_broken_elements
# ---------------------------------------------------------------------------


class TestDetectBrokenElements:
    def test_missing_img_src(self):
        elements = [{"tag": "img", "src": "", "natural_width": 0, "natural_height": 0, "width": 100, "height": 100}]
        result = detect_broken_elements(elements)
        assert len(result) == 1

    def test_img_with_zero_natural_dimensions(self):
        elements = [{"tag": "img", "src": "http://example.com/img.png", "natural_width": 0, "natural_height": 0, "width": 100, "height": 100}]
        result = detect_broken_elements(elements)
        assert len(result) == 1

    def test_valid_img_not_flagged(self):
        elements = [{"tag": "img", "src": "http://example.com/img.png", "natural_width": 200, "natural_height": 150, "width": 200, "height": 150}]
        result = detect_broken_elements(elements)
        assert len(result) == 0

    def test_zero_width_element(self):
        elements = [{"tag": "div", "width": 0, "height": 50}]
        result = detect_broken_elements(elements)
        assert len(result) == 1

    def test_zero_height_element(self):
        elements = [{"tag": "button", "width": 100, "height": 0}]
        result = detect_broken_elements(elements)
        assert len(result) == 1

    def test_normal_element_not_flagged(self):
        elements = [{"tag": "div", "width": 100, "height": 50}]
        result = detect_broken_elements(elements)
        assert len(result) == 0

    def test_empty_list(self):
        assert detect_broken_elements([]) == []


# ---------------------------------------------------------------------------
# detect_overlapping_elements
# ---------------------------------------------------------------------------


class TestDetectOverlappingElements:
    def test_overlapping_pair(self):
        elements = [
            {"tag": "div", "bounding_box": {"x": 0, "y": 0, "width": 100, "height": 100}},
            {"tag": "div", "bounding_box": {"x": 10, "y": 10, "width": 100, "height": 100}},
        ]
        result = detect_overlapping_elements(elements)
        assert len(result) == 1

    def test_non_overlapping(self):
        elements = [
            {"tag": "div", "bounding_box": {"x": 0, "y": 0, "width": 50, "height": 50}},
            {"tag": "div", "bounding_box": {"x": 200, "y": 200, "width": 50, "height": 50}},
        ]
        result = detect_overlapping_elements(elements)
        assert len(result) == 0

    def test_no_bounding_box(self):
        elements = [{"tag": "div"}, {"tag": "span"}]
        result = detect_overlapping_elements(elements)
        assert len(result) == 0

    def test_empty_list(self):
        assert detect_overlapping_elements([]) == []


# ---------------------------------------------------------------------------
# generate_form_test_inputs
# ---------------------------------------------------------------------------


class TestGenerateFormTestInputs:
    def test_generates_three_types_per_field(self):
        fields = [{"name": "email", "type": "email"}]
        result = generate_form_test_inputs(fields)
        types = {r["test_type"] for r in result}
        assert "empty" in types
        assert "invalid" in types
        assert "boundary" in types

    def test_email_invalid_value(self):
        fields = [{"name": "email", "type": "email"}]
        result = generate_form_test_inputs(fields)
        invalid = [r for r in result if r["test_type"] == "invalid"]
        assert len(invalid) == 1
        assert invalid[0]["value"] == "not-an-email"

    def test_number_invalid_value(self):
        fields = [{"name": "age", "type": "number"}]
        result = generate_form_test_inputs(fields)
        invalid = [r for r in result if r["test_type"] == "invalid"]
        assert invalid[0]["value"] == "abc"

    def test_maxlength_boundary(self):
        fields = [{"name": "name", "type": "text", "maxlength": 10}]
        result = generate_form_test_inputs(fields)
        boundary = [r for r in result if r["test_type"] == "boundary"]
        assert len(boundary) == 1
        assert len(boundary[0]["value"]) == 11

    def test_number_max_boundary(self):
        fields = [{"name": "qty", "type": "number", "max": 100}]
        result = generate_form_test_inputs(fields)
        boundary = [r for r in result if r["test_type"] == "boundary"]
        assert boundary[0]["value"] == "101"

    def test_number_min_boundary(self):
        fields = [{"name": "qty", "type": "number", "min": 0}]
        result = generate_form_test_inputs(fields)
        boundary = [r for r in result if r["test_type"] == "boundary"]
        assert boundary[0]["value"] == "-1"

    def test_multiple_fields(self):
        fields = [
            {"name": "email", "type": "email"},
            {"name": "password", "type": "password"},
        ]
        result = generate_form_test_inputs(fields)
        # 3 per field = 6 total
        assert len(result) == 6

    def test_empty_fields(self):
        assert generate_form_test_inputs([]) == []

    def test_url_type_invalid(self):
        fields = [{"name": "website", "type": "url"}]
        result = generate_form_test_inputs(fields)
        invalid = [r for r in result if r["test_type"] == "invalid"]
        assert invalid[0]["value"] == "not-a-url"

    def test_generic_type_invalid(self):
        fields = [{"name": "notes", "type": "text"}]
        result = generate_form_test_inputs(fields)
        invalid = [r for r in result if r["test_type"] == "invalid"]
        assert "<script>" in invalid[0]["value"]


# ---------------------------------------------------------------------------
# execute_journey (mocked Playwright)
# ---------------------------------------------------------------------------


def _make_journey(steps: list[dict] | None = None) -> UserJourney:
    return UserJourney(
        journey_id="test-journey-1",
        name="Test Journey",
        steps=steps
        or [
            {"action": "navigate", "selector": "", "value": "http://example.com", "description": "Go to home"},
        ],
        functional_area="navigation",
    )


def _mock_page() -> AsyncMock:
    """Create a mock Playwright Page with common async methods."""
    page = AsyncMock()
    page.url = "http://example.com"
    page.goto = AsyncMock()
    page.screenshot = AsyncMock(return_value=b"fake-screenshot-bytes")
    page.evaluate = AsyncMock(return_value=[])
    page.locator = MagicMock()

    locator_mock = AsyncMock()
    locator_mock.count = AsyncMock(return_value=1)
    locator_mock.fill = AsyncMock()
    locator_mock.click = AsyncMock()
    locator_mock.first = locator_mock
    page.locator.return_value = locator_mock

    # Console listener storage
    page._console_handlers = []

    def on_side_effect(event: str, handler):
        if event == "console":
            page._console_handlers.append(handler)

    page.on = MagicMock(side_effect=on_side_effect)

    context_mock = AsyncMock()
    context_mock.close = AsyncMock()
    page.context = context_mock

    return page


class TestExecuteJourney:
    @pytest.mark.asyncio
    async def test_navigate_step(self):
        page = _mock_page()
        journey = _make_journey()
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))
        page.goto.assert_called_once_with("http://example.com", wait_until="domcontentloaded", timeout=30000)

    @pytest.mark.asyncio
    async def test_fill_step(self):
        page = _mock_page()
        journey = _make_journey(
            [{"action": "fill", "selector": "input[name='email']", "value": "test@test.com", "description": "Fill email"}]
        )
        # Return no form fields to avoid form-validation findings
        page.evaluate = AsyncMock(return_value=[])
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))
        page.locator.assert_called()

    @pytest.mark.asyncio
    async def test_click_step(self):
        page = _mock_page()
        journey = _make_journey(
            [{"action": "click", "selector": "button[type='submit']", "value": "", "description": "Submit"}]
        )
        page.evaluate = AsyncMock(return_value=[])
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))
        page.locator.assert_called()

    @pytest.mark.asyncio
    async def test_step_failure_captured_and_continues(self):
        page = _mock_page()
        page.goto = AsyncMock(side_effect=Exception("Navigation failed"))
        journey = _make_journey(
            [
                {"action": "navigate", "selector": "", "value": "http://bad.com", "description": "Bad nav"},
                {"action": "navigate", "selector": "", "value": "http://good.com", "description": "Good nav"},
            ]
        )
        # Second call succeeds
        page.goto = AsyncMock(side_effect=[Exception("Navigation failed"), None])
        page.evaluate = AsyncMock(return_value=[])
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))
        # Should have a finding for the failed step
        failure_findings = [f for f in findings if f.title == "Journey step execution failed"]
        assert len(failure_findings) == 1
        assert "Navigation failed" in failure_findings[0].description

    @pytest.mark.asyncio
    async def test_console_errors_recorded(self):
        page = _mock_page()
        page.evaluate = AsyncMock(return_value=[])
        journey = _make_journey()

        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))

        # Simulate console error by calling the registered handler
        assert len(page._console_handlers) == 1
        console_handler = page._console_handlers[0]

        # Create a mock console message
        console_msg = MagicMock()
        console_msg.type = "error"
        console_msg.text = "Uncaught TypeError"
        console_msg.location = {"url": "http://example.com", "lineNumber": 42}

        # The handler was already called during execution; we need to test
        # that console messages are collected. Let's re-run with a page that
        # triggers console messages during goto.
        page2 = _mock_page()
        page2.evaluate = AsyncMock(return_value=[])

        def goto_with_console(*args, **kwargs):
            # Trigger console handler
            for h in page2._console_handlers:
                h(console_msg)

        page2.goto = AsyncMock(side_effect=goto_with_console)
        findings2 = await execute_journey(journey, page=page2, config=ExecutorConfig(screenshot_on_step=False))
        console_findings = [f for f in findings2 if f.category == FindingCategory.CONSOLE_ERROR]
        assert len(console_findings) == 1
        assert console_findings[0].description == "Uncaught TypeError"

    @pytest.mark.asyncio
    async def test_screenshot_captured(self):
        page = _mock_page()
        page.evaluate = AsyncMock(return_value=[])
        journey = _make_journey()
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=True))
        page.screenshot.assert_called()

    @pytest.mark.asyncio
    async def test_infinite_loader_finding(self):
        page = _mock_page()

        # First evaluate call returns loader states, rest return empty
        loader_states = [
            {"selector": "#spinner", "loading_start_ms": 0, "loading_end_ms": None, "current_ms": 10000}
        ]
        page.evaluate = AsyncMock(side_effect=[loader_states, [], []])

        journey = _make_journey()
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False, loader_timeout_ms=5000))
        loader_findings = [f for f in findings if "Infinite loader" in f.title]
        assert len(loader_findings) == 1

    @pytest.mark.asyncio
    async def test_broken_element_finding(self):
        page = _mock_page()

        broken_elements = [
            {"tag": "img", "src": "", "natural_width": 0, "natural_height": 0, "width": 100, "height": 100,
             "bounding_box": {"x": 0, "y": 0, "width": 100, "height": 100}}
        ]
        # First call: loader states (empty), second: rendered elements, third: form fields
        page.evaluate = AsyncMock(side_effect=[[], broken_elements, []])

        journey = _make_journey()
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))
        broken_findings = [f for f in findings if "Broken UI element" in f.title]
        assert len(broken_findings) == 1

    @pytest.mark.asyncio
    async def test_form_validation_findings(self):
        page = _mock_page()

        form_fields = [{"name": "email", "type": "email", "required": True, "maxlength": None, "min": None, "max": None}]
        # For a fill step: loader states, rendered elements, form fields
        page.evaluate = AsyncMock(side_effect=[[], [], form_fields])

        journey = _make_journey(
            [{"action": "fill", "selector": "input", "value": "test", "description": "Fill form"}]
        )
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))
        form_findings = [f for f in findings if "Form validation test" in f.title]
        # 3 test types: empty, invalid, boundary
        assert len(form_findings) == 3

    @pytest.mark.asyncio
    async def test_empty_journey(self):
        page = _mock_page()
        journey = _make_journey(steps=[])
        findings = await execute_journey(journey, page=page, config=ExecutorConfig(screenshot_on_step=False))
        assert findings == []

    @pytest.mark.asyncio
    async def test_own_browser_lifecycle(self):
        """Test that when no browser/page is provided, the executor manages its own."""
        journey = _make_journey()

        mock_page = _mock_page()
        mock_page.evaluate = AsyncMock(return_value=[])

        mock_context = AsyncMock()
        mock_context.new_page = AsyncMock(return_value=mock_page)
        mock_context.close = AsyncMock()
        mock_page.context = mock_context

        mock_browser = AsyncMock()
        mock_browser.new_context = AsyncMock(return_value=mock_context)
        mock_browser.close = AsyncMock()

        mock_pw = AsyncMock()
        mock_pw.chromium = AsyncMock()
        mock_pw.chromium.launch = AsyncMock(return_value=mock_browser)
        mock_pw.stop = AsyncMock()

        with patch("autoqa_secops.agents.ui.executor.async_playwright") as mock_apw:
            mock_apw.return_value.start = AsyncMock(return_value=mock_pw)
            findings = await execute_journey(journey, config=ExecutorConfig(screenshot_on_step=False))

        mock_browser.close.assert_called_once()
        mock_pw.stop.assert_called_once()


# ---------------------------------------------------------------------------
# Property-Based Tests
# ---------------------------------------------------------------------------

from hypothesis import given, settings, assume
from hypothesis import strategies as st


# ---------------------------------------------------------------------------
# Property 9: Infinite loader detection
# Validates: Requirements 4.4
# ---------------------------------------------------------------------------


@st.composite
def element_states_with_threshold(draw):
    """Generate a list of element states and a timeout threshold."""
    threshold = draw(st.integers(min_value=1, max_value=30000))
    n = draw(st.integers(min_value=0, max_value=20))
    elements = []
    for i in range(n):
        start = 0
        # duration can be anywhere from 0 to 2x threshold
        duration = draw(st.integers(min_value=0, max_value=threshold * 2))
        still_loading = draw(st.booleans())
        if still_loading:
            elem = {
                "selector": f"#elem-{i}",
                "loading_start_ms": start,
                "loading_end_ms": None,
                "current_ms": start + duration,
            }
        else:
            elem = {
                "selector": f"#elem-{i}",
                "loading_start_ms": start,
                "loading_end_ms": start + duration,
                "current_ms": start + duration + 100,
            }
        elements.append(elem)
    return elements, threshold


@settings(max_examples=100)
@given(element_states_with_threshold())
def test_property_9_infinite_loader_detection(data):
    """Feature: autoqa-secops-agent, Property 9: Infinite loader detection

    **Validates: Requirements 4.4**

    For any set of element states with timestamps, detect_infinite_loaders
    SHALL flag exactly those elements whose loading duration exceeds the
    configured timeout threshold.
    """
    elements, threshold = data

    flagged = detect_infinite_loaders(elements, timeout_ms=threshold)
    flagged_selectors = {e["selector"] for e in flagged}

    for elem in elements:
        start = elem["loading_start_ms"]
        end = elem["loading_end_ms"]
        current = elem["current_ms"]
        duration = (end if end is not None else current) - start
        selector = elem["selector"]

        if duration > threshold:
            assert selector in flagged_selectors, (
                f"Element {selector} with duration {duration} > threshold {threshold} "
                f"should be flagged but was not."
            )
        else:
            assert selector not in flagged_selectors, (
                f"Element {selector} with duration {duration} <= threshold {threshold} "
                f"should NOT be flagged but was."
            )


# ---------------------------------------------------------------------------
# Property 10: Broken UI element detection
# Validates: Requirements 4.5
# ---------------------------------------------------------------------------


@st.composite
def rendered_elements(draw):
    """Generate a list of rendered elements, some broken, some healthy."""
    n = draw(st.integers(min_value=0, max_value=20))
    elements = []
    for i in range(n):
        kind = draw(st.sampled_from(["missing_src", "zero_natural", "zero_width", "zero_height", "healthy_img", "healthy_div"]))

        if kind == "missing_src":
            elem = {
                "tag": "img",
                "src": draw(st.sampled_from(["", None])) or "",
                "natural_width": 0,
                "natural_height": 0,
                "width": draw(st.integers(min_value=1, max_value=500)),
                "height": draw(st.integers(min_value=1, max_value=500)),
                "_expected_broken": True,
            }
        elif kind == "zero_natural":
            elem = {
                "tag": "img",
                "src": f"http://example.com/img-{i}.png",
                "natural_width": 0,
                "natural_height": 0,
                "width": draw(st.integers(min_value=1, max_value=500)),
                "height": draw(st.integers(min_value=1, max_value=500)),
                "_expected_broken": True,
            }
        elif kind == "zero_width":
            elem = {
                "tag": draw(st.sampled_from(["div", "button", "span"])),
                "width": 0,
                "height": draw(st.integers(min_value=1, max_value=500)),
                "_expected_broken": True,
            }
        elif kind == "zero_height":
            elem = {
                "tag": draw(st.sampled_from(["div", "button", "span"])),
                "width": draw(st.integers(min_value=1, max_value=500)),
                "height": 0,
                "_expected_broken": True,
            }
        elif kind == "healthy_img":
            elem = {
                "tag": "img",
                "src": f"http://example.com/img-{i}.png",
                "natural_width": draw(st.integers(min_value=1, max_value=500)),
                "natural_height": draw(st.integers(min_value=1, max_value=500)),
                "width": draw(st.integers(min_value=1, max_value=500)),
                "height": draw(st.integers(min_value=1, max_value=500)),
                "_expected_broken": False,
            }
        else:  # healthy_div
            elem = {
                "tag": draw(st.sampled_from(["div", "button", "span"])),
                "width": draw(st.integers(min_value=1, max_value=500)),
                "height": draw(st.integers(min_value=1, max_value=500)),
                "_expected_broken": False,
            }
        elements.append(elem)
    return elements


@settings(max_examples=100)
@given(rendered_elements())
def test_property_10_broken_ui_element_detection(elements):
    """Feature: autoqa-secops-agent, Property 10: Broken UI element detection

    **Validates: Requirements 4.5**

    For any set of rendered page elements, detect_broken_elements SHALL
    identify elements with missing image sources, zero natural dimensions,
    or zero-size rendered dimensions as broken.
    """
    # Strip the test-only metadata before passing to the function
    clean_elements = [{k: v for k, v in e.items() if k != "_expected_broken"} for e in elements]
    broken = detect_broken_elements(clean_elements)

    # Build a set of broken element indices by matching position
    broken_set = set()
    for b in broken:
        for idx, c in enumerate(clean_elements):
            if c is b:
                broken_set.add(idx)
                break

    for idx, elem in enumerate(elements):
        if elem["_expected_broken"]:
            assert idx in broken_set, (
                f"Element at index {idx} ({elem}) should be detected as broken but was not."
            )


# ---------------------------------------------------------------------------
# Property 11: Form test input generation completeness
# Validates: Requirements 4.6
# ---------------------------------------------------------------------------


FIELD_TYPES = ["text", "email", "number", "password", "url", "tel", "date"]


@st.composite
def form_schema(draw):
    """Generate a form schema with 1–5 fields of various types."""
    n = draw(st.integers(min_value=1, max_value=5))
    fields = []
    for i in range(n):
        ftype = draw(st.sampled_from(FIELD_TYPES))
        field = {
            "name": f"field_{i}",
            "type": ftype,
        }
        # Optionally add maxlength for text-like fields
        if ftype not in ("number",) and draw(st.booleans()):
            field["maxlength"] = draw(st.integers(min_value=1, max_value=255))
        # Optionally add min/max for number fields
        if ftype == "number":
            if draw(st.booleans()):
                field["max"] = draw(st.integers(min_value=1, max_value=1000))
            elif draw(st.booleans()):
                field["min"] = draw(st.integers(min_value=0, max_value=100))
        fields.append(field)
    return fields


@settings(max_examples=100)
@given(form_schema())
def test_property_11_form_test_input_generation_completeness(fields):
    """Feature: autoqa-secops-agent, Property 11: Form test input generation completeness

    **Validates: Requirements 4.6**

    For any form schema with defined fields, generate_form_test_inputs SHALL
    produce at least one empty submission, one invalid-type submission, and
    one boundary-value submission per field.
    """
    inputs = generate_form_test_inputs(fields)

    for field_def in fields:
        name = field_def["name"]
        field_inputs = [inp for inp in inputs if inp["field_name"] == name]
        test_types = {inp["test_type"] for inp in field_inputs}

        assert "empty" in test_types, (
            f"Field '{name}' is missing an 'empty' test input. Got types: {test_types}"
        )
        assert "invalid" in test_types, (
            f"Field '{name}' is missing an 'invalid' test input. Got types: {test_types}"
        )
        assert "boundary" in test_types, (
            f"Field '{name}' is missing a 'boundary' test input. Got types: {test_types}"
        )
