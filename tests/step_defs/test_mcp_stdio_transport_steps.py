"""Executable acceptance for bounded MCP stdio framing."""

from __future__ import annotations

import pytest
from pytest_bdd import given, scenario, then, when

from cops.headless_operations import MAX_BYTES as HEADLESS_MESSAGE_BYTES
from tests.test_mcp_transport import assert_oversized_unterminated_frame_stops


@scenario(
    "../../specs/features/mcp_stdio_transport.feature",
    "Oversized unterminated frame ends each stdio session",
)
def test_oversized_unterminated_frame_ends_each_stdio_session(transport_context: dict) -> None:
    assert transport_context["checked"] == len(transport_context["surfaces"])


@pytest.fixture
def transport_context() -> dict:
    return {
        "surfaces": (
            (("operations", "mcp"), 512 * 1024),
            (("triad", "mcp"), 512 * 1024),
            (("tools", "mcp"), HEADLESS_MESSAGE_BYTES),
        ),
        "checked": 0,
    }


@given("every supported local MCP stdio surface")
def supported_surfaces(transport_context: dict) -> None:
    assert len(transport_context["surfaces"]) == 3


@when("an oversized frame arrives without a newline while input remains open")
def send_oversized_frames(transport_context: dict) -> None:
    for command, message_limit in transport_context["surfaces"]:
        assert_oversized_unterminated_frame_stops(command, message_limit)
        transport_context["checked"] += 1


@then("each surface emits one parse error and exits without waiting for EOF")
def all_surfaces_stop(transport_context: dict) -> None:
    assert transport_context["checked"] == len(transport_context["surfaces"])
