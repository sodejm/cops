"""Gherkin acceptance for a critical review across real CLI and MCP processes."""

from __future__ import annotations

import pytest
from pytest_bdd import given, scenario, then, when

from tests.test_triad_headless import (
    advance_request,
    cli,
    good,
    mcp,
    operator,  # noqa: F401 - register the imported pytest fixture
    start_request,
    status_request,
)


@pytest.fixture
def context(request):
    return {"operator": request.getfixturevalue("operator")}


@scenario(
    "../../specs/features/triad_headless.feature", "Critical review crosses transports and retains a cleared objection"
)
def test_critical_cross_transport_revision(context):
    assert context["state"]["status"] == "complete"
    assert context["state"]["execution_authorized"] is False


@given("a clean private Triad store and a critical review")
def critical_review(context):
    context["state"] = good(
        cli(context["operator"], "start", start_request("critical-cross-transport", critical=True, revision_limit=2))
    )


@when("separate CLI and MCP processes complete an objected round and a cleared revision")
def rounds(context):
    state, client = context["state"], context["operator"]
    for transport, handoff, changes in (
        (cli, "primary-0", {}),
        (mcp, "skeptic-0", {"material": True, "objections": ({"code": "proof", "summary": "Proof is incomplete."},)}),
        (cli, "auditor-0", {}),
        (mcp, "primary-1", {}),
        (cli, "skeptic-1", {}),
        (mcp, "auditor-1", {}),
    ):
        request = advance_request(state, handoff, **changes)
        response = transport(client, "advance" if transport is cli else "cops_advance", request)
        state = good(response)
        assert state["execution_authorized"] is False
    context["state"] = state


@then("status replays a completed review with the first objection retained")
def completed(context):
    state, client = context["state"], context["operator"]
    assert state["status"] == "complete" and state["revision"] == 1
    assert state["handoff_ids"][-6:] == ["primary-0", "skeptic-0", "auditor-0", "primary-1", "skeptic-1", "auditor-1"]
    assert [(item["code"], item["handoff_id"]) for item in state["objection_log"]] == [("proof", "skeptic-0")]
    assert good(cli(client, "status", status_request(state["run_id"]))) == state
    assert good(mcp(client, "cops_status", status_request(state["run_id"]))) == state
