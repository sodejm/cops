"""BDD acceptance for the generated orchestration operator's bounded instructions."""

from __future__ import annotations

from pathlib import Path

import pytest
from pytest_bdd import given, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
scenarios("../../specs/features/orchestration_adapters.feature")


@pytest.fixture
def state() -> dict[str, str]:
    return {}


@given("generated COPS operator instructions")
def generated_operator(state: dict[str, str]) -> None:
    path = ROOT / "agents/profiles/cops-orchestrator.agent.md"
    assert path.is_file(), "the canonical orchestration operator profile must exist"
    state["instructions"] = path.read_text(encoding="utf-8")


@when('an accepted synthetic Sentinel and Splunk request returns run ID "run-385"')
def accepted_request(state: dict[str, str]) -> None:
    state["run_id"] = "run-385"


@then("the operator reports 15 of 18 synthetic cases and the three gaps")
def synthetic_result(state: dict[str, str]) -> None:
    text = state["instructions"].lower()
    assert "15 of 18" in text
    assert "synthetic" in text
    assert all(gap in text for gap in ("gap", "sentinel", "splunk"))


@then('it continues and resumes using "run-385" without inventing an ID')
def resumes_returned_id(state: dict[str, str]) -> None:
    text = state["instructions"].lower()
    assert "same turn" in text
    assert "returned id" in text or "returned run id" in text
    assert "do not invent" in text


@when("no MCP transport is connected and the resume result is ambiguous or stateless")
def unavailable_ambiguous_result(state: dict[str, str]) -> None:
    state["transport"] = "unavailable"


@then("the operator reports unavailable tools and asks for clarification")
def reports_unavailable_and_clarifies(state: dict[str, str]) -> None:
    text = state["instructions"].lower()
    assert "unavailable" in text
    assert "clarif" in text


@then("it does not fabricate an ID or execution authority")
def never_fabricates_authority(state: dict[str, str]) -> None:
    text = state["instructions"].lower()
    assert "do not invent" in text
    assert "execution authority" in text or "does not authorize execution" in text
