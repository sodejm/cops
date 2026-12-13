"""Executable BDD acceptance for Triad recovery and rejection."""

import json

import pytest
from pytest_bdd import given, scenario, then, when

from cops.orchestration_store import RunConflict, RunStore
from cops.triad_workflow import TriadWorkflow
from tests.test_triad_workflow import PLAN, SNAPSHOT, result, submit


@pytest.fixture
def context(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    store = RunStore(tmp_path / "state", checkout, SNAPSHOT)
    return {"workflow": TriadWorkflow(store), "store": store}


@scenario("../../specs/features/triad_workflow.feature", "Critical run orders reviews and recovers")
def test_critical_run_orders_reviews_and_recovers():
    pass


@given("a critical Triad run with two allowed revisions")
def critical_run(context):
    context["state"] = context["workflow"].start(PLAN, critical=True, revision_limit=2)


@when("the first round objects and a recovered second round clears")
def review_rounds(context):
    workflow = context["workflow"]
    state = submit(workflow, context["state"], "primary-0")
    state = submit(workflow, state, "skeptic-0", material=True, objections=[{"code": "proof", "summary": "Proof is incomplete."}])
    state = submit(workflow, state, "auditor-0")
    recovered = TriadWorkflow(RunStore(workflow.store.state_root, workflow.store.checkout_dir, SNAPSHOT))
    state = recovered.resume(state["run_id"])
    for handoff in ("primary-1", "skeptic-1", "auditor-1"):
        state = submit(recovered, state, handoff)
    context["state"] = state


@then("the durable workflow is complete with the first objection retained")
def complete_with_objection(context):
    state = context["state"]
    assert state["status"] == "complete"
    assert [item["code"] for item in state["objection_log"]] == ["proof"]
    assert [item["handoff_id"] for item in state["objection_log"]] == ["skeptic-0"]


@scenario("../../specs/features/triad_workflow.feature", "Stale substituted and mismatched results are rejected")
def test_stale_substituted_and_mismatched_results_are_rejected():
    pass


@given("a normal Triad run awaiting its primary")
def normal_run(context):
    context["state"] = context["workflow"].start(PLAN, critical=False)


@when("stale substituted and mismatched results are submitted")
def rejected_results(context):
    workflow, state = context["workflow"], context["state"]
    before = workflow.store.read_run(state["run_id"])
    attempts = []
    with pytest.raises(RunConflict):
        workflow.submit(state["run_id"], state["version"] - 1, "primary", result(state, "stale"))
    attempts.append(workflow.store.read_run(state["run_id"]))
    for field, value in (("run_id", "0" * 32), ("predecessor_handoff_id", "substitute"), ("role", "auditor"), ("revision", 1)):
        payload = json.loads(result(state, f"bad-{field}"))
        payload[field] = value
        with pytest.raises(ValueError):
            workflow.submit(state["run_id"], state["version"], "primary", json.dumps(payload).encode())
        attempts.append(workflow.store.read_run(state["run_id"]))
    context["unchanged"] = all(item == before for item in attempts)


@then("every rejected result leaves durable state unchanged")
def unchanged(context):
    assert context["unchanged"]
