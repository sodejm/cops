"""Named acceptance for the durable, bounded Triad workflow."""

import json
import sqlite3

import pytest

from cops.orchestration_store import RunConflict, RunIntegrityError, RunStore
from cops.triad_workflow import TriadWorkflow

PLAN = "a" * 64
SNAPSHOT = "b" * 64


@pytest.fixture
def workflow(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    return TriadWorkflow(RunStore(tmp_path / "state", checkout, SNAPSHOT))


def result(state, handoff_id, *, role=None, revision=None, material=False, expansion=False, objections=()):
    payload = {
        "schema_version": "cops.triad-result/v1",
        "run_id": state["run_id"],
        "plan_sha256": state["plan_sha256"],
        "handoff_id": handoff_id,
        "predecessor_handoff_id": state["predecessor_handoff_id"],
        "role": role or state["expected_role"],
        "revision": state["revision"] if revision is None else revision,
        "material_objection": material,
        "authorization_expansion": expansion,
        "objections": list(objections),
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()


def submit(workflow, state, handoff_id, **changes):
    role = changes.pop("trusted_role", state["expected_role"])
    return workflow.submit(state["run_id"], state["version"], role, result(state, handoff_id, **changes))


def test_normal_run_completes_after_primary(workflow):
    state = workflow.start(PLAN, critical=False)
    state = submit(workflow, state, "primary-0")
    assert state["status"] == "complete"
    assert state["expected_role"] is None
    assert workflow.resume(state["run_id"]) == state


def test_critical_run_orders_reviews_and_bounded_revisions(workflow):
    state = workflow.start(PLAN, critical=True, revision_limit=3)
    observed_roles = []
    for handoff in ("primary-0", "skeptic-0", "auditor-0"):
        observed_roles.append(state["expected_role"])
        state = submit(workflow, state, handoff)
    assert observed_roles == ["primary", "skeptic", "auditor"]
    assert state["revision_limit"] == 3
    assert state["revision"] == 0
    assert state["status"] == "complete"


def test_revision_limit_defaults_to_two_and_accepts_three(workflow):
    default = workflow.start(PLAN, critical=True)
    maximum = workflow.start(PLAN, critical=True, revision_limit=3)
    assert default["revision_limit"] == 2
    assert maximum["revision_limit"] == 3
    assert workflow.resume(default["run_id"])["revision_limit"] == 2
    assert workflow.resume(maximum["run_id"])["revision_limit"] == 3


def test_unresolved_objection_at_revision_cap_escalates(workflow):
    state = workflow.start(PLAN, critical=True, revision_limit=0)
    state = submit(workflow, state, "primary-0")
    state = submit(workflow, state, "skeptic-0", material=True, objections=[{"code": "scope", "summary": "Scope is unresolved."}])
    state = submit(workflow, state, "auditor-0")
    assert state["status"] == "escalated"
    assert state["escalation_reason"] == "revision_limit"
    assert state["objection_log"][0]["code"] == "scope"


def test_authorization_expansion_and_tampering_fail_closed(workflow):
    state = workflow.start(PLAN, critical=False)
    state = submit(workflow, state, "primary-0", expansion=True)
    assert state["status"] == "escalated"
    assert state["escalation_reason"] == "authorization_expansion"
    assert state["execution_authorized"] is False

    db_path = workflow.store.state_root / workflow.store.checkout_key / state["run_id"] / "run.sqlite3"
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE evidence SET json_bytes = ? WHERE sha256 != (SELECT evidence_sha256 FROM history WHERE version = 1)", (b'{"tampered":true}',))
    with pytest.raises(RunIntegrityError):
        workflow.resume(state["run_id"])


def test_invalid_policy_and_evidence_leave_state_unchanged(workflow):
    for limit in (-1, 4, True):
        with pytest.raises(ValueError):
            workflow.start(PLAN, critical=True, revision_limit=limit)
    state = workflow.start(PLAN, critical=False)
    original = workflow.store.read_run(state["run_id"])
    malformed = result(state, "primary-0")[:-1]
    with pytest.raises(ValueError):
        workflow.submit(state["run_id"], state["version"], "primary", malformed)
    mismatch = json.loads(result(state, "primary-0"))
    mismatch["plan_sha256"] = "c" * 64
    with pytest.raises(ValueError):
        workflow.submit(state["run_id"], state["version"], "primary", json.dumps(mismatch).encode())
    assert workflow.store.read_run(state["run_id"]) == original


def test_conflicts_and_role_bindings_leave_state_unchanged(workflow):
    state = workflow.start(PLAN, critical=True)
    original = workflow.store.read_run(state["run_id"])
    with pytest.raises(ValueError):
        workflow.submit(state["run_id"], state["version"], "skeptic", result(state, "wrong-role", role="skeptic"))
    with pytest.raises(RunConflict):
        workflow.submit(state["run_id"], state["version"] - 1, "primary", result(state, "stale"))
    assert workflow.store.read_run(state["run_id"]) == original

    state = submit(workflow, state, "primary-0")
    after_primary = workflow.store.read_run(state["run_id"])
    with pytest.raises(RunConflict):
        workflow.submit(state["run_id"], state["version"], "skeptic", result(state, "primary-0"))
    assert workflow.store.read_run(state["run_id"]) == after_primary
