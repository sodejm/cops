"""Named acceptance for the durable, bounded Triad workflow."""

import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from cops.orchestration_store import RunConflict, RunIntegrityError, RunStore, RunStoreError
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
    state = submit(
        workflow, state, "skeptic-0", material=True, objections=[{"code": "scope", "summary": "Scope is unresolved."}]
    )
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
        db.execute(
            "UPDATE evidence SET json_bytes = ? WHERE sha256 != (SELECT evidence_sha256 FROM history WHERE version = 1)",
            (b'{"tampered":true}',),
        )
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


def test_idempotent_start_replays_one_complete_run_across_restart(workflow):
    first = workflow.start_idempotent("request-1", PLAN, True, None)
    reopened = TriadWorkflow(RunStore(workflow.store.state_root, workflow.store.checkout_dir, SNAPSHOT))
    assert reopened.start_idempotent("request-1", PLAN, True, 2) == first
    assert first["version"] == 1
    assert first["execution_authorized"] is False
    assert len(list(workflow.store.state_root.rglob("run.sqlite3"))) == 1
    after_primary = submit(reopened, first, "primary-0")
    assert workflow.start_idempotent("request-1", PLAN, True, 2) == after_primary


def test_capacity_bound_store_requires_idempotent_start_after_ordinary_reopen(workflow, tmp_path):
    original = workflow.start_idempotent("historical-triad", PLAN, False)
    state_root = workflow.store.state_root
    checkout = workflow.store.checkout_dir
    capacity_root = tmp_path / "capacity"
    inventory = [{"state_root": state_root, "checkout_root": checkout, "capacity_scope": checkout}]
    preview = RunStore.capacity_migration_status(capacity_root, (), inventory)
    result = RunStore.migrate_shared_capacity(
        capacity_root,
        (),
        inventory,
        str(preview["inventory_digest"]),
        quiesced=True,
        inventory_complete=True,
    )
    assert result["state"] == "ready"
    assert result["requests"] == 1

    before = set(state_root.rglob("*")) | set(capacity_root.rglob("*"))
    reopened = RunStore(state_root, checkout, SNAPSHOT)
    with pytest.raises(RunConflict, match="idempotent run start"):
        TriadWorkflow(reopened).start(PLAN, critical=False)
    with pytest.raises(RunConflict, match="idempotent run start"):
        RunStore(state_root, checkout, SNAPSHOT).create_run(PLAN)
    assert set(state_root.rglob("*")) | set(capacity_root.rglob("*")) == before
    assert TriadWorkflow(reopened).start_idempotent("historical-triad", PLAN, False) == original


def test_legacy_start_rejects_unreadable_reservation_index(workflow):
    workflow.start_idempotent("existing-triad", PLAN, False)
    namespace = workflow.store.state_root / workflow.store.checkout_key
    (namespace / "reservations.sqlite3").write_bytes(b"invalid SQLite database")
    before = set(namespace.iterdir())

    with pytest.raises(RunIntegrityError, match="reservation index is malformed"):
        workflow.start(PLAN, critical=False)
    assert set(namespace.iterdir()) == before


def test_idempotent_start_changed_policy_conflicts_without_new_run(workflow):
    first = workflow.start_idempotent("request-2", PLAN, True, 2)
    for args in (("c" * 64, True, 2), (PLAN, False, 0), (PLAN, True, 3)):
        with pytest.raises(RunConflict):
            workflow.start_idempotent("request-2", *args)
    assert workflow.resume(first["run_id"]) == first
    assert len(list(workflow.store.state_root.rglob("run.sqlite3"))) == 1


def test_idempotent_start_recovers_interrupted_empty_run(workflow, monkeypatch):
    original = workflow.store._create_run_files
    interrupted = False

    def stop_after_allocation(run_id, *, recover=False):
        nonlocal interrupted
        original(run_id, recover=recover)
        if not interrupted:
            interrupted = True
            raise RunStoreError("simulated interruption after run allocation")

    monkeypatch.setattr(workflow.store, "_create_run_files", stop_after_allocation)
    with pytest.raises(RunStoreError):
        workflow.start_idempotent("request-3", PLAN, False)
    run_dirs = list(workflow.store.state_root.rglob("run.sqlite3"))
    assert len(run_dirs) == 1
    run_id = run_dirs[0].parent.name
    with pytest.raises(RunIntegrityError):
        workflow.resume(run_id)
    reopened = TriadWorkflow(RunStore(workflow.store.state_root, workflow.store.checkout_dir, SNAPSHOT))
    recovered = reopened.start_idempotent("request-3", PLAN, False)
    assert recovered["run_id"] == run_id
    assert recovered["version"] == 1
    assert reopened.resume(run_id) == recovered
    assert len(list(workflow.store.state_root.rglob("run.sqlite3"))) == 1


def test_process_crash_after_reservation_recovers_same_run(workflow):
    script = """
import os
import sys
from cops.orchestration_store import RunStore
from cops.triad_workflow import TriadWorkflow

store = RunStore(sys.argv[1], sys.argv[2], sys.argv[3])
store._create_run_files = lambda *_args, **_kwargs: os._exit(73)
TriadWorkflow(store).start_idempotent("process-crash", sys.argv[4], False)
"""
    process = subprocess.run(
        [
            sys.executable,
            "-c",
            script,
            str(workflow.store.state_root),
            str(workflow.store.checkout_dir),
            SNAPSHOT,
            PLAN,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert process.returncode == 73, process.stdout + process.stderr
    registry = workflow.store.state_root / workflow.store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as db:
        reserved_id = db.execute("SELECT run_id FROM requests WHERE request_id = 'process-crash'").fetchone()[0]
    assert not list(workflow.store.state_root.rglob("run.sqlite3"))
    recovered = workflow.start_idempotent("process-crash", PLAN, False)
    assert recovered["run_id"] == reserved_id
    assert recovered["version"] == 1


def test_idempotent_start_recovers_after_policy_commit_before_response(workflow, monkeypatch):
    original = workflow.store.read_run
    interrupted = False

    def stop_after_policy(run_id):
        nonlocal interrupted
        run = original(run_id)
        if not interrupted:
            interrupted = True
            raise RunStoreError("simulated interruption after policy commit")
        return run

    monkeypatch.setattr(workflow.store, "read_run", stop_after_policy)
    with pytest.raises(RunStoreError):
        workflow.start_idempotent("after-policy", PLAN, False)
    reopened = TriadWorkflow(RunStore(workflow.store.state_root, workflow.store.checkout_dir, SNAPSHOT))
    state = reopened.start_idempotent("after-policy", PLAN, False)
    assert state["version"] == 1
    assert len(list(workflow.store.state_root.rglob("run.sqlite3"))) == 1


def test_idempotent_replay_rejects_tampered_policy_and_stale_bindings(workflow):
    state = workflow.start_idempotent("replay-integrity", PLAN, False)
    db_path = workflow.store.state_root / workflow.store.checkout_key / state["run_id"] / "run.sqlite3"
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE evidence SET json_bytes = ?", (b'{"tampered":true}',))
    with pytest.raises(RunIntegrityError):
        workflow.start_idempotent("replay-integrity", PLAN, False)

    different_snapshot = TriadWorkflow(RunStore(workflow.store.state_root, workflow.store.checkout_dir, "c" * 64))
    with pytest.raises(RunIntegrityError):
        different_snapshot.start_idempotent("replay-integrity", PLAN, False)


def test_idempotent_replay_rejects_replaced_checkout(workflow):
    workflow.start_idempotent("replaced-checkout", PLAN, False)
    checkout = workflow.store.checkout_dir
    checkout.rename(checkout.with_name("previous-checkout"))
    checkout.mkdir(mode=0o700)
    with pytest.raises(RunIntegrityError):
        workflow.start_idempotent("replaced-checkout", PLAN, False)


def test_concurrent_identical_starts_share_one_run(workflow):
    def start(_index):
        reopened = TriadWorkflow(RunStore(workflow.store.state_root, workflow.store.checkout_dir, SNAPSHOT))
        return reopened.start_idempotent("simultaneous-start", PLAN, True, 1)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(start, (0, 1))
    assert first == second
    assert len(list(workflow.store.state_root.rglob("run.sqlite3"))) == 1


def test_idempotent_start_rejects_bad_request_ids_before_storage(workflow):
    for request_id in ("", "x" * 129, "é", "bad\nline", "bad\x00zero"):
        with pytest.raises(ValueError):
            workflow.start_idempotent(request_id, PLAN, False)
    assert not list(workflow.store.state_root.rglob("run.sqlite3"))


def test_two_concurrent_advances_have_one_cas_winner(workflow):
    first = workflow.start_idempotent("request-concurrent", PLAN, False)
    payloads = (result(first, "primary-a"), result(first, "primary-b"))

    def advance(payload):
        try:
            return workflow.submit(first["run_id"], first["version"], "primary", payload)
        except RunConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(advance, payloads))
    assert sum(outcome is not None for outcome in outcomes) == 1
    saved = workflow.resume(first["run_id"])
    assert saved["version"] == 2
    assert saved["status"] == "complete"
    assert len(saved["handoff_ids"]) == 2
