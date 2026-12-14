"""Contract and adversarial tests for the local orchestration store."""

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry, Resource

from cops.catalog import ROOT
from cops.orchestration_store import (
    RunCapacityExceeded,
    RunConflict,
    RunIdempotencyExpired,
    RunIntegrityError,
    RunStore,
    RunStoreError,
    error_response,
    run_response,
)

PLAN = "a" * 64
SNAPSHOT = "b" * 64
EVIDENCE = b'{ "source": "fixture", "value": 1 }'


@pytest.fixture
def store(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    return RunStore(tmp_path / "private", checkout, SNAPSHOT)


def _db_path(store, run_id):
    return store.state_root / store.checkout_key / run_id / "run.sqlite3"


def test_idempotent_run_payloads_are_atomic_and_survive_reopen(store):
    request = json.dumps({"task": "inspect", "evidence": "x" * 70000}).encode()
    result = json.dumps({"status": "succeeded", "summary": "y" * 70000}).encode()
    handoff = {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"}

    def create(raw):
        return store.create_run_idempotent(
            "payload-request",
            PLAN,
            b'{"operation_id":"cops.work.request"}',
            handoff,
            lambda _run_id: b'{"state":"queued"}',
            initial_payloads={"request": raw},
        )

    admitted = create(request)
    assert admitted["version"] == 1
    assert admitted["payloads"] == [
        {"label": "request", "sha256": hashlib.sha256(request).hexdigest(), "size": len(request), "version": 1}
    ]
    assert store.read_payload(admitted["run_id"], "request") == request
    with sqlite3.connect(_db_path(store, admitted["run_id"])) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 2
        assert db.execute("SELECT transition_version FROM payloads WHERE label='request'").fetchone() == (1,)

    completed = store.append_transition(
        admitted["run_id"],
        1,
        {"handoff_id": "finish", "from_actor": "runtime", "to_actor": "caller"},
        b'{"state":"succeeded"}',
        payloads={"result": result},
    )
    reopened = RunStore(store.state_root, store.checkout_dir, SNAPSHOT)
    assert reopened.read_run(admitted["run_id"]) == completed
    assert reopened.read_payload(admitted["run_id"], "result") == result
    assert create(request) == completed
    with pytest.raises(RunConflict):
        create(json.dumps({"task": "changed"}).encode())
    with pytest.raises(RunConflict):
        store.append_transition(
            admitted["run_id"],
            1,
            {"handoff_id": "raced", "from_actor": "runtime", "to_actor": "caller"},
            b'{"state":"wrong"}',
            payloads={"raced": b'{"value":1}'},
        )
    assert reopened.read_run(admitted["run_id"]) == completed


def test_changed_binding_precedes_operation_snapshot_integrity(store):
    handoff = {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"}

    def create(target, plan, policy):
        return target.create_run_idempotent(
            "shared-request",
            plan,
            policy,
            handoff,
            lambda _run_id: b'{"state":"queued"}',
        )

    create(store, PLAN, b'{"operation":"first"}')
    other_operation = RunStore(store.state_root, store.checkout_dir, "c" * 64)

    with pytest.raises(RunConflict, match="already binds another policy"):
        create(other_operation, "d" * 64, b'{"operation":"second"}')
    with pytest.raises(RunIntegrityError, match="reservation runtime snapshot changed"):
        create(other_operation, PLAN, b'{"operation":"first"}')


def test_run_payload_tampering_fails_closed(store):
    payload = b'{"task":"verify"}'
    run = store.create_run_idempotent(
        "tamper-request",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"queued"}',
        initial_payloads={"request": payload},
    )
    with sqlite3.connect(_db_path(store, run["run_id"])) as db:
        db.execute("UPDATE payloads SET json_bytes = ? WHERE label = 'request'", (b'{"task":"substituted"}',))
    with pytest.raises(RunIntegrityError):
        store.read_run(run["run_id"])
    with pytest.raises(RunIntegrityError):
        store.read_payload(run["run_id"], "request")


def test_all_idempotent_callers_share_atomic_reservation_capacity(store):
    handoff = {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"}

    def create(request_id):
        return store.create_run_idempotent(
            request_id,
            PLAN,
            b'{"policy":1}',
            handoff,
            lambda _run_id: b'{"state":"queued"}',
        )

    namespaces = ("offline", "delegation", "detection-quality", "triad")
    existing = {}
    for index in range(63):
        request_id = f"{namespaces[index % len(namespaces)]}:{index}"
        existing[request_id] = create(request_id)

    def race(request_id):
        try:
            return create(request_id)
        except RunCapacityExceeded:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        contenders = ("detection-quality:final", "triad:final")
        results = list(pool.map(race, contenders))
    winners = [(request_id, result) for request_id, result in zip(contenders, results) if result]
    assert len(winners) == 1
    with sqlite3.connect(store.state_root / store.checkout_key / "reservations.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM requests").fetchone() == (64,)
    for request_id in ("offline:0", "delegation:1", "detection-quality:2", "triad:3"):
        assert create(request_id)["run_id"] == existing[request_id]["run_id"]
    assert create(winners[0][0])["run_id"] == winners[0][1]["run_id"]
    for request_id in ("offline:overflow", "delegation:overflow", "detection-quality:overflow", "triad:overflow"):
        with pytest.raises(RunCapacityExceeded):
            create(request_id)


def test_invalid_initial_payload_does_not_create_a_reservation(store):
    handoff = {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"}
    for invalid in (b'{"x":1,"x":2}', b'{"x":1e999}', b"\xff"):
        with pytest.raises(ValueError):
            store.create_run_idempotent(
                "payload-request",
                PLAN,
                b'{"policy":1}',
                handoff,
                lambda _run_id: b'{"state":"queued"}',
                initial_payloads={"request": invalid},
            )
    assert not list(store.state_root.rglob("run.sqlite3"))
    assert not list(store.state_root.rglob("reservations.sqlite3"))


def test_versioned_payloads_match_bundled_schemas(store):
    run_schema = json.loads((ROOT / "catalog/schemas/orchestration-run.schema.json").read_text())
    response_schema = json.loads((ROOT / "catalog/schemas/mcp-response.schema.json").read_text())
    Draft202012Validator.check_schema(run_schema)
    Draft202012Validator.check_schema(response_schema)
    registry = Registry().with_resource(run_schema["$id"], Resource.from_contents(run_schema))
    response_validator = Draft202012Validator(response_schema, registry=registry)
    run = store.create_run(PLAN)
    run = store.append_transition(
        run["run_id"], 0, {"handoff_id": "h1", "from_actor": "planner", "to_actor": "reviewer"}, EVIDENCE
    )
    Draft202012Validator(run_schema).validate(run)
    response_validator.validate(run_response(run))
    response_validator.validate(error_response(RunConflict("version conflict")))
    response_validator.validate(error_response(RunIdempotencyExpired("retired request")))
    for invalid in (
        {**run, "schema_version": "cops.orchestration-run/v2"},
        {**run, "unexpected": True},
    ):
        with pytest.raises(ValidationError):
            Draft202012Validator(run_schema).validate(invalid)
    for invalid in (
        {**run_response(run), "error": {"code": "conflict", "message": "conflict"}},
        {**error_response(RunConflict("version conflict")), "run": run},
        {**run_response(run), "schema_version": "cops.mcp-response/v2"},
        run_response({**run, "version": -1}),
        run_response({**run, "handoffs": [{"handoff_id": "bad", "from_actor": "a", "to_actor": "b", "grant": True}]}),
    ):
        with pytest.raises(ValidationError):
            response_validator.validate(invalid)


def test_installed_wheel_run_store_and_schemas(tmp_path):
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        pytest.skip("the private run store requires POSIX no-follow directory access")
    project = Path(__file__).resolve().parents[1]
    wheel_dir = tmp_path / "dist"
    build = subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(wheel_dir)],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    report = subprocess.run(
        [sys.executable, str(project / "tools/check_offline_wheel.py"), "--wheel-dir", str(wheel_dir)],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert report.returncode == 0, report.stdout + report.stderr
    assert json.loads(report.stdout)["orchestration_run_store"] == (
        "installed create, append, Triad replay, reopen and schemas verified"
    )


def test_invalid_ids_and_payloads_leave_storage_unchanged(store):
    with pytest.raises(ValueError):
        store.create_run("not-a-digest")
    run = store.create_run(PLAN)
    original = store.read_run(run["run_id"])
    for run_id in ("../outside", "A" * 32, "0" * 33):
        with pytest.raises(ValueError):
            store.read_run(run_id)
    malformed = (
        b'{"x":1,"x":2}',
        b'{"x": NaN}',
        b'{"x": 1e999}',
        b"{",
        b"\xff",
        b'{"x":1}' + b" " * 65536,
        b"[" * 17 + b"0" + b"]" * 17,
        b'{"x":' * 17 + b"0" + b"}" * 17,
    )
    for evidence in malformed:
        with pytest.raises(ValueError):
            store.append_transition(
                run["run_id"], 0, {"handoff_id": "h1", "from_actor": "a", "to_actor": "b"}, evidence
            )
    for handoff in (
        {"handoff_id": "h1", "from_actor": "a", "to_actor": "../b"},
        {"handoff_id": "h1", "from_actor": "a"},
        {"handoff_id": "h1", "from_actor": "a", "to_actor": "b", "grant": True},
    ):
        with pytest.raises(ValueError):
            store.append_transition(run["run_id"], 0, handoff, EVIDENCE)
    assert store.read_run(run["run_id"]) == original
    assert len(list(store.state_root.rglob("run.sqlite3"))) == 1


def test_unsafe_storage_is_rejected(store, tmp_path):
    run = store.create_run(PLAN)
    db_path = _db_path(store, run["run_id"])
    assert tmp_path.stat().st_mode & 0o077 == 0
    # The private pytest root contains this deliberately unsafe test file.
    # codeql[py/overly-permissive-file]
    os.chmod(db_path, 0o644)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])
    os.chmod(db_path, 0o600)
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("intact")
    journal = db_path.with_name("run.sqlite3-journal")
    journal.symlink_to(sentinel)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])
    assert sentinel.read_text() == "intact"
    journal.unlink()
    # The private pytest root contains this deliberately unsafe test directory.
    # codeql[py/overly-permissive-file]
    os.chmod(db_path.parent, 0o755)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])
    os.chmod(db_path.parent, 0o700)
    hardlink = tmp_path / "hardlink"
    os.link(db_path, hardlink)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])


def test_corrupt_evidence_and_unknown_database_versions_fail_closed(store):
    run = store.create_run(PLAN)
    run = store.append_transition(run["run_id"], 0, {"handoff_id": "h1", "from_actor": "a", "to_actor": "b"}, EVIDENCE)
    db_path = _db_path(store, run["run_id"])
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE evidence SET json_bytes = ?", (b'{"tampered":true}',))
    with pytest.raises(RunIntegrityError):
        store.read_run(run["run_id"])
    with sqlite3.connect(db_path) as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(RunIntegrityError):
        store.read_run(run["run_id"])


def test_sqlite_connection_enforces_integrity_settings(store):
    run = store.create_run(PLAN)
    db_path = _db_path(store, run["run_id"])
    with store._connection(run["run_id"], write=False) as db:
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("PRAGMA trusted_schema").fetchone()[0] == 0
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert db.execute("PRAGMA synchronous").fetchone()[0] == 2
    with store._connection(run["run_id"], write=True) as db:
        db.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO history(version, handoff_id, evidence_sha256, status) VALUES(1,'missing','"
                + "0" * 64
                + "','recorded')"
            )
        db.rollback()
    assert db_path.is_file()


def test_historical_run_records_remain_readable_after_reservation_index_exists(store):
    historical = store.create_run(PLAN)
    original = store.read_run(historical["run_id"])
    from cops.triad_workflow import TriadWorkflow

    new = TriadWorkflow(store).start_idempotent("historical-neighbor", PLAN, False)
    assert new["run_id"] != historical["run_id"]
    assert store.read_run(historical["run_id"]) == original
    assert historical["version"] == 0


def test_reservation_index_is_private_and_requests_are_snapshot_bound(store):
    from cops.triad_workflow import TriadWorkflow

    first = TriadWorkflow(store).start_idempotent("bound-request", PLAN, False)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    assert registry.stat().st_mode & 0o777 == 0o600
    assert registry.parent.stat().st_mode & 0o777 == 0o700
    different_snapshot = RunStore(store.state_root, store.checkout_dir, "c" * 64)
    with pytest.raises(RunIntegrityError):
        TriadWorkflow(different_snapshot).start_idempotent("bound-request", PLAN, False)
    second = TriadWorkflow(different_snapshot).start_idempotent("another-request", PLAN, False)
    assert second["run_id"] != first["run_id"]
    assert second["snapshot_sha256"] == "c" * 64
    with pytest.raises(RunIntegrityError):
        TriadWorkflow(different_snapshot).resume(first["run_id"])
    assert TriadWorkflow(store).resume(first["run_id"]) == first


def test_legacy_reservation_index_migrates_without_rebinding_old_request(store):
    from cops.triad_workflow import TriadWorkflow

    first = TriadWorkflow(store).start_idempotent("legacy-request", PLAN, False)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE requests_v1 (
            request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
            plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL
        )""")
        db.execute("INSERT INTO requests_v1 SELECT request_id, run_id, plan_sha256, policy_sha256 FROM requests")
        db.execute("DROP TABLE requests")
        db.execute("ALTER TABLE requests_v1 RENAME TO requests")
        db.execute("DROP TABLE tombstones")
        db.execute("PRAGMA user_version = 1")
        db.commit()
    updated = RunStore(store.state_root, store.checkout_dir, "c" * 64)
    second = TriadWorkflow(updated).start_idempotent("post-update", PLAN, False)
    assert second["snapshot_sha256"] == "c" * 64
    with pytest.raises(RunIntegrityError):
        TriadWorkflow(updated).start_idempotent("legacy-request", PLAN, False)
    assert TriadWorkflow(store).start_idempotent("legacy-request", PLAN, False) == first


def test_unsafe_reservation_index_fails_closed(store):
    from cops.triad_workflow import TriadWorkflow

    workflow = TriadWorkflow(store)
    first = workflow.start_idempotent("index-permission", PLAN, False)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    os.chmod(registry, 0o644)
    with pytest.raises(RunStoreError):
        workflow.start_idempotent("index-permission", PLAN, False)
    os.chmod(registry, 0o600)
    assert workflow.resume(first["run_id"]) == first
