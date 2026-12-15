"""Public API regressions for checkout-bound capacity and historical run stores."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import pytest
from test_orchestration_immutable_read_sidecars import _leave_hot_rollback_journal

from cops import cli, operations, orchestration_store, triad_operations
from cops import operations_lifecycle as lifecycle_module
from cops import operations_security_logging as logging_review
from cops import orchestration_retention as retention
from cops.operations_lifecycle import (
    OfflineDelegations,
    OfflineOperationsLifecycle,
    OperationsLifecycle,
    OperationsLifecycleError,
)
from cops.orchestration_store import RunConflict, RunIntegrityError, RunStore, RunStoreBusy
from cops.triad_workflow import TriadWorkflow

PLAN = "a" * 64
SNAPSHOT = "b" * 64
REQUEST_TEXT = "Review both bundled logging examples and recommend what to log in production."
HANDOFF = {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"}


def _private(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _tree(root: Path) -> dict[str, tuple[str, bytes | None]]:
    result: dict[str, tuple[str, bytes | None]] = {}
    for path in sorted(root.rglob("*")):
        relative = os.fspath(path.relative_to(root))
        if path.is_symlink():
            result[relative] = ("symlink", os.fsencode(os.readlink(path)))
        elif path.is_dir():
            result[relative] = ("directory", None)
        else:
            result[relative] = ("file", path.read_bytes())
    return result


def _ready_empty_pool(capacity_root: Path) -> None:
    preview = RunStore.capacity_migration_status(capacity_root, (), [])
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    result = RunStore.migrate_shared_capacity(capacity_root, (), [], digest, quiesced=True, inventory_complete=True)
    assert result["state"] == "ready"


def _ready_pool(capacity_root: Path, roots: tuple[Path, ...]) -> None:
    preview = RunStore.capacity_migration_status(capacity_root, roots, [])
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    assert preview["missing_inventory"] == []
    result = RunStore.migrate_shared_capacity(capacity_root, roots, [], digest, quiesced=True, inventory_complete=True)
    assert result["state"] == "ready"


def _git_checkout(path: Path) -> Path:
    _private(path)
    subprocess.run(["git", "init", "-q", os.fspath(path)], check=True)
    return path


def _downgrade_local_index_to_v2(state_root: Path, checkout: Path) -> None:
    store = RunStore(state_root, checkout, SNAPSHOT)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as database:
        database.execute(
            """CREATE TABLE requests_v2 (
                request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
                plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
                snapshot_sha256 TEXT NOT NULL
            )"""
        )
        database.execute(
            """INSERT INTO requests_v2
               SELECT request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256 FROM requests"""
        )
        database.execute("DROP TABLE requests")
        database.execute("ALTER TABLE requests_v2 RENAME TO requests")
        database.execute("DROP TABLE tombstones")
        database.execute("PRAGMA user_version = 2")


def _offline_request(request_id: str) -> dict[str, object]:
    return {
        "schema_version": "cops.operation-request/v1",
        "operation_id": "cops.work.request",
        "request_id": request_id,
        "arguments": {
            "task": "Inspect supplied evidence",
            "artifacts": ["evidence:case-17"],
        },
    }


def _configure_offline_public_store(
    monkeypatch: pytest.MonkeyPatch,
    checkout: Path,
    local_root: Path,
    capacity_root: Path,
) -> None:
    monkeypatch.setattr(lifecycle_module, "_offline_config", lambda: local_root)
    monkeypatch.setattr(lifecycle_module, "_offline_snapshot", lambda: SNAPSHOT)
    monkeypatch.setattr(lifecycle_module, "_capacity_scope_root", lambda: checkout)
    monkeypatch.setattr(lifecycle_module, "_ensure_default_state_dir", lambda: capacity_root)


@pytest.fixture
def imported_offline_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    checkout = _git_checkout(tmp_path / "bound-checkout")
    monkeypatch.chdir(checkout)
    state_parent = _private(tmp_path / "state")
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    capacity_root = _private(state_parent / "cops-operations")
    legacy = RunStore(capacity_root / "offline", lifecycle_module.INSTALLATION_ROOT, SNAPSHOT)
    operation = OfflineOperationsLifecycle()
    delegations = OfflineDelegations()
    request = _offline_request("legacy-work")
    with monkeypatch.context() as old:
        old.setattr(lifecycle_module, "_offline_snapshot", lambda: SNAPSHOT)
        old.setattr(OfflineOperationsLifecycle, "_store", staticmethod(lambda _root, _snapshot: legacy))
        old.setattr(OfflineDelegations, "_store", staticmethod(lambda _root, _snapshot: legacy))
        admitted = operation.create(request, "legacy-key")
        prepared = delegations.prepare({"task": "Review supplied evidence", "scope_ref": "tenant-a"})

    current_snapshot = "c" * 64
    monkeypatch.setattr(lifecycle_module, "_offline_snapshot", lambda: current_snapshot)
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: current_snapshot)
    inventory = tmp_path / "inventory.json"
    inventory.write_text(
        json.dumps(
            [
                {
                    "state_root": os.fspath(legacy.state_root),
                    "checkout_root": os.fspath(legacy.checkout_dir),
                    "capacity_scope": os.fspath(checkout),
                }
            ]
        ),
        encoding="utf-8",
    )
    inventory.chmod(0o600)
    command = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory)]
    assert cli.main(command) == 0
    preview = json.loads(capsys.readouterr().out)["result"]
    assert not preview["missing_inventory"]
    assert (
        cli.main([*command, "--apply", preview["inventory_digest"], "--confirm-quiesced", "--inventory-complete"]) == 0
    )
    assert json.loads(capsys.readouterr().out)["result"]["requests"] == 2
    return checkout, capacity_root, legacy, request, admitted, prepared


def test_imported_offline_namespace_keeps_replay_delegation_and_retention_checkout_scoped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, imported_offline_store
):
    checkout, _, _, request, admitted, prepared = imported_offline_store
    other_checkout = _git_checkout(tmp_path / "other-checkout")
    operation = OfflineOperationsLifecycle()
    delegations = OfflineDelegations()
    run_id = admitted["run_id"]
    peer = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": "tenant-a",
        "notes": ["Reviewed without execution authority."],
    }
    assert operation.status(run_id) == admitted
    assert operation.create(request, "legacy-key") == admitted
    assert operation.recover(run_id) == admitted
    with pytest.raises(OperationsLifecycleError, match="^idempotency_conflict$"):
        operation.create(_offline_request("changed"), "legacy-key")
    with pytest.raises(OperationsLifecycleError, match="^run_integrity_error$"):
        operation.resume(run_id)

    before = "2099-01-01T00:00:00Z"
    assert {plan["scope"] for plan in retention.retire(before, None, [])["plans"]} == {"offline-legacy"}
    operation.create(_offline_request("modern-work"), "modern-key")
    monkeypatch.setattr(orchestration_store, "_MAX_RESERVATIONS", 3)
    with pytest.raises(OperationsLifecycleError, match="^state_capacity_exhausted$"):
        operation.create(_offline_request("new-work"), "new-key")

    monkeypatch.chdir(other_checkout)
    assert operation.create(request, "legacy-key")["run_id"] != run_id
    with pytest.raises(OperationsLifecycleError, match="^run_not_found$"):
        operation.status(run_id)
    with pytest.raises(OperationsLifecycleError, match="^run_not_found$"):
        delegations.accept(prepared["delegation_id"], peer)
    assert {plan["scope"] for plan in retention.retire(before, None, [])["plans"]} == {"offline"}

    monkeypatch.chdir(checkout)
    cancelled = operation.cancel(run_id)
    assert cancelled["state"] == "cancelled"
    assert operation.resume(run_id) == cancelled
    assert operation.create(request, "legacy-key") == cancelled
    accepted = delegations.accept(prepared["delegation_id"], peer)
    assert accepted["state"] == "accepted"
    with pytest.raises(OperationsLifecycleError, match="^delegation_replayed$"):
        delegations.accept(prepared["delegation_id"], peer)

    plans = {plan["scope"]: plan for plan in retention.retire(before, None, [])["plans"]}
    assert plans.keys() == {"offline", "offline-legacy"}
    plan = plans["offline-legacy"]
    assert plan["snapshot_sha256"] == SNAPSHOT
    assert run_id in {item["run_id"] for item in plan["eligible"]}
    assert retention.retire(before, plan["plan_digest"], [])["applied"]
    with pytest.raises(OperationsLifecycleError, match="^idempotency_expired$"):
        operation.create(request, "legacy-key")
    new = operation.create(_offline_request("new-work"), "new-key")
    assert new["run_id"] != run_id
    assert {plan["scope"] for plan in retention.retire(before, None, [])["plans"]} == {"offline", "offline-legacy"}


def test_imported_offline_retirement_can_free_full_scope_after_denied_first_admission(
    monkeypatch: pytest.MonkeyPatch, imported_offline_store
):
    _, _, _, _, admitted, _ = imported_offline_store
    operation = OfflineOperationsLifecycle()
    assert operation.cancel(admitted["run_id"])["state"] == "cancelled"
    monkeypatch.setattr(orchestration_store, "_MAX_RESERVATIONS", 2)
    request = _offline_request("modern-work")
    with pytest.raises(OperationsLifecycleError, match="^state_capacity_exhausted$"):
        operation.create(request, "modern-key")

    before = "2099-01-01T00:00:00Z"
    plans = {plan["scope"]: plan for plan in retention.retire(before, None, [])["plans"]}
    assert not plans["offline"]["eligible"]
    legacy_plan = plans["offline-legacy"]
    assert [item["run_id"] for item in legacy_plan["eligible"]] == [admitted["run_id"]]
    assert retention.retire(before, legacy_plan["plan_digest"], [])["applied"]
    assert operation.create(request, "modern-key")["run_id"] != admitted["run_id"]


def test_imported_offline_status_reads_committed_rows_during_live_rollback_journals(imported_offline_store):
    _, capacity_root, legacy, _, admitted, _ = imported_offline_store
    capacity_index = capacity_root / "reservation-capacity.sqlite3"
    local_index = legacy.state_root / legacy.checkout_key / "reservations.sqlite3"
    with closing(sqlite3.connect(capacity_index)) as capacity, closing(sqlite3.connect(local_index)) as local:
        capacity.execute("BEGIN IMMEDIATE")
        capacity.execute("UPDATE migration SET started_at_ns = started_at_ns + 1")
        local.execute("BEGIN IMMEDIATE")
        local.execute("UPDATE requests SET created_at_ns = created_at_ns + 1")
        assert capacity_index.with_name(capacity_index.name + "-journal").exists()
        assert local_index.with_name(local_index.name + "-journal").exists()
        assert OfflineOperationsLifecycle().status(admitted["run_id"]) == admitted


@pytest.mark.skipif(os.name != "posix", reason="deterministic SIGKILL rollback-journal fixture requires POSIX")
def test_imported_offline_status_recovers_hot_local_rollback_journal(capsys, imported_offline_store):
    _, _, legacy, _, admitted, _ = imported_offline_store
    local_index = legacy.state_root / legacy.checkout_key / "reservations.sqlite3"
    journal = _leave_hot_rollback_journal(local_index, schema="local")
    interrupted = (local_index.read_bytes(), journal.read_bytes())

    assert cli.main(["state", "retire", "--before", "2099-01-01T00:00:00Z"]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}
    assert (local_index.read_bytes(), journal.read_bytes()) == interrupted

    assert OfflineOperationsLifecycle().status(admitted["run_id"]) == admitted
    assert not journal.exists()
    with closing(sqlite3.connect(local_index.as_uri() + "?mode=ro", uri=True)) as database:
        assert database.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (0,)


@pytest.fixture
def imported_nested_operations(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    checkout = _git_checkout(tmp_path / "operations-checkout")
    invocation_root = _private(checkout / "nested")
    monkeypatch.chdir(invocation_root)
    state_parent = _private(tmp_path / "state")
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    legacy_root = operations._state_dir()
    admitted = OperationsLifecycle(Path.cwd(), legacy_root).start(logging_review.OPERATION, "legacy", REQUEST_TEXT)

    _migrate_public_history(tmp_path, capsys, checkout, invocation_root, legacy_root)
    return checkout, invocation_root, legacy_root, admitted


def _migrate_public_history(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], checkout: Path, invocation_root: Path, state_root: Path
) -> None:
    inventory = tmp_path / "public-inventory.json"
    inventory.write_text(
        json.dumps(
            [
                {
                    "state_root": os.fspath(state_root),
                    "checkout_root": os.fspath(invocation_root),
                    "capacity_scope": os.fspath(checkout),
                }
            ]
        ),
        encoding="utf-8",
    )
    inventory.chmod(0o600)
    command = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory)]
    assert cli.main(command) == 0
    preview = json.loads(capsys.readouterr().out)["result"]
    assert preview["missing_inventory"] == []
    assert (
        cli.main([*command, "--apply", preview["inventory_digest"], "--confirm-quiesced", "--inventory-complete"]) == 0
    )
    assert json.loads(capsys.readouterr().out)["result"]["requests"] == 1


def _operations_start(request_id: str) -> dict[str, object]:
    return operations.execute(
        "start",
        {
            "schema_version": "cops.operations-start-request/v1",
            "operation": logging_review.OPERATION,
            "request_id": request_id,
            "request_text": REQUEST_TEXT,
        },
    )


def test_imported_nested_operations_route_only_exact_cwd_and_share_git_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, imported_nested_operations
):
    checkout, invocation_root, legacy_root, admitted = imported_nested_operations
    run_id = admitted["run_id"]
    status = {"schema_version": "cops.operations-status-request/v1", "run_id": run_id}
    assert operations.execute("status", status)["result"] == admitted
    assert _operations_start("legacy")["result"] == admitted

    current = _operations_start("current")["result"]
    assert current["run_id"] != run_id
    monkeypatch.setattr(orchestration_store, "_MAX_RESERVATIONS", 2)
    assert _operations_start("overflow") == operations.error_response("conflict")

    monkeypatch.chdir(_private(checkout / "sibling"))
    assert operations.execute("status", status) == operations.error_response("not_found")
    assert _operations_start("current")["result"] == current
    before = "2099-01-01T00:00:00Z"
    assert {plan["scope"] for plan in retention.retire(before, None, [])["plans"]} == {"operations"}

    other_checkout = _git_checkout(tmp_path / "other-operations-checkout")
    monkeypatch.chdir(_private(other_checkout / "nested"))
    assert _operations_start("legacy")["result"]["run_id"] != run_id
    assert operations.execute("status", status) == operations.error_response("not_found")
    assert {plan["scope"] for plan in retention.retire(before, None, [])["plans"]} == {"operations"}

    monkeypatch.chdir(invocation_root)
    cancelled = operations.execute(
        "cancel",
        {
            "schema_version": "cops.operations-cancel-request/v1",
            "run_id": run_id,
            "expected_version": admitted["version"],
        },
    )["result"]
    assert cancelled["status"] == "cancelled"
    old_snapshot = logging_review.snapshot_sha256()
    monkeypatch.setattr(logging_review, "snapshot_sha256", lambda: "c" * 64)
    plans = {plan["scope"]: plan for plan in retention.retire(before, None, [])["plans"]}
    assert plans.keys() == {"operations", "operations-legacy"}
    legacy_plan = plans["operations-legacy"]
    assert legacy_plan["snapshot_sha256"] == old_snapshot
    assert [item["run_id"] for item in legacy_plan["eligible"]] == [run_id]
    assert retention.retire(before, legacy_plan["plan_digest"], [])["applied"]
    assert _operations_start("legacy") == operations.error_response("idempotency_expired")
    assert _operations_start("overflow")["ok"] is True
    with closing(sqlite3.connect(legacy_root / "reservation-capacity.sqlite3")) as pool:
        counts = sorted(
            row[0]
            for row in pool.execute(
                "SELECT COUNT(*) FROM requests JOIN stores USING (store_key) GROUP BY capacity_scope_key"
            )
        )
    assert counts == [1, 2]


def test_imported_nested_operations_runtime_drift_fences_replay_and_mutation(
    monkeypatch: pytest.MonkeyPatch, imported_nested_operations
):
    _, _, legacy_root, admitted = imported_nested_operations
    run_id = admitted["run_id"]
    status = {"schema_version": "cops.operations-status-request/v1", "run_id": run_id}
    with monkeypatch.context() as changed:
        changed.setattr(logging_review, "snapshot_sha256", lambda: "c" * 64)
        assert _operations_start("legacy") == operations.error_response("conflict")
        assert operations.execute("status", status) == operations.error_response("integrity_error")
        assert operations.execute(
            "cancel",
            {
                "schema_version": "cops.operations-cancel-request/v1",
                "run_id": run_id,
                "expected_version": admitted["version"],
            },
        ) == operations.error_response("integrity_error")
        with closing(sqlite3.connect(legacy_root / "reservation-capacity.sqlite3")) as pool:
            assert pool.execute("SELECT request_id, run_id FROM requests").fetchall() == [("legacy", run_id)]
    assert operations.execute("status", status)["result"] == admitted


@pytest.fixture
def imported_nested_triad(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    checkout = _git_checkout(tmp_path / "triad-checkout")
    invocation_root = _private(checkout / "nested")
    monkeypatch.chdir(invocation_root)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(_private(tmp_path / "state")))
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    monkeypatch.setattr(triad_operations, "_snapshot_sha256", lambda: SNAPSHOT)
    state_root = triad_operations._state_dir()
    admitted = TriadWorkflow(RunStore(state_root, invocation_root, SNAPSHOT)).start_idempotent("legacy", PLAN, False)
    _migrate_public_history(tmp_path, capsys, checkout, invocation_root, state_root)
    return checkout, invocation_root, admitted


def _triad_start(request_id: str, *, critical: bool = False) -> dict[str, object]:
    return triad_operations.execute(
        "start",
        {
            "schema_version": "cops.triad-start-request/v1",
            "request_id": request_id,
            "plan_sha256": PLAN,
            "critical": critical,
        },
    )


def _triad_status(run_id: str) -> dict[str, object]:
    return triad_operations.execute("status", {"schema_version": "cops.triad-status-request/v1", "run_id": run_id})


def _triad_advance(state: dict) -> dict[str, object]:
    return triad_operations.execute(
        "advance",
        {
            "schema_version": "cops.triad-advance-request/v1",
            "run_id": state["run_id"],
            "expected_version": state["version"],
            "evidence_json": json.dumps(
                {
                    "schema_version": "cops.triad-result/v1",
                    "run_id": state["run_id"],
                    "plan_sha256": state["plan_sha256"],
                    "handoff_id": "review-result",
                    "predecessor_handoff_id": state["predecessor_handoff_id"],
                    "role": state["expected_role"],
                    "revision": state["revision"],
                    "material_objection": False,
                    "authorization_expansion": False,
                    "objections": [],
                }
            ),
        },
    )


def test_imported_nested_triad_routes_only_exact_cwd_and_shares_git_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, imported_nested_triad
):
    checkout, invocation_root, admitted = imported_nested_triad
    run_id = admitted["run_id"]
    assert _triad_status(run_id)["result"] == admitted
    assert _triad_start("legacy")["result"] == admitted
    assert _triad_start("legacy", critical=True) == triad_operations.error_response("conflict")

    current = _triad_start("current")["result"]
    monkeypatch.setattr(orchestration_store, "_MAX_RESERVATIONS", 2)
    assert _triad_start("overflow") == triad_operations.error_response("conflict")

    monkeypatch.chdir(_private(checkout / "sibling"))
    assert _triad_status(run_id) == triad_operations.error_response("not_found")
    assert _triad_advance(admitted) == triad_operations.error_response("not_found")
    assert _triad_start("current")["result"] == current
    assert _triad_start("legacy") == triad_operations.error_response("conflict")

    unrelated = _git_checkout(tmp_path / "other-triad-checkout")
    monkeypatch.chdir(_private(unrelated / "nested"))
    assert _triad_start("legacy")["result"]["run_id"] != run_id
    assert _triad_status(run_id) == triad_operations.error_response("not_found")

    monkeypatch.chdir(invocation_root)
    completed = _triad_advance(admitted)["result"]
    assert completed["status"] == "complete"
    assert _triad_status(run_id)["result"] == completed
    assert _triad_start("legacy")["result"] == completed


def test_imported_nested_triad_snapshot_drift_fails_closed_and_retirement_expires_key(
    monkeypatch: pytest.MonkeyPatch, imported_nested_triad
):
    checkout, invocation_root, admitted = imported_nested_triad
    run_id = admitted["run_id"]
    monkeypatch.setattr(triad_operations, "_snapshot_sha256", lambda: "c" * 64)
    monkeypatch.setattr(orchestration_store, "_MAX_RESERVATIONS", 1)
    assert _triad_start("legacy") == triad_operations.error_response("integrity_error")
    assert _triad_status(run_id) == triad_operations.error_response("integrity_error")
    assert _triad_advance(admitted) == triad_operations.error_response("integrity_error")

    before = "2099-01-01T00:00:00Z"
    monkeypatch.chdir(_private(checkout / "sibling"))
    assert retention.retire(before, None, [])["plans"] == []

    monkeypatch.chdir(invocation_root)
    assert _triad_start("next") == triad_operations.error_response("conflict")
    with monkeypatch.context() as original:
        original.setattr(triad_operations, "_snapshot_sha256", lambda: SNAPSHOT)
        assert _triad_status(run_id)["result"] == admitted
        assert _triad_advance(admitted)["result"]["status"] == "complete"

    plans = {plan["scope"]: plan for plan in retention.retire(before, None, [])["plans"]}
    assert plans.keys() == {"triad", "triad-legacy"}
    assert plans["triad"]["eligible"] == []
    plan = plans["triad-legacy"]
    assert plan["snapshot_sha256"] == SNAPSHOT
    assert [item["run_id"] for item in plan["eligible"]] == [run_id]
    assert retention.retire(before, plan["plan_digest"], [])["applied"]
    assert _triad_start("legacy") == triad_operations.error_response("idempotency_expired")
    assert _triad_start("next")["ok"] is True


def test_triad_status_recovers_shared_capacity_while_preview_preserves_it(monkeypatch, tmp_path):
    checkout = _git_checkout(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    capacity_root = state_parent / "cops-operations"
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    monkeypatch.setattr(triad_operations, "_snapshot_sha256", lambda: SNAPSHOT)
    _ready_empty_pool(capacity_root)
    admitted = _triad_start("recover-capacity")["result"]
    run_id = admitted["run_id"]
    database = capacity_root / "reservation-capacity.sqlite3"
    journal = _leave_hot_rollback_journal(database, schema="capacity")
    before = _tree(state_parent)
    preview_store = RunStore(
        triad_operations._state_dir(),
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
        recover_reads=False,
    )

    with pytest.raises(RunStoreBusy):
        TriadWorkflow(preview_store).resume(run_id)

    assert _tree(state_parent) == before
    assert _triad_status(run_id)["result"] == admitted
    assert not journal.exists()
    assert _triad_advance(admitted)["result"]["status"] == "complete"


def test_unmocked_public_surfaces_share_checkout_capacity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Four production entry points share 64 slots without merging checkouts."""

    checkout_a = _git_checkout(tmp_path / "checkout-a")
    checkout_b = _git_checkout(tmp_path / "checkout-b")
    state_parent = _private(tmp_path / "state")
    capacity_root = _private(state_parent / "cops-operations")
    operations_root = _private(state_parent / "operations-runs")
    offline_root = _private(state_parent / "offline-runs")
    triad_root = _private(state_parent / "cops-triad")
    _ready_pool(capacity_root, (operations_root, offline_root, triad_root))
    monkeypatch.setattr(lifecycle_module, "_ensure_default_state_dir", lambda: capacity_root)
    monkeypatch.setattr(lifecycle_module, "_offline_config", lambda: offline_root)
    monkeypatch.setattr(lifecycle_module, "_offline_snapshot", lambda: SNAPSHOT)
    monkeypatch.setattr(operations, "_state_dir", lambda: operations_root)
    monkeypatch.setattr(triad_operations, "_state_dir", lambda: triad_root)
    monkeypatch.setattr(triad_operations, "_snapshot_sha256", lambda: SNAPSHOT)
    subdir = _private(checkout_a / "nested")
    monkeypatch.chdir(subdir)
    assert lifecycle_module._capacity_scope_root() == checkout_a

    saved_operations: dict[str, dict[str, object]] = {}
    saved_offline: dict[str, dict[str, object]] = {}
    saved_triad: dict[str, dict[str, object]] = {}
    for index in range(16):
        operations_key = f"operations:{index}"
        operations_response = operations.execute(
            "start",
            {
                "schema_version": "cops.operations-start-request/v1",
                "operation": logging_review.OPERATION,
                "request_id": operations_key,
                "request_text": REQUEST_TEXT,
            },
        )
        assert operations_response["ok"] is True, operations_response
        saved_operations[operations_key] = operations_response["result"]

        offline_key = f"offline:{index}"
        saved_offline[offline_key] = OfflineOperationsLifecycle().create(_offline_request(offline_key), offline_key)

        # Delegation prepare intentionally has no caller-supplied idempotency key.
        # Exercise it once per slot, but do not pretend a retry contract exists.
        OfflineDelegations().prepare({"task": f"Review supplied evidence {index}", "scope_ref": "tenant-a"})

        triad_key = f"triad:{index}"
        triad_response = triad_operations.execute(
            "start",
            {
                "schema_version": "cops.triad-start-request/v1",
                "request_id": triad_key,
                "plan_sha256": PLAN,
                "critical": False,
            },
        )
        assert triad_response["ok"] is True, triad_response
        saved_triad[triad_key] = triad_response["result"]

    overflow = triad_operations.execute(
        "start",
        {
            "schema_version": "cops.triad-start-request/v1",
            "request_id": "triad:overflow",
            "plan_sha256": PLAN,
            "critical": False,
        },
    )
    assert overflow == triad_operations.error_response("conflict")
    assert os.fspath(checkout_a) not in json.dumps(overflow)
    assert os.fspath(state_parent) not in json.dumps(overflow)

    operations_key, operations_state = next(iter(saved_operations.items()))
    operations_retry = operations.execute(
        "start",
        {
            "schema_version": "cops.operations-start-request/v1",
            "operation": logging_review.OPERATION,
            "request_id": operations_key,
            "request_text": REQUEST_TEXT,
        },
    )
    assert operations_retry["result"]["run_id"] == operations_state["run_id"]
    offline_key, offline_state = next(iter(saved_offline.items()))
    assert (
        OfflineOperationsLifecycle().create(_offline_request(offline_key), offline_key)["run_id"]
        == offline_state["run_id"]
    )
    triad_key, triad_state = next(iter(saved_triad.items()))
    triad_retry = triad_operations.execute(
        "start",
        {
            "schema_version": "cops.triad-start-request/v1",
            "request_id": triad_key,
            "plan_sha256": PLAN,
            "critical": False,
        },
    )
    assert triad_retry["result"]["run_id"] == triad_state["run_id"]

    monkeypatch.chdir(checkout_b)
    independent = triad_operations.execute(
        "start",
        {
            "schema_version": "cops.triad-start-request/v1",
            "request_id": "triad:other-checkout",
            "plan_sha256": PLAN,
            "critical": False,
        },
    )
    assert independent["ok"] is True, independent
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as database:
        counts = sorted(
            row[0]
            for row in database.execute(
                "SELECT COUNT(*) FROM requests JOIN stores USING (store_key) GROUP BY capacity_scope_key"
            )
        )
    assert counts == [1, 64]


def test_public_lifecycle_mutation_refuses_omitted_legacy_store_without_writes(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    local_root = state_parent / "forgotten"
    capacity_root = _private(state_parent / "capacity")
    legacy = OperationsLifecycle(checkout, local_root)
    run = legacy.start(logging_review.OPERATION, "forgotten-request", REQUEST_TEXT)
    _downgrade_local_index_to_v2(local_root, checkout)
    _ready_empty_pool(capacity_root)
    before = _tree(state_parent)

    pooled = OperationsLifecycle(checkout, local_root, capacity_root=capacity_root, capacity_scope=checkout)
    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared|store"):
        pooled.cancel(run["run_id"], run["version"])

    assert _tree(state_parent) == before
    assert legacy.status(run["run_id"])["status"] == "ready"


def test_direct_append_refuses_omitted_legacy_store_without_writes(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    local_root = state_parent / "forgotten"
    capacity_root = _private(state_parent / "capacity")
    legacy = RunStore(local_root, checkout, SNAPSHOT)
    run = legacy.create_run_idempotent(
        "forgotten-request",
        PLAN,
        b'{"policy":1}',
        HANDOFF,
        lambda run_id: ('{"run_id":"' + run_id + '"}').encode(),
    )
    _downgrade_local_index_to_v2(local_root, checkout)
    _ready_empty_pool(capacity_root)
    before = _tree(state_parent)

    pooled = RunStore(
        local_root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared|store"):
        pooled.append_transition(
            run["run_id"],
            run["version"],
            {"handoff_id": "next", "from_actor": "runtime", "to_actor": "reviewer"},
            b'{"event":"next"}',
        )

    assert _tree(state_parent) == before


def test_triad_submit_refuses_omitted_legacy_store_without_writes(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    local_root = state_parent / "forgotten-triad"
    capacity_root = _private(state_parent / "capacity")
    legacy = TriadWorkflow(RunStore(local_root, checkout, SNAPSHOT))
    state = legacy.start_idempotent("forgotten-triad", PLAN, critical=False)
    _downgrade_local_index_to_v2(local_root, checkout)
    _ready_empty_pool(capacity_root)
    before = _tree(state_parent)
    evidence = json.dumps(
        {
            "schema_version": "cops.triad-result/v1",
            "run_id": state["run_id"],
            "plan_sha256": state["plan_sha256"],
            "handoff_id": "primary-0",
            "predecessor_handoff_id": state["predecessor_handoff_id"],
            "role": state["expected_role"],
            "revision": state["revision"],
            "material_objection": False,
            "authorization_expansion": False,
            "objections": [],
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    pooled = TriadWorkflow(
        RunStore(
            local_root,
            checkout,
            SNAPSHOT,
            capacity_root=capacity_root,
            capacity_scope=checkout,
        )
    )

    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared|store"):
        pooled.submit(state["run_id"], state["version"], state["expected_role"], evidence)

    assert _tree(state_parent) == before


def test_offline_resume_refuses_omitted_legacy_store_without_writes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    local_root = state_parent / "forgotten-offline"
    capacity_root = _private(state_parent / "capacity")
    _configure_offline_public_store(monkeypatch, checkout, local_root, capacity_root)
    legacy_store = RunStore(local_root, checkout, SNAPSHOT)
    with monkeypatch.context() as create_context:
        create_context.setattr(
            OfflineOperationsLifecycle,
            "_store",
            staticmethod(lambda _state_dir, _snapshot: legacy_store),
        )
        state = OfflineOperationsLifecycle().create(_offline_request("forgotten-offline"), "forgotten-offline")
    _downgrade_local_index_to_v2(local_root, checkout)
    _ready_empty_pool(capacity_root)
    before = _tree(state_parent)

    with pytest.raises(
        OperationsLifecycleError,
        match="capacity|migration|shared|store|conflict|integrity",
    ):
        OfflineOperationsLifecycle().resume(state["run_id"])

    assert _tree(state_parent) == before


def test_delegation_accept_refuses_omitted_legacy_store_without_writes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    local_root = state_parent / "forgotten-delegation"
    capacity_root = _private(state_parent / "capacity")
    _configure_offline_public_store(monkeypatch, checkout, local_root, capacity_root)
    legacy_store = RunStore(local_root, checkout, SNAPSHOT)
    with monkeypatch.context() as create_context:
        create_context.setattr(
            OfflineDelegations,
            "_store",
            staticmethod(lambda _state_dir, _snapshot: legacy_store),
        )
        prepared = OfflineDelegations().prepare({"task": "Review supplied evidence", "scope_ref": "tenant-a"})
    _downgrade_local_index_to_v2(local_root, checkout)
    _ready_empty_pool(capacity_root)
    before = _tree(state_parent)
    peer_response = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": "tenant-a",
        "notes": ["Reviewed without execution authority."],
    }

    with pytest.raises(
        OperationsLifecycleError,
        match="capacity|migration|shared|store|conflict|integrity",
    ):
        OfflineDelegations().accept(prepared["delegation_id"], peer_response)

    assert _tree(state_parent) == before


def test_public_retention_apply_refuses_omitted_legacy_store_without_writes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    state_root = state_parent / "cops-operations"
    legacy = OperationsLifecycle(checkout, state_root)
    legacy.start(logging_review.OPERATION, "forgotten-retirement", REQUEST_TEXT)
    _downgrade_local_index_to_v2(state_root, checkout)
    _ready_empty_pool(state_root)
    before = _tree(state_parent)
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    monkeypatch.setattr(retention, "_offline_state_root", lambda: tmp_path / "absent-offline")
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: "f" * 64)

    assert cli.main(["state", "retire", "--before", "2999-01-01T00:00:00Z", "--apply", "d" * 64]) == 1
    assert '"ok": false' in capsys.readouterr().out
    assert _tree(state_parent) == before


def test_capacity_bound_triad_start_requires_pool_before_creating_run(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    capacity_root = _private(state_parent / "capacity")
    store = RunStore(
        state_parent / "triad",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    before = _tree(state_parent)

    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared"):
        TriadWorkflow(store).start(PLAN, critical=False)

    assert _tree(state_parent) == before


def test_capacity_bound_triad_start_refuses_ready_empty_pool_without_writes(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    capacity_root = _private(state_parent / "capacity")
    _ready_empty_pool(capacity_root)
    store = RunStore(
        state_parent / "triad",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    before = _tree(state_parent)

    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared"):
        TriadWorkflow(store).start(PLAN, critical=False)

    assert _tree(state_parent) == before


def test_capacity_bound_triad_start_refuses_full_ready_pool_without_writes(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_parent = _private(tmp_path / "state")
    capacity_root = _private(state_parent / "capacity")
    _ready_empty_pool(capacity_root)
    store = RunStore(
        state_parent / "triad",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    workflow = TriadWorkflow(store)
    for index in range(64):
        workflow.start_idempotent(f"triad:{index}", PLAN, critical=False)
    before = _tree(state_parent)

    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared"):
        workflow.start(PLAN, critical=False)

    assert _tree(state_parent) == before


def test_legacy_unbound_triad_start_remains_available(tmp_path):
    checkout = _private(tmp_path / "checkout")
    store = RunStore(tmp_path / "triad", checkout, SNAPSHOT)
    run = TriadWorkflow(store).start(PLAN, critical=False)
    assert run["version"] == 1
    assert TriadWorkflow(store).resume(run["run_id"]) == run
