"""Public retention acceptance for the checkout-wide reservation capacity pool."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from cops import cli
from cops import operations as public_operations
from cops import operations_lifecycle as lifecycle_module
from cops import operations_security_logging as logging_review
from cops import orchestration_retention as retention
from cops.operations_lifecycle import OfflineDelegations, OperationsLifecycle
from cops.orchestration_store import RunConflict, RunStore

_BEFORE = "2999-01-01T00:00:00Z"
_REQUEST_TEXT = "Review both bundled logging examples and recommend what to log in production."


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


def _request(request_id: str) -> dict[str, str]:
    return {
        "schema_version": "cops.operations-start-request/v1",
        "operation": logging_review.OPERATION,
        "request_id": request_id,
        "request_text": _REQUEST_TEXT,
    }


def _legacy_runs(state_root: Path, checkout: Path, count: int) -> None:
    lifecycle = OperationsLifecycle(checkout, state_root)
    for index in range(count):
        state = lifecycle.start(logging_review.OPERATION, f"legacy-{index}", _REQUEST_TEXT)
        if index == 0:
            cancelled = lifecycle.cancel(state["run_id"], state["version"])
            assert cancelled["status"] == "cancelled"


def _downgrade_reservations_to_v2(state_root: Path, checkout: Path) -> None:
    store = RunStore(state_root, checkout, "f" * 64)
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
        database.commit()


def _migrate(state_root: Path, checkout: Path) -> None:
    default_roots = (state_root, state_root / "offline", state_root.parent / "cops-triad")
    inventory = [
        {
            "state_root": os.fspath(state_root),
            "checkout_root": os.fspath(checkout),
            "capacity_scope": os.fspath(checkout),
        }
    ]
    preview = RunStore.capacity_migration_status(state_root, default_roots, inventory)
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    result = RunStore.migrate_shared_capacity(
        state_root,
        default_roots,
        inventory,
        digest,
        quiesced=True,
        inventory_complete=True,
    )
    assert result["state"] == "ready"


def _migrate_empty(capacity_root: Path) -> None:
    default_roots = (capacity_root, capacity_root / "offline", capacity_root.parent / "cops-triad")
    preview = RunStore.capacity_migration_status(capacity_root, default_roots, [])
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    result = RunStore.migrate_shared_capacity(
        capacity_root,
        default_roots,
        [],
        digest,
        quiesced=True,
        inventory_complete=True,
    )
    assert result["state"] == "ready"


def _operations_plan(capsys) -> dict[str, object]:
    assert cli.main(["state", "retire", "--before", _BEFORE]) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    return next(plan for plan in result["plans"] if plan["scope"] == "operations")


def _configure_public_retention(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    monkeypatch.setattr(retention, "_offline_state_root", lambda: tmp_path / "absent-offline")
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: "f" * 64)
    return checkout, state_parent / "cops-operations"


def test_public_retention_releases_one_full_shared_capacity_slot(monkeypatch, tmp_path, capsys):
    checkout, state_root = _configure_public_retention(monkeypatch, tmp_path)
    _legacy_runs(state_root, checkout, 64)
    _migrate(state_root, checkout)

    plan = _operations_plan(capsys)
    assert [(item["request_id"], item["state"]) for item in plan["eligible"]] == [("legacy-0", "cancelled")]

    assert (
        cli.main(
            [
                "state",
                "retire",
                "--before",
                _BEFORE,
                "--apply",
                str(plan["plan_digest"]),
            ]
        )
        == 0
    )
    applied = json.loads(capsys.readouterr().out)["result"]
    assert applied["retired"] == 1

    admitted = public_operations.execute("cops_start", _request("replacement"))
    assert admitted["ok"] is True
    assert admitted["result"]["status"] == "ready"


def test_operator_retry_publishes_durable_local_tombstone(monkeypatch, tmp_path, capsys):
    checkout, state_root = _configure_public_retention(monkeypatch, tmp_path)
    _legacy_runs(state_root, checkout, 64)
    _migrate(state_root, checkout)
    plan = _operations_plan(capsys)
    digest = str(plan["plan_digest"])
    request, run_id = plan["eligible"][0]["request_id"], plan["eligible"][0]["run_id"]
    command = ["state", "retire", "--before", _BEFORE, "--apply", digest]

    def lose_retirement_process(_store, checkpoint, retired_run_id):
        if checkpoint == "local_retired":
            assert retired_run_id == run_id
            raise RuntimeError("interrupted after local tombstone")

    with monkeypatch.context() as crash:
        crash.setattr(RunStore, "_capacity_checkpoint", lose_retirement_process)
        with pytest.raises(RuntimeError, match="interrupted after local tombstone"):
            cli.main(command)

    store = RunStore(state_root, checkout, "f" * 64)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as local:
        tombstone = local.execute(
            "SELECT run_id, retired_at_ns, retirement_digest FROM tombstones WHERE request_id = ?", (request,)
        ).fetchone()
    assert tombstone is not None and (tombstone[0], tombstone[2]) == (run_id, digest)
    pool = state_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(pool) as shared:
        assert shared.execute(
            "SELECT run_id, state, retirement_digest FROM requests WHERE request_id = ?", (request,)
        ).fetchone() == (run_id, "retiring", digest)
        shared.execute("UPDATE requests SET retirement_digest = ? WHERE request_id = ?", ("0" * 64, request))

    assert cli.main(command) == 1
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}
    with sqlite3.connect(pool) as shared:
        assert shared.execute("SELECT 1 FROM tombstones WHERE request_id = ?", (request,)).fetchone() is None
        shared.execute("UPDATE requests SET retirement_digest = ? WHERE request_id = ?", (digest, request))

    assert cli.main(command) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["schema_version"] == "cops.retention-recovery/v1"
    assert result["retired"] == 1
    with sqlite3.connect(pool) as shared:
        assert shared.execute("SELECT 1 FROM requests WHERE request_id = ?", (request,)).fetchone() is None
        assert (
            shared.execute(
                "SELECT run_id, retired_at_ns, retirement_digest FROM tombstones WHERE request_id = ?", (request,)
            ).fetchone()
            == tombstone
        )
    assert cli.main(command) == 0
    assert json.loads(capsys.readouterr().out)["result"] == result
    assert public_operations.execute("cops_start", _request("replacement-after-retry"))["ok"] is True


def test_operator_retry_recovers_shared_intent_after_unrelated_plan_changes(monkeypatch, tmp_path, capsys):
    checkout, state_root = _configure_public_retention(monkeypatch, tmp_path)
    _legacy_runs(state_root, checkout, 1)
    _migrate(state_root, checkout)
    plan = _operations_plan(capsys)
    digest = str(plan["plan_digest"])
    [candidate] = plan["eligible"]
    request, run_id = candidate["request_id"], candidate["run_id"]
    command = ["state", "retire", "--before", _BEFORE, "--apply", digest]

    def interrupt_after_shared_intent(_store, checkpoint, retired_run_id):
        if checkpoint == "retiring":
            assert retired_run_id == run_id
            raise RuntimeError("interrupted after shared retirement intent")

    with monkeypatch.context() as crash:
        crash.setattr(RunStore, "_capacity_checkpoint", interrupt_after_shared_intent)
        with pytest.raises(RuntimeError, match="interrupted after shared retirement intent"):
            cli.main(command)

    store = RunStore(state_root, checkout, "f" * 64)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as local:
        assert local.execute(
            "SELECT retention_state, retention_digest FROM requests WHERE request_id = ?", (request,)
        ).fetchone() == ("active", None)
    pool = state_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(pool) as shared:
        intent = shared.execute(
            "SELECT store_key, run_id, state, retirement_digest FROM requests WHERE request_id = ?", (request,)
        ).fetchone()
    assert intent is not None and intent[1:] == (run_id, "retiring", digest)

    unrelated = public_operations.execute("cops_start", _request("unrelated"))
    assert unrelated["ok"] is True
    cancelled = public_operations.execute(
        "cops_cancel",
        {
            "schema_version": "cops.operations-cancel-request/v1",
            "run_id": unrelated["result"]["run_id"],
            "expected_version": unrelated["result"]["version"],
        },
    )
    assert cancelled["ok"] is True
    assert cancelled["result"]["status"] == "cancelled"
    before = _tree(state_root)
    assert _operations_plan(capsys)["plan_digest"] != digest
    assert cli.main([*command[:-1], "0" * 64]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "invalid_retention_request"}, "ok": False}
    assert _tree(state_root) == before

    assert cli.main(command) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["schema_version"] == "cops.retention-recovery/v1"
    assert result["retired"] == 1
    with sqlite3.connect(registry) as local:
        tombstone = local.execute(
            "SELECT run_id, retired_at_ns, retirement_digest FROM tombstones WHERE request_id = ?", (request,)
        ).fetchone()
    assert tombstone is not None and (tombstone[0], tombstone[2]) == (run_id, digest)
    with sqlite3.connect(pool) as shared:
        assert (
            shared.execute(
                "SELECT run_id, retired_at_ns, retirement_digest FROM tombstones WHERE store_key = ? AND request_id = ?",
                (intent[0], request),
            ).fetchone()
            == tombstone
        )
        assert shared.execute(
            "SELECT request_id, state, retirement_digest FROM requests ORDER BY request_id"
        ).fetchall() == [("unrelated", "active", None)]
    assert [item["request_id"] for item in _operations_plan(capsys)["eligible"]] == ["unrelated"]
    assert cli.main(command) == 0
    assert json.loads(capsys.readouterr().out)["result"] == result


def test_operator_recovery_finishes_only_candidates_with_durable_intent(monkeypatch, tmp_path, capsys):
    checkout, state_root = _configure_public_retention(monkeypatch, tmp_path)
    _legacy_runs(state_root, checkout, 1)
    lifecycle = OperationsLifecycle(checkout, state_root)
    second = lifecycle.start(logging_review.OPERATION, "second-candidate", _REQUEST_TEXT)
    assert lifecycle.cancel(second["run_id"], second["version"])["status"] == "cancelled"
    before_migration = _tree(state_root)
    unbound = RunStore(state_root, checkout, "f" * 64)
    assert unbound.retirement_progress("0" * 64) == {"retired": 0, "pending": [], "tombstones": []}
    assert _tree(state_root) == before_migration
    _migrate(state_root, checkout)
    plan = _operations_plan(capsys)
    digest = str(plan["plan_digest"])
    candidates = plan["eligible"]
    assert [item["request_id"] for item in candidates] == ["legacy-0", "second-candidate"]
    first = candidates[0]
    snapshot = str(plan["snapshot_sha256"])
    store = RunStore(
        state_root,
        checkout,
        snapshot,
        capacity_root=state_root,
        capacity_scope=checkout,
    )

    def interrupt_after_first_intent(_store, checkpoint, retired_run_id):
        if checkpoint == "retiring":
            assert retired_run_id == first["run_id"]
            raise RuntimeError("interrupted after first retirement intent")

    with monkeypatch.context() as crash:
        crash.setattr(RunStore, "_capacity_checkpoint", interrupt_after_first_intent)
        with pytest.raises(RuntimeError, match="interrupted after first retirement intent"):
            store.retire_reservations(digest, [first])

    reopened = RunStore(state_root, checkout, snapshot)
    assert [item["request_id"] for item in reopened.retirement_progress(digest)["pending"]] == ["legacy-0"]
    before = _tree(state_root)
    with pytest.raises(RunConflict, match="shared retirement plan changed"):
        reopened.retire_reservations(digest, candidates, recovering=True)
    assert _tree(state_root) == before

    assert cli.main(["state", "retire", "--before", _BEFORE, "--apply", digest]) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["schema_version"] == "cops.retention-recovery/v1"
    assert result["retired"] == 1
    with sqlite3.connect(state_root / "reservation-capacity.sqlite3") as shared:
        assert shared.execute("SELECT request_id, state, retirement_digest FROM requests").fetchall() == [
            ("second-candidate", "active", None)
        ]
    assert [item["request_id"] for item in _operations_plan(capsys)["eligible"]] == ["second-candidate"]


def test_public_retention_requires_migration_before_local_mutation(monkeypatch, tmp_path, capsys):
    checkout, state_root = _configure_public_retention(monkeypatch, tmp_path)
    _legacy_runs(state_root, checkout, 1)
    before = _tree(state_root)

    assert cli.main(["state", "retire", "--before", _BEFORE]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "integrity_error"}, "ok": False}
    assert _tree(state_root) == before
    assert not (state_root / "reservation-capacity.sqlite3").exists()


def test_public_retention_apply_preflight_does_not_migrate_legacy_local_index(monkeypatch, tmp_path, capsys):
    checkout, state_root = _configure_public_retention(monkeypatch, tmp_path)
    _legacy_runs(state_root, checkout, 1)
    _downgrade_reservations_to_v2(state_root, checkout)
    before = _tree(state_root)

    assert (
        cli.main(
            [
                "state",
                "retire",
                "--before",
                _BEFORE,
                "--apply",
                "a" * 64,
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}
    assert _tree(state_root) == before
    assert not (state_root / "reservation-capacity.sqlite3").exists()


def test_public_retention_apply_requires_existing_ready_pool_before_local_mutation(monkeypatch, tmp_path, capsys):
    checkout, state_root = _configure_public_retention(monkeypatch, tmp_path)
    _legacy_runs(state_root, checkout, 1)
    _migrate(state_root, checkout)
    plan = _operations_plan(capsys)
    pool = state_root / "reservation-capacity.sqlite3"
    pool.unlink()
    before = _tree(state_root)

    assert (
        cli.main(
            [
                "state",
                "retire",
                "--before",
                _BEFORE,
                "--apply",
                str(plan["plan_digest"]),
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}
    assert _tree(state_root) == before


def test_public_retention_discovers_offline_store_by_authenticated_checkout_scope(monkeypatch, tmp_path, capsys):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    offline_root = tmp_path / "offline"
    offline_root.mkdir(mode=0o700)
    capacity_root = state_parent / "cops-operations"
    snapshot = "f" * 64
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    monkeypatch.setattr(lifecycle_module, "_offline_config", lambda: offline_root)
    monkeypatch.setattr(lifecycle_module, "_offline_snapshot", lambda: snapshot)
    monkeypatch.setattr(retention, "_offline_state_root", lambda: offline_root)
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: snapshot)
    _migrate_empty(capacity_root)

    prepared = OfflineDelegations().prepare({"task": "Review the bounded offline retention case"})
    run_id = prepared["delegation_id"].removeprefix("del-")

    assert (
        cli.main(
            [
                "state",
                "retire",
                "--before",
                _BEFORE,
                "--abandon-run",
                run_id,
            ]
        )
        == 0
    )
    preview = json.loads(capsys.readouterr().out)["result"]
    assert [plan["scope"] for plan in preview["plans"]] == ["offline"]
    plan = preview["plans"][0]
    assert [(item["run_id"], item["reason"]) for item in plan["eligible"]] == [(run_id, "guarded_abandonment")]

    assert (
        cli.main(
            [
                "state",
                "retire",
                "--before",
                _BEFORE,
                "--abandon-run",
                run_id,
                "--apply",
                str(plan["plan_digest"]),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["result"]["retired"] == 1
    store = RunStore(
        offline_root,
        checkout,
        snapshot,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    assert store.reservation_records() == []
