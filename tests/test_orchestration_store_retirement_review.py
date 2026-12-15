"""Store-level regressions for digest-bound reservation retirement."""

from __future__ import annotations

import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Event

import pytest

from cops.orchestration_store import RunIdempotencyExpired, RunIntegrityError, RunStore, RunStoreError

PLAN = "a" * 64
OUTER_SNAPSHOT = "b" * 64
OPERATION_SNAPSHOT = "c" * 64
RETIREMENT_DIGEST = "d" * 64


def _store(tmp_path, snapshot: str) -> RunStore:
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700, exist_ok=True)
    return RunStore(tmp_path / "private", checkout, snapshot)


def _migrate_legacy_store(store: RunStore, snapshot: str) -> RunStore:
    inventory = [
        {
            "state_root": os.fspath(store.state_root),
            "checkout_root": os.fspath(store.checkout_dir),
            "capacity_scope": os.fspath(store.checkout_dir),
        }
    ]
    roots = (store.state_root,)
    preview = RunStore.capacity_migration_status(store.state_root, roots, inventory)
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    assert (
        RunStore.migrate_shared_capacity(
            store.state_root,
            roots,
            inventory,
            digest,
            quiesced=True,
            inventory_complete=True,
        )["state"]
        == "ready"
    )
    return RunStore(
        store.state_root,
        store.checkout_dir,
        snapshot,
        capacity_root=store.state_root,
        capacity_scope=store.checkout_dir,
    )


def _reopen_bound_store(store: RunStore, snapshot: str) -> RunStore:
    return RunStore(
        store.state_root,
        store.checkout_dir,
        snapshot,
        capacity_root=store.state_root,
        capacity_scope=store.checkout_dir,
    )


def _create(store: RunStore, request_id: str) -> dict:
    return store.create_run_idempotent(
        request_id,
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )


def _candidate(store: RunStore, run: dict) -> dict:
    reservation = next(item for item in store.reservation_records() if item["run_id"] == run["run_id"])
    return {
        "request_id": reservation["request_id"],
        "run_id": reservation["run_id"],
        "created_at_ns": reservation["created_at_ns"],
        "version": run["version"],
    }


def test_retirement_uses_each_reservations_saved_operation_snapshot(tmp_path):
    operation_store = _store(tmp_path, OPERATION_SNAPSHOT)
    run = _create(operation_store, "operation-specific-snapshot")
    operation_store = _migrate_legacy_store(operation_store, OPERATION_SNAPSHOT)
    candidate = _candidate(operation_store, run)
    outer_store = _reopen_bound_store(operation_store, OUTER_SNAPSHOT)

    result = outer_store.retire_reservations(RETIREMENT_DIGEST, [candidate])

    assert result == {"retired": 1, "retirement_digest": RETIREMENT_DIGEST}
    assert outer_store.reservation_records() == []
    assert not (outer_store.state_root / outer_store.checkout_key / run["run_id"]).exists()


def test_retirement_rejects_inconsistent_saved_operation_snapshot(tmp_path):
    operation_store = _store(tmp_path, OPERATION_SNAPSHOT)
    run = _create(operation_store, "inconsistent-operation-snapshot")
    operation_store = _migrate_legacy_store(operation_store, OPERATION_SNAPSHOT)
    candidate = _candidate(operation_store, run)
    registry = operation_store.state_root / operation_store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as db:
        db.execute(
            "UPDATE requests SET snapshot_sha256 = ? WHERE request_id = ?",
            ("e" * 64, candidate["request_id"]),
        )
        db.commit()

    outer_store = _reopen_bound_store(operation_store, OUTER_SNAPSHOT)
    with pytest.raises(RunIntegrityError, match="run binding drift or corruption"):
        outer_store.retire_reservations(RETIREMENT_DIGEST, [candidate])

    assert outer_store.reservation_records()[0]["retention_state"] == "active"
    assert (outer_store.state_root / outer_store.checkout_key / run["run_id"]).is_dir()


@pytest.mark.parametrize("explicit_capacity", [True, False], ids=["explicit-capacity", "persisted-capacity"])
def test_shared_retirement_intent_fences_transition_before_local_mark(tmp_path, monkeypatch, explicit_capacity):
    store = _store(tmp_path, OPERATION_SNAPSHOT)
    run = _create(store, "shared-retirement-fence")
    store = _migrate_legacy_store(store, OPERATION_SNAPSHOT)
    candidate = _candidate(store, run)
    if explicit_capacity:
        reopened = _reopen_bound_store(store, OPERATION_SNAPSHOT)
    else:
        reopened = RunStore(store.state_root, store.checkout_dir, OPERATION_SNAPSHOT)
    claim_shared = store._claim_shared_retirement
    open_run = reopened._connection
    retirement_locked = Event()
    transition_opened = Event()

    def claim_after_transition_preflight(*args):
        retirement_locked.set()
        assert transition_opened.wait(5)
        return claim_shared(*args)

    @contextmanager
    def observe_transition_open(run_id, *, write):
        with open_run(run_id, write=write) as db:
            if write:
                transition_opened.set()
            yield db

    def start_transition():
        assert retirement_locked.wait(5)
        return reopened.append_transition(
            run["run_id"],
            run["version"],
            {"handoff_id": "advance", "from_actor": "runtime", "to_actor": "caller"},
            b'{"state":"recorded"}',
        )

    def lose_retirement_process(checkpoint, run_id):
        if checkpoint == "retiring":
            assert run_id == run["run_id"]
            raise RuntimeError("interrupted after shared retirement intent")

    with monkeypatch.context() as crash, ThreadPoolExecutor(max_workers=1) as executor:
        crash.setattr(store, "_claim_shared_retirement", claim_after_transition_preflight)
        crash.setattr(store, "_capacity_checkpoint", lose_retirement_process)
        crash.setattr(reopened, "_connection", observe_transition_open)
        transition = executor.submit(start_transition)
        with pytest.raises(RuntimeError, match="interrupted after shared retirement intent"):
            store.retire_reservations(RETIREMENT_DIGEST, [candidate])
        with pytest.raises(RunIdempotencyExpired, match="run is being retired"):
            transition.result(timeout=5)

    assert reopened.reservation_records()[0]["retention_state"] == "active"
    assert reopened.read_run(run["run_id"])["version"] == run["version"]
    assert reopened.retire_reservations(RETIREMENT_DIGEST, [candidate])["retired"] == 1
    assert reopened.reservation_records() == []


def test_retirement_recovers_evaluation_lock_from_quarantine_after_rename_crash(tmp_path, monkeypatch):
    store = _store(tmp_path, OPERATION_SNAPSHOT)
    run = _create(store, "quarantine-lock-recovery")
    store = _migrate_legacy_store(store, OPERATION_SNAPSHOT)
    candidate = _candidate(store, run)
    run_path = store.state_root / store.checkout_key / run["run_id"]
    lock_path = run_path / "evaluation.lock"
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(lock_fd)

    real_listdir = os.listdir
    crashed = False

    def crash_after_rename(path):
        nonlocal crashed
        if not crashed:
            crashed = True
            raise OSError("simulated process loss after quarantine rename")
        return real_listdir(path)

    monkeypatch.setattr(os, "listdir", crash_after_rename)
    with pytest.raises(RunStoreError, match="retired run cleanup failed"):
        store.retire_reservations(RETIREMENT_DIGEST, [candidate])

    quarantine = run_path.with_name(".retired-" + run["run_id"])
    assert not run_path.exists()
    assert (quarantine / "evaluation.lock").is_file()
    assert store.reservation_records()[0]["retention_state"] == "deleting"

    monkeypatch.setattr(os, "listdir", real_listdir)
    result = store.retire_reservations(RETIREMENT_DIGEST, [candidate])

    assert result == {"retired": 1, "retirement_digest": RETIREMENT_DIGEST}
    assert store.reservation_records() == []
    assert not quarantine.exists()
