from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import cops.orchestration_store as orchestration_store
from cops.orchestration_store import RunConflict, RunStore, RunStoreError

PLAN_SHA256 = "a" * 64
SNAPSHOT_SHA256 = "b" * 64
RETIREMENT_DIGEST = "d" * 64
SQLITE_JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")

pytestmark = pytest.mark.skipif(
    os.name != "posix",
    reason="deterministic SIGKILL rollback-journal fixture requires POSIX",
)


class InjectedCrash(RuntimeError):
    """Simulate process loss at a deterministic capacity checkpoint."""


def _private(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _migration_preview(capacity_root: Path, inventory: list[dict[str, object]]) -> str:
    result = RunStore.capacity_migration_status(capacity_root, (), inventory)
    digest = result["inventory_digest"]
    assert isinstance(digest, str)
    return digest


def _migration_apply(
    capacity_root: Path,
    inventory: list[dict[str, object]],
    digest: str,
) -> None:
    result = RunStore.migrate_shared_capacity(
        capacity_root,
        (),
        inventory,
        digest,
        quiesced=True,
        inventory_complete=True,
    )
    assert result["state"] == "ready"


def _ready_capacity(tmp_path: Path) -> tuple[Path, Path]:
    state_parent = _private(tmp_path / "state")
    capacity_root = state_parent / "cops-operations"
    inventory: list[dict[str, object]] = []
    digest = _migration_preview(capacity_root, inventory)
    _migration_apply(capacity_root, inventory, digest)
    return state_parent, capacity_root


def _bound_store(
    state_parent: Path,
    checkout: Path,
    capacity_root: Path,
    label: str,
) -> RunStore:
    return RunStore(
        state_parent / label,
        checkout,
        SNAPSHOT_SHA256,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )


def _create_run(store: RunStore, request_id: str) -> str:
    result = store.create_run_idempotent(
        request_id,
        PLAN_SHA256,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    run_id = result.get("run_id")
    assert isinstance(run_id, str)
    return run_id


def _tree_bytes(root: Path) -> dict[str, bytes | None]:
    observed: dict[str, bytes | None] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_dir():
            observed[relative] = None
        elif path.is_file():
            observed[relative] = path.read_bytes()
        else:
            observed[relative] = os.fsencode(os.readlink(path))
    return observed


def _leave_hot_rollback_journal(database: Path, *, schema: str) -> Path:
    script = """
import os
import signal
import sqlite3
import sys

database, schema = sys.argv[1:]
connection = sqlite3.connect(database, isolation_level=None)
connection.execute("PRAGMA journal_mode=DELETE")
connection.execute("PRAGMA synchronous=FULL")
connection.execute("PRAGMA cache_size=1")
connection.execute("BEGIN IMMEDIATE")
if schema == "local":
    for index in range(256):
        connection.execute(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
            (f"fixture-{index}", f"request-{index}", index + 1, "c" * 64),
        )
elif schema == "capacity":
    store_key = connection.execute(
        "SELECT store_key FROM stores LIMIT 1"
    ).fetchone()[0]
    for index in range(256):
        connection.execute(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
            (
                store_key,
                f"fixture-{index}",
                f"{index + 1:032x}",
                index + 1,
                "c" * 64,
            ),
        )
else:
    raise AssertionError(schema)
os.kill(os.getpid(), signal.SIGKILL)
"""
    completed = subprocess.run(
        [sys.executable, "-c", script, os.fspath(database), schema],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == -signal.SIGKILL, completed.stderr
    journal = Path(f"{database}-journal")
    journal_bytes = journal.read_bytes()
    assert len(journal_bytes) > 512
    assert journal_bytes.startswith(SQLITE_JOURNAL_MAGIC)
    return journal


def _leave_headless_pending(store: RunStore, monkeypatch: pytest.MonkeyPatch) -> None:
    def crash_after_shared_reservation(checkpoint: str, _run_id: str) -> None:
        if checkpoint == "reserved":
            raise InjectedCrash("shared-only pending fixture")

    monkeypatch.setattr(store, "_capacity_checkpoint", crash_after_shared_reservation)
    with pytest.raises(InjectedCrash, match="shared-only pending fixture"):
        _create_run(store, "pending-request")


def test_retirement_rejects_hot_capacity_rollback_journal_without_mutation(
    tmp_path: Path,
) -> None:
    state_parent, capacity_root = _ready_capacity(tmp_path)
    checkout = _private(tmp_path / "checkout")
    store = _bound_store(state_parent, checkout, capacity_root, "writer")
    _create_run(store, "retirement-request")
    record = store.reservation_records()[0]
    candidate = {**record, "version": 1}

    database = capacity_root / "reservation-capacity.sqlite3"
    journal = _leave_hot_rollback_journal(database, schema="capacity")
    before = _tree_bytes(tmp_path)

    with pytest.raises((RunStoreError, RunConflict)):
        store.retire_reservations(RETIREMENT_DIGEST, [candidate])

    assert _tree_bytes(tmp_path) == before
    assert journal.read_bytes() == before[journal.relative_to(tmp_path).as_posix()]


@pytest.mark.parametrize(
    "outcome", ("gone", "safe-replacement", "unsafe-replacement", "still-unlinked", "unsafe-original", "immutable")
)
def test_duplicate_admission_racing_journal_unlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    state_parent, capacity_root = _ready_capacity(tmp_path)
    store = _bound_store(state_parent, _private(tmp_path / "checkout"), capacity_root, "writer")
    admitted = _create_run(store, "existing")
    journal = capacity_root / "reservation-capacity.sqlite3-journal"
    journal.touch(mode=0o600)
    with journal.open("rb") as stream:
        if outcome == "unsafe-original":
            journal.chmod(0o644)
        journal.unlink()
        unlinked = os.fstat(stream.fileno())
    assert unlinked.st_nlink == 0
    if outcome in {"safe-replacement", "unsafe-replacement"}:
        journal.touch()
        journal.chmod(0o600 if outcome == "safe-replacement" else 0o644)

    real_stat = os.stat
    observations = 0

    def racing_stat(path: Any, **kwargs: Any) -> os.stat_result:
        nonlocal observations
        if path == journal.name:
            assert kwargs["dir_fd"] >= 0 and kwargs["follow_symlinks"] is False
            observations += 1
            if observations == 1 or (observations == 2 and outcome == "still-unlinked"):
                return unlinked
        return real_stat(path, **kwargs)

    monkeypatch.setattr(os, "stat", racing_stat)
    if outcome in {"gone", "safe-replacement"}:
        assert _create_run(store, "existing") == admitted
        assert observations >= 2
    elif outcome == "immutable":
        with pytest.raises(RunConflict, match="pending recovery"):
            store._prepare_shared_capacity()
        assert observations == 1
    else:
        with pytest.raises(RunStoreError, match="unsafe private file"):
            _create_run(store, "existing")
        assert observations == (1 if outcome == "unsafe-original" else 2)


@pytest.mark.parametrize("retry_first", (True, False), ids=("exact-retry", "new-key"))
def test_runtime_capacity_admission_recovers_hot_shared_rollback_journal(tmp_path: Path, retry_first: bool) -> None:
    state_parent, capacity_root = _ready_capacity(tmp_path)
    checkout = _private(tmp_path / "checkout")
    store = _bound_store(state_parent, checkout, capacity_root, "writer")
    admitted = _create_run(store, "existing")
    database = capacity_root / "reservation-capacity.sqlite3"
    journal = _leave_hot_rollback_journal(database, schema="capacity")
    reopened = _bound_store(state_parent, checkout, capacity_root, "writer")

    if retry_first:
        assert _create_run(reopened, "existing") == admitted
        assert not journal.exists()
        assert _create_run(reopened, "new") != admitted
    else:
        assert _create_run(reopened, "new") != admitted
        assert not journal.exists()
        assert _create_run(reopened, "existing") == admitted

    with reopened._capacity_read_connection() as inspection:
        assert inspection.execute("SELECT state FROM migration").fetchall() == [("ready",)]
        assert inspection.execute("SELECT request_id FROM requests ORDER BY request_id").fetchall() == [
            ("existing",),
            ("new",),
        ]
        assert inspection.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (0,)


@pytest.mark.parametrize("operation", ("preview", "apply"))
def test_pending_reconciliation_rejects_hot_local_rollback_journal_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    state_parent, capacity_root = _ready_capacity(tmp_path)
    checkout = _private(tmp_path / "checkout")
    store = _bound_store(state_parent, checkout, capacity_root, "writer")
    _leave_headless_pending(store, monkeypatch)

    before_ns = (1 << 63) - 1
    clean_plan = RunStore.capacity_pending_status(
        capacity_root,
        checkout,
        before_ns=before_ns,
    )
    plan_digest = clean_plan["plan_digest"]
    assert isinstance(plan_digest, str)

    database = store.state_root / store.checkout_key / "reservations.sqlite3"
    journal = _leave_hot_rollback_journal(database, schema="local")
    before = _tree_bytes(tmp_path)

    with pytest.raises((RunStoreError, RunConflict)):
        if operation == "preview":
            RunStore.capacity_pending_status(
                capacity_root,
                checkout,
                before_ns=before_ns,
            )
        else:
            RunStore.reconcile_shared_capacity_pending(
                capacity_root,
                checkout,
                plan_digest,
                before_ns=before_ns,
                quiesced=True,
            )

    assert _tree_bytes(tmp_path) == before
    assert journal.read_bytes() == before[journal.relative_to(tmp_path).as_posix()]


def test_capacity_migration_status_rejects_sidecar_inserted_after_precheck_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _state_parent, capacity_root = _ready_capacity(tmp_path)
    database = capacity_root / "reservation-capacity.sqlite3"
    database_before = database.read_bytes()
    sidecar = Path(f"{database}-wal")
    sidecar_bytes = b"post-precheck capacity sidecar"
    real_connect = orchestration_store.sqlite3.connect
    injected = False

    def inject_sidecar_after_precheck(*args: Any, **kwargs: Any) -> Any:
        nonlocal injected
        target = os.fspath(args[0]) if args else os.fspath(kwargs["database"])
        if not injected and "immutable=1" in target:
            sidecar.write_bytes(sidecar_bytes)
            sidecar.chmod(0o600)
            injected = True
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(orchestration_store.sqlite3, "connect", inject_sidecar_after_precheck)

    with pytest.raises((RunStoreError, RunConflict)):
        RunStore.capacity_migration_status(capacity_root, (), [])

    assert injected
    assert database.read_bytes() == database_before
    assert sidecar.read_bytes() == sidecar_bytes
