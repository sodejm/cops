"""Cross-root and upgrade regressions for shared orchestration capacity."""

import hashlib
import os
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cops import operations, operations_lifecycle, triad_operations
from cops.operations_lifecycle import OfflineDelegations, OfflineOperationsLifecycle, OperationsLifecycle
from cops.orchestration_store import RunCapacityExceeded, RunConflict, RunStore, RunStoreError

PLAN = "a" * 64
SNAPSHOT = "b" * 64
HANDOFF = {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"}


def _private(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _admit(store: RunStore, request_id: str) -> dict[str, object]:
    return store.create_run_idempotent(
        request_id,
        PLAN,
        b'{"policy":1}',
        HANDOFF,
        lambda run_id: ('{"run_id":"' + run_id + '"}').encode(),
    )


def _enable_empty_pool(capacity_root: Path, roots: tuple[Path, ...]) -> None:
    status = RunStore.capacity_migration_status(capacity_root, roots, ())
    assert status["state"] == "absent"
    assert status["missing_inventory"] == []
    receipt = RunStore.migrate_shared_capacity(
        capacity_root,
        roots,
        (),
        str(status["inventory_digest"]),
        quiesced=True,
        inventory_complete=True,
    )
    assert receipt["state"] == "ready"


def _git_checkout(path: Path) -> Path:
    _private(path)
    subprocess.run(["git", "init", "-q", os.fspath(path)], check=True)
    return path


def test_public_factories_share_checkout_capacity_and_isolate_another_checkout(tmp_path, monkeypatch):
    """The real four production factories share one checkout-scoped 64-slot pool."""

    checkout_a = _git_checkout(tmp_path / "checkout-a")
    checkout_b = _git_checkout(tmp_path / "checkout-b")
    capacity_root = _private(tmp_path / "state" / "cops-operations")
    offline_root = _private(capacity_root / "offline")
    operations_root = _private(tmp_path / "operations")
    triad_root = _private(tmp_path / "state" / "cops-triad")
    _enable_empty_pool(capacity_root, (offline_root, operations_root, triad_root))
    subdir = checkout_a / "subdir"
    subdir.mkdir()
    monkeypatch.chdir(subdir)
    assert operations_lifecycle._capacity_scope_root() == checkout_a
    monkeypatch.setattr(operations_lifecycle, "_ensure_default_state_dir", lambda: capacity_root)
    monkeypatch.setattr(triad_operations, "_ensure_default_state_dir", lambda: capacity_root, raising=False)
    monkeypatch.setattr(triad_operations, "_state_dir", lambda: triad_root)
    monkeypatch.setattr(triad_operations, "_snapshot_sha256", lambda: SNAPSHOT)
    monkeypatch.setattr(operations, "_state_dir", lambda: operations_root)

    def start_from_public_factory(self, _operation, request_id, _request_text):
        admitted = _admit(self._store(object(), SNAPSHOT), request_id)
        return {
            "schema_version": "cops.operation-state/v1",
            "execution_authorized": False,
            "run_id": admitted["run_id"],
        }

    monkeypatch.setattr(OperationsLifecycle, "start", start_from_public_factory)

    def admit_operation(request_id):
        response = operations.execute(
            "start",
            {
                "schema_version": "cops.operations-start-request/v1",
                "operation": next(iter(operations._OPERATIONS)),
                "request_id": request_id,
                "request_text": "capacity test",
            },
        )
        assert response["ok"] is True, response
        return response["result"]

    stores = (
        None,
        OfflineOperationsLifecycle._store(offline_root, SNAPSHOT),
        OfflineDelegations._store(offline_root, SNAPSHOT),
        triad_operations._workflow().store,
    )
    saved = {}
    for index in range(63):
        surface = index % len(stores)
        request_id = f"surface-{index % len(stores)}:{index}"
        saved[(surface, request_id)] = (
            admit_operation(request_id) if surface == 0 else _admit(stores[surface], request_id)
        )

    final = _admit(stores[3], "triad:final")
    with pytest.raises(RunCapacityExceeded):
        _admit(stores[1], "offline:overflow")
    for (surface, request_id), run in saved.items():
        retried = admit_operation(request_id) if surface == 0 else _admit(stores[surface], request_id)
        assert retried["run_id"] == run["run_id"]
    assert _admit(stores[3], "triad:final")["run_id"] == final["run_id"]

    monkeypatch.chdir(checkout_b)
    other = triad_operations._workflow().store
    _admit(other, "operations:other-checkout")
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as db:
        counts = sorted(
            row[0]
            for row in db.execute(
                "SELECT COUNT(*) FROM requests JOIN stores USING (store_key) GROUP BY capacity_scope_key"
            )
        )
    assert counts == [1, 64]


def test_public_offline_admission_when_checkout_is_installation_root(tmp_path, monkeypatch):
    checkout = _git_checkout(tmp_path / "installation")
    state_base = _private(tmp_path / "state")
    capacity_root = _private(state_base / "cops-operations")
    offline_root = _private(capacity_root / "offline")
    _enable_empty_pool(capacity_root, (capacity_root, offline_root))
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_base))
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    monkeypatch.setattr(operations_lifecycle, "INSTALLATION_ROOT", checkout)
    monkeypatch.setattr(operations_lifecycle, "_offline_snapshot", lambda: SNAPSHOT)

    lifecycle = OfflineOperationsLifecycle()
    request = {
        "schema_version": "cops.operation-request/v1",
        "operation_id": "cops.work.request",
        "request_id": "ordinary-work",
        "arguments": {"task": "Inspect supplied evidence", "artifacts": ["evidence:case-17"]},
    }
    admitted = lifecycle.create(request, "first")
    run_id = admitted["run_id"]
    assert admitted["state"] == "queued"
    assert lifecycle.status(run_id) == admitted
    assert lifecycle.create(request, "first") == admitted
    assert lifecycle.create(request, "second")["run_id"] != run_id

    cancelled = lifecycle.cancel(run_id)
    assert cancelled["state"] == "cancelled"
    assert lifecycle.resume(run_id) == cancelled


def test_scope_uses_physical_git_root_and_rejects_nested_fake_marker(tmp_path):
    checkout = _git_checkout(tmp_path / "checkout")
    nested = _private(checkout / "nested")
    assert operations_lifecycle._capacity_scope_root(nested) == checkout

    alias = tmp_path / "checkout-alias"
    alias.symlink_to(checkout, target_is_directory=True)
    assert operations_lifecycle._capacity_scope_root(alias / "nested") == checkout

    (nested / ".git").write_text("gitdir: /tmp/nonexistent\n")
    with pytest.raises(RunStoreError, match="scope is unavailable"):
        operations_lifecycle._capacity_scope_root(nested)


def test_scope_uses_physical_invocation_directory_outside_git(tmp_path):
    standalone = _private(tmp_path / "standalone")
    alias = tmp_path / "standalone-alias"
    alias.symlink_to(standalone, target_is_directory=True)
    assert operations_lifecycle._capacity_scope_root(alias) == standalone


def test_first_open_requires_explicit_empty_inventory_migration(tmp_path):
    checkout = _private(tmp_path / "checkout")
    capacity_root = _private(tmp_path / "capacity")
    stores = [
        RunStore(
            _private(tmp_path / f"state-{index}"),
            checkout,
            SNAPSHOT,
            capacity_root=capacity_root,
            capacity_scope=checkout,
        )
        for index in range(2)
    ]
    with pytest.raises(RunConflict, match="migration required"):
        _admit(stores[0], "offline:first")
    assert not (capacity_root / "reservation-capacity.sqlite3").exists()
    _enable_empty_pool(capacity_root, tuple(store.state_root for store in stores))
    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = list(pool.map(lambda pair: _admit(*pair), zip(stores, ("offline:first", "triad:first"))))
    assert len({run["run_id"] for run in runs}) == 2
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as db:
        assert db.execute("PRAGMA user_version").fetchone() == (5,)
        assert db.execute("SELECT state FROM migration").fetchone() == ("ready",)
        assert db.execute("SELECT COUNT(*) FROM requests").fetchone() == (2,)


def test_existing_v3_pool_upgrades_to_v4_atomically_on_next_writer(tmp_path):
    checkout = _private(tmp_path / "checkout")
    capacity_root = _private(tmp_path / "capacity")
    store = RunStore(
        _private(tmp_path / "state"), checkout, SNAPSHOT, capacity_root=capacity_root, capacity_scope=checkout
    )
    _enable_empty_pool(capacity_root, (store.state_root,))
    original = _admit(store, "offline:original")
    database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(database) as db:
        db.execute("ALTER TABLE requests RENAME TO requests_v4")
        db.execute("""CREATE TABLE requests (
            store_key TEXT NOT NULL REFERENCES stores(store_key), request_id TEXT NOT NULL,
            run_id TEXT NOT NULL, plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
            snapshot_sha256 TEXT NOT NULL, created_at_ns INTEGER NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('pending', 'active')),
            PRIMARY KEY (store_key, request_id), UNIQUE (store_key, run_id)
        )""")
        db.execute("""INSERT INTO requests
            SELECT store_key, request_id, run_id, plan_sha256, policy_sha256,
                   snapshot_sha256, created_at_ns, state FROM requests_v4""")
        db.execute("DROP TABLE requests_v4")
        db.execute("DROP TABLE migration_progress")
        db.execute("PRAGMA user_version = 3")
    assert RunStore.capacity_migration_status(capacity_root, (store.state_root,))["state"] == "ready"
    second = _admit(store, "offline:second")
    assert second["run_id"] != original["run_id"]
    assert _admit(store, "offline:original")["run_id"] == original["run_id"]
    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
        assert db.execute("SELECT COUNT(*) FROM requests").fetchone() == (2,)


def test_existing_ready_v4_pool_stays_v4_on_next_writer(tmp_path):
    checkout = _private(tmp_path / "checkout")
    capacity_root = _private(tmp_path / "capacity")
    store = RunStore(
        _private(tmp_path / "state"),
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    _enable_empty_pool(capacity_root, (store.state_root,))
    original = _admit(store, "offline:original")
    database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(database) as db:
        db.execute("DROP TABLE migration_progress")
        db.execute("PRAGMA user_version = 4")

    status = RunStore.capacity_migration_status(capacity_root, (store.state_root,))
    assert status["state"] == "ready"
    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)

    second = _admit(store, "offline:second")

    assert second["run_id"] != original["run_id"]
    assert _admit(store, "offline:original")["run_id"] == original["run_id"]
    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
        assert db.execute("SELECT COUNT(*) FROM requests").fetchone() == (2,)


def test_capacity_root_requires_explicit_scope(tmp_path):
    checkout = _private(tmp_path / "checkout")
    with pytest.raises(RunStoreError, match="shared capacity scope is required"):
        RunStore(tmp_path / "state", checkout, SNAPSHOT, capacity_root=_private(tmp_path / "capacity"))


def _legacy_index(state_root: Path, checkout: Path, version: int) -> None:
    checkout_key = hashlib.sha256(os.fsencode(checkout)).hexdigest()
    namespace = _private(state_root / checkout_key)
    checkout_stat = checkout.stat()
    database = namespace / "reservations.sqlite3"
    with sqlite3.connect(database) as db:
        db.execute(
            "CREATE TABLE binding (singleton INTEGER PRIMARY KEY, checkout_key TEXT, "
            "checkout_dev TEXT, checkout_ino TEXT, snapshot_sha256 TEXT)"
        )
        db.execute(
            "INSERT INTO binding VALUES (1, ?, ?, ?, ?)",
            (checkout_key, str(checkout_stat.st_dev), str(checkout_stat.st_ino), SNAPSHOT),
        )
        columns = (
            "request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE, "
            "plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL"
        )
        if version == 2:
            columns += ", snapshot_sha256 TEXT NOT NULL"
        db.execute(f"CREATE TABLE requests ({columns})")
        values = ("offline:legacy", "1" * 32, PLAN, "c" * 64)
        if version == 2:
            values += (SNAPSHOT,)
        db.execute(f"INSERT INTO requests VALUES ({','.join('?' for _ in values)})", values)
        db.execute(f"PRAGMA user_version = {version}")
    database.chmod(0o600)


@pytest.mark.parametrize("version", (1, 2))
def test_attested_migration_imports_legacy_schema_and_creates_missing_pool(tmp_path, version):
    checkout = _private(tmp_path / "checkout")
    custom_root = _private(tmp_path / "custom")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    _legacy_index(custom_root, checkout, version)
    inventory = [{"state_root": custom_root, "checkout_root": checkout, "capacity_scope": checkout}]

    preview = RunStore.capacity_migration_status(capacity_root, (), inventory)
    assert preview["state"] == "absent"
    assert preview["inventory_digest"]
    assert not capacity_root.exists()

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
    assert capacity_root.is_dir()
    checkout_key = hashlib.sha256(os.fsencode(checkout)).hexdigest()
    with sqlite3.connect(custom_root / checkout_key / "reservations.sqlite3") as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
