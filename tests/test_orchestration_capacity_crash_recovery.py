"""Crash-recovery regressions for shared-capacity migration."""

import hashlib
import os
import sqlite3
from pathlib import Path

import pytest

from cops.orchestration_store import RunConflict, RunIntegrityError, RunStore

PLAN = "a" * 64
POLICY = "c" * 64
SNAPSHOT = "b" * 64


class InjectedMigrationCrash(RuntimeError):
    """Simulate process death immediately after a durable checkpoint."""


def _private(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _legacy_index(state_root: Path, checkout: Path, version: int, *, suffix: str = "one") -> Path:
    checkout_key = hashlib.sha256(os.fsencode(checkout)).hexdigest()
    namespace = _private(state_root / checkout_key)
    checkout_stat = checkout.stat()
    database = namespace / "reservations.sqlite3"
    request_id = f"offline:legacy-{suffix}"
    run_id = hashlib.sha256(suffix.encode("utf-8")).hexdigest()[:32]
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
        values: tuple[object, ...] = (request_id, run_id, PLAN, POLICY)
        if version >= 2:
            columns += ", snapshot_sha256 TEXT NOT NULL"
            values += (SNAPSHOT,)
        if version == 3:
            columns += (
                ", created_at_ns INTEGER NOT NULL, "
                "retention_state TEXT NOT NULL CHECK (retention_state IN ('active', 'deleting')), "
                "retention_digest TEXT"
            )
            values += (1, "active", None)
        db.execute(f"CREATE TABLE requests ({columns})")
        db.execute(f"INSERT INTO requests VALUES ({','.join('?' for _ in values)})", values)
        if version == 3:
            db.execute(
                "CREATE TABLE tombstones (request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE, "
                "retired_at_ns INTEGER NOT NULL, retirement_digest TEXT NOT NULL)"
            )
        db.execute(f"PRAGMA user_version = {version}")
    database.chmod(0o600)
    return database


def _inventory(state_root: Path, checkout: Path) -> list[dict[str, Path]]:
    return [{"state_root": state_root, "checkout_root": checkout, "capacity_scope": checkout}]


def _preview(capacity_root: Path, inventory: list[dict[str, Path]]) -> tuple[str, dict[str, object]]:
    preview = RunStore.capacity_migration_status(capacity_root, (), inventory)
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    return digest, preview


def _apply(capacity_root: Path, inventory: list[dict[str, Path]], digest: str) -> dict[str, object]:
    return RunStore.migrate_shared_capacity(
        capacity_root,
        (),
        inventory,
        digest,
        quiesced=True,
        inventory_complete=True,
    )


def _crash_once(monkeypatch: pytest.MonkeyPatch, target: str) -> list[tuple[str, str | None]]:
    calls: list[tuple[str, str | None]] = []
    crashed = False

    def checkpoint(cls, checkpoint: str, store_key: str | None) -> None:
        del cls
        nonlocal crashed
        calls.append((checkpoint, store_key))
        if checkpoint == target and not crashed:
            crashed = True
            raise InjectedMigrationCrash(target)

    monkeypatch.setattr(RunStore, "_capacity_migration_checkpoint", classmethod(checkpoint))
    return calls


def _pool_state(capacity_root: Path) -> tuple[str, str | None, int, int]:
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as db:
        state, digest = db.execute(
            "SELECT state, inventory_digest FROM migration WHERE singleton = 1"
        ).fetchone()
        manifest_entries = db.execute("SELECT COUNT(*) FROM migration_entries").fetchone()[0]
        imported_entries = db.execute(
            "SELECT COUNT(*) FROM migration_entries WHERE state = 'imported'"
        ).fetchone()[0]
    return state, digest, manifest_entries, imported_entries


@pytest.mark.parametrize("version", (1, 2, 3))
@pytest.mark.parametrize("checkpoint", ("manifest", "local_upgrade", "import", "ready"))
def test_exact_digest_resumes_each_durable_checkpoint(tmp_path, monkeypatch, version, checkpoint):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, version)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    calls = _crash_once(monkeypatch, checkpoint)

    with pytest.raises(InjectedMigrationCrash, match=checkpoint):
        _apply(capacity_root, inventory, digest)

    state, saved_digest, manifest_entries, imported_entries = _pool_state(capacity_root)
    assert saved_digest == digest
    assert manifest_entries == 1
    assert state == ("ready" if checkpoint == "ready" else "migrating")
    assert imported_entries == (1 if checkpoint in {"import", "ready"} else 0)
    with sqlite3.connect(database) as db:
        local_version = db.execute("PRAGMA user_version").fetchone()[0]
    assert local_version == (version if checkpoint == "manifest" else 4)

    result = _apply(capacity_root, inventory, digest)

    assert result == {
        "state": "ready",
        "inventory_digest": digest,
        "stores": 1,
        "requests": 1,
        "tombstones": 0,
    }
    assert calls.count((checkpoint, None)) == (1 if checkpoint in {"manifest", "ready"} else 0)
    if checkpoint in {"local_upgrade", "import"}:
        assert len([call for call in calls if call[0] == checkpoint and call[1] is not None]) == 1
    assert _pool_state(capacity_root) == ("ready", digest, 1, 1)


@pytest.mark.parametrize("version", (1, 2, 3))
def test_changed_inventory_cannot_replace_durable_manifest(tmp_path, monkeypatch, version):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    _legacy_index(state_root, checkout, version)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_once(monkeypatch, "manifest")
    with pytest.raises(InjectedMigrationCrash, match="manifest"):
        _apply(capacity_root, inventory, digest)

    other_checkout = _private(tmp_path / "other-checkout")
    other_root = _private(tmp_path / "other-legacy")
    _legacy_index(other_root, other_checkout, version, suffix="two")
    changed = inventory + _inventory(other_root, other_checkout)
    changed_digest, _ = _preview(capacity_root, changed)
    assert changed_digest != digest

    with pytest.raises(RunConflict, match="migration state changed|inventory changed"):
        _apply(capacity_root, changed, changed_digest)

    assert _pool_state(capacity_root) == ("migrating", digest, 1, 0)


def test_upgraded_local_binding_tamper_fails_closed_on_resume(tmp_path, monkeypatch):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_once(monkeypatch, "local_upgrade")
    with pytest.raises(InjectedMigrationCrash, match="local_upgrade"):
        _apply(capacity_root, inventory, digest)
    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
        db.execute("UPDATE capacity_binding SET store_key = ?", ("f" * 64,))

    with pytest.raises(RunIntegrityError, match="capacity|binding|inventory"):
        _apply(capacity_root, inventory, digest)

    assert _pool_state(capacity_root) == ("migrating", digest, 1, 0)


@pytest.mark.parametrize("checkpoint", ("manifest", "ready"))
def test_empty_inventory_retry_recovers_lost_ack(tmp_path, monkeypatch, checkpoint):
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    digest, preview = _preview(capacity_root, [])
    assert preview["state"] == "absent"
    calls = _crash_once(monkeypatch, checkpoint)

    with pytest.raises(InjectedMigrationCrash, match=checkpoint):
        _apply(capacity_root, [], digest)

    state, saved_digest, manifest_entries, imported_entries = _pool_state(capacity_root)
    assert saved_digest == digest
    assert manifest_entries == imported_entries == 0
    assert state == ("ready" if checkpoint == "ready" else "migrating")
    assert _apply(capacity_root, [], digest) == {
        "state": "ready",
        "inventory_digest": digest,
        "stores": 0,
        "requests": 0,
        "tombstones": 0,
    }
    assert calls.count((checkpoint, None)) >= 1


def test_empty_inventory_manifest_rejects_later_nonempty_inventory(tmp_path, monkeypatch):
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    empty_digest, _ = _preview(capacity_root, [])
    _crash_once(monkeypatch, "manifest")
    with pytest.raises(InjectedMigrationCrash, match="manifest"):
        _apply(capacity_root, [], empty_digest)

    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    _legacy_index(state_root, checkout, 3)
    changed = _inventory(state_root, checkout)
    changed_digest, _ = _preview(capacity_root, changed)
    assert changed_digest != empty_digest

    with pytest.raises(RunConflict, match="migration state changed|inventory changed"):
        _apply(capacity_root, changed, changed_digest)

    assert _pool_state(capacity_root) == ("migrating", empty_digest, 0, 0)
