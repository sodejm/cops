"""Crash-recovery regressions for shared-capacity migration."""

import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

import cops.orchestration_store as orchestration_store
from cops.orchestration_store import (
    RunCapacityExceeded,
    RunConflict,
    RunIntegrityError,
    RunStore,
    RunStoreBusy,
    RunStoreError,
)

PLAN = "a" * 64
POLICY = "c" * 64
SNAPSHOT = "b" * 64
MAX_SQLITE_IMAGE_BYTES = 64 * 1024 * 1024
MAX_SEMANTIC_BYTES = 8 * 1024 * 1024


class InjectedMigrationCrash(RuntimeError):
    """Simulate process death immediately after a durable checkpoint."""


class UnexpectedPathAccess:
    """Fail if an oversized public input is traversed before its bound check."""

    def __fspath__(self) -> str:
        raise AssertionError("oversized capacity input was traversed")


class UnexpectedCandidateAccess(dict):
    """Fail if an oversized retirement batch is parsed before its bound check."""

    def get(self, key, default=None):
        raise AssertionError(f"oversized retirement candidate was traversed: {key}")


def _private(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _legacy_index(
    state_root: Path,
    checkout: Path,
    version: int,
    *,
    suffix: str = "one",
    count: int = 1,
    tombstone_count: int = 0,
) -> Path:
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
        if version >= 2:
            columns += ", snapshot_sha256 TEXT NOT NULL"
        if version == 3:
            columns += (
                ", created_at_ns INTEGER NOT NULL, "
                "retention_state TEXT NOT NULL CHECK (retention_state IN ('active', 'deleting')), "
                "retention_digest TEXT"
            )
        db.execute(f"CREATE TABLE requests ({columns})")
        for index in range(count):
            label = f"{suffix}-{index}"
            values: tuple[object, ...] = (
                f"offline:legacy-{label}",
                hashlib.sha256(label.encode("utf-8")).hexdigest()[:32],
                PLAN,
                POLICY,
            )
            if version >= 2:
                values += (SNAPSHOT,)
            if version == 3:
                values += (1, "active", None)
            db.execute(f"INSERT INTO requests VALUES ({','.join('?' for _ in values)})", values)
        if version == 3:
            db.execute(
                "CREATE TABLE tombstones (request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE, "
                "retired_at_ns INTEGER NOT NULL, retirement_digest TEXT NOT NULL)"
            )
            for index in range(tombstone_count):
                label = f"{suffix}-tombstone-{index}"
                db.execute(
                    "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
                    (
                        f"offline:legacy-{label}",
                        hashlib.sha256(label.encode("utf-8")).hexdigest()[:32],
                        1,
                        "e" * 64,
                    ),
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


def _crash_on_occurrence(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    occurrence: int,
) -> list[tuple[str, str | None]]:
    calls: list[tuple[str, str | None]] = []

    def checkpoint(cls, checkpoint: str, store_key: str | None) -> None:
        del cls
        calls.append((checkpoint, store_key))
        if checkpoint == target and sum(call[0] == target for call in calls) == occurrence:
            raise InjectedMigrationCrash(target)

    monkeypatch.setattr(RunStore, "_capacity_migration_checkpoint", classmethod(checkpoint))
    return calls


def _mutate_valid_v4_database(database: Path) -> None:
    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
        db.execute("UPDATE requests SET plan_sha256 = ?", ("d" * 64,))
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def _replace_valid_v4_database(database: Path) -> None:
    original_identity = (database.stat().st_dev, database.stat().st_ino)
    replacement = database.with_name("replacement.sqlite3")
    shutil.copyfile(database, replacement)
    replacement.chmod(0o600)
    replacement.replace(database)
    assert (database.stat().st_dev, database.stat().st_ino) != original_identity
    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def _pool_state(capacity_root: Path) -> tuple[str, str | None, int, int]:
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as db:
        state, digest = db.execute("SELECT state, inventory_digest FROM migration WHERE singleton = 1").fetchone()
        manifest_entries = db.execute("SELECT COUNT(*) FROM migration_entries").fetchone()[0]
        imported_entries = db.execute("SELECT COUNT(*) FROM migration_entries WHERE state = 'imported'").fetchone()[0]
    return state, digest, manifest_entries, imported_entries


def _pool_progress(capacity_root: Path) -> tuple[int, int, int]:
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as db:
        imported_entries = db.execute("SELECT COUNT(*) FROM migration_entries WHERE state = 'imported'").fetchone()[0]
        imported_requests = db.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
        imports = db.execute("SELECT COUNT(*) FROM imports").fetchone()[0]
    return imported_entries, imported_requests, imports


def _tree_bytes(root: Path) -> dict[str, bytes | None]:
    return {
        path.relative_to(root).as_posix(): (None if path.is_dir() else path.read_bytes())
        for path in sorted(root.rglob("*"))
    }


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


@pytest.mark.parametrize("entrypoint", ("preview", "apply"))
def test_hot_legacy_journal_preflight_preserves_source_bytes(
    tmp_path,
    entrypoint,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest = _preview(capacity_root, inventory)[0] if entrypoint == "apply" else None

    writer = sqlite3.connect(database)
    try:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE requests SET plan_sha256 = ?", ("d" * 64,))
        journal = Path(f"{database}-journal")
        assert journal.is_file()
        before = _tree_bytes(state_root)

        with pytest.raises(RunStoreBusy, match="pending SQLite recovery"):
            if entrypoint == "preview":
                RunStore.capacity_migration_status(capacity_root, (), inventory)
            else:
                assert digest is not None
                _apply(capacity_root, inventory, digest)

        assert _tree_bytes(state_root) == before
        assert journal.is_file()
        assert not (capacity_root / "reservation-capacity.sqlite3").exists()
    finally:
        writer.rollback()
        writer.close()


def test_oversized_legacy_image_fails_before_pool_or_source_mutation(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    with database.open("r+b") as local:
        local.truncate(MAX_SQLITE_IMAGE_BYTES + 1)
    before = (
        database.stat().st_size,
        _file_sha256(database),
        _tree_bytes(capacity_root.parent),
    )

    with pytest.raises(RunCapacityExceeded, match="capacity|database|image|size"):
        RunStore.capacity_migration_status(capacity_root, (), _inventory(state_root, checkout))

    assert (
        database.stat().st_size,
        _file_sha256(database),
        _tree_bytes(capacity_root.parent),
    ) == before
    assert not capacity_root.exists()


def test_inventory_rejects_hardlinked_database_without_mutation(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    alias = tmp_path / "reservations-alias.sqlite3"
    os.link(database, alias)
    before = (
        database.read_bytes(),
        alias.read_bytes(),
        database.stat().st_nlink,
        _tree_bytes(capacity_root.parent),
    )

    with pytest.raises(RunStoreError, match="unsafe private file"):
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert (
        database.read_bytes(),
        alias.read_bytes(),
        database.stat().st_nlink,
        _tree_bytes(capacity_root.parent),
    ) == before
    assert database.stat().st_ino == alias.stat().st_ino
    assert not capacity_root.exists()


def test_inventory_rejects_oversized_semantic_value_before_mutation(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    with sqlite3.connect(database) as local:
        local.execute(
            "UPDATE requests SET request_id = ?",
            ("x" * (MAX_SEMANTIC_BYTES + 1),),
        )
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunCapacityExceeded, match="capacity|inventory|semantic|size"):
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_inventory_rejects_virtual_printf_column_before_mutation(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)

    valid_before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))
    valid_preview = RunStore.capacity_migration_status(capacity_root, (), inventory)
    assert valid_preview["state"] == "absent"
    assert isinstance(valid_preview["inventory_digest"], str)
    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == valid_before
    assert not capacity_root.exists()

    with sqlite3.connect(database) as local:
        local.execute(
            "ALTER TABLE requests ADD COLUMN generated_payload TEXT "
            "GENERATED ALWAYS AS (printf('%.*c', 262144, 'x')) VIRTUAL"
        )
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert local.execute("SELECT length(generated_payload) FROM requests").fetchone() == (262144,)
    assert database.stat().st_size < 1024 * 1024
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|schema"):
        RunStore.capacity_migration_status(capacity_root, (), inventory)

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_inventory_rejects_binding_view_before_evaluating_its_expression(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    with sqlite3.connect(database) as local:
        local.execute("DROP TABLE binding")
        local.execute(
            "CREATE VIEW binding AS SELECT json_extract('invalid', '$.x') AS checkout_key, "
            "'1' AS checkout_dev, '1' AS checkout_ino, '" + SNAPSHOT + "' AS snapshot_sha256"
        )
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|schema") as rejected:
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert not isinstance(rejected.value.__cause__, sqlite3.Error)
    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


@pytest.mark.parametrize("index_kind", ("expression", "partial"))
def test_initial_inventory_rejects_expression_or_partial_index_before_mutation(
    tmp_path,
    index_kind,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    statement = (
        "CREATE INDEX unexpected_index ON requests(substr(request_id, 1, 4))"
        if index_kind == "expression"
        else "CREATE INDEX unexpected_index ON requests(plan_sha256) WHERE plan_sha256 IS NOT NULL"
    )
    with sqlite3.connect(database) as local:
        local.execute(statement)
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|schema"):
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_initial_inventory_rejects_unexpected_check_expression_before_evaluation(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    with sqlite3.connect(database) as local:
        local.execute("PRAGMA ignore_check_constraints = ON")
        local.execute("ALTER TABLE requests RENAME TO prior_requests")
        local.execute(
            "CREATE TABLE requests (request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE, "
            "plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL, "
            "snapshot_sha256 TEXT NOT NULL, CHECK(json_extract('invalid', '$.x')))"
        )
        local.execute("INSERT INTO requests SELECT * FROM prior_requests")
        local.execute("DROP TABLE prior_requests")
        local.execute("PRAGMA ignore_check_constraints = OFF")
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|schema") as rejected:
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert not isinstance(rejected.value.__cause__, sqlite3.Error)
    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_initial_inventory_rejects_unexpected_default_expression_before_evaluation(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    with sqlite3.connect(database) as local:
        local.execute("ALTER TABLE requests RENAME TO prior_requests")
        local.execute(
            "CREATE TABLE requests (request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE, "
            "plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL, "
            "snapshot_sha256 TEXT NOT NULL DEFAULT (json_extract('invalid', '$.x')))"
        )
        local.execute("INSERT INTO requests SELECT * FROM prior_requests")
        local.execute("DROP TABLE prior_requests")
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|schema") as rejected:
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert not isinstance(rejected.value.__cause__, sqlite3.Error)
    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


@pytest.mark.parametrize("version", (1, 2, 3))
def test_canonical_legacy_schema_versions_remain_previewable(tmp_path, version):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    _legacy_index(state_root, checkout, version)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    preview = RunStore.capacity_migration_status(capacity_root, (), _inventory(state_root, checkout))

    assert preview["state"] == "absent"
    assert isinstance(preview["inventory_digest"], str)
    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_upgraded_v4_schema_remains_previewable(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 3)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _apply(capacity_root, inventory, digest)
    with sqlite3.connect(database) as local:
        assert local.execute("PRAGMA user_version").fetchone() == (4,)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    preview = RunStore.capacity_migration_status(capacity_root, (), inventory)

    assert isinstance(preview["inventory_digest"], str)
    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before


@pytest.mark.parametrize("mismatch", ("pool_path", "pool_identity", "scope"))
def test_v4_inventory_rejects_mismatched_capacity_binding_before_creating_pool(tmp_path, mismatch):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "capacity"
    _legacy_index(state_root, checkout, 3)
    inventory = _inventory(state_root, checkout)
    legacy_digest, _ = _preview(capacity_root, inventory)
    _apply(capacity_root, inventory, legacy_digest)
    (capacity_root / "reservation-capacity.sqlite3").unlink()
    v4_digest, _ = _preview(capacity_root, inventory)

    match mismatch:
        case "pool_path":
            capacity_root = tmp_path / "other-capacity"
        case "pool_identity":
            capacity_root.rename(tmp_path / "original-capacity")
            _private(capacity_root)
        case "scope":
            inventory = [
                {
                    "state_root": state_root,
                    "checkout_root": checkout,
                    "capacity_scope": _private(tmp_path / "other-scope"),
                }
            ]
    before = _tree_bytes(tmp_path)

    with pytest.raises(RunIntegrityError, match="capacity inventory binding changed"):
        _preview(capacity_root, inventory)
    with pytest.raises(RunIntegrityError, match="capacity inventory binding changed"):
        _apply(capacity_root, inventory, v4_digest)

    assert _tree_bytes(tmp_path) == before
    assert not (capacity_root / "reservation-capacity.sqlite3").exists()


@pytest.mark.parametrize("initialized_page", (False, True))
def test_exact_migration_initializes_empty_pool_only_after_attestation(tmp_path, initialized_page):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "capacity"
    _legacy_index(state_root, checkout, 3)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _private(capacity_root)
    pool = capacity_root / "reservation-capacity.sqlite3"
    pool.touch(mode=0o600)
    if initialized_page:
        with sqlite3.connect(pool) as db:
            db.execute("VACUUM")
    before = _tree_bytes(tmp_path)
    pool_identity = (pool.stat().st_dev, pool.stat().st_ino)

    retry_digest, preview = _preview(capacity_root, inventory)
    assert retry_digest == digest
    assert preview["state"] == "absent"
    with pytest.raises(RunConflict, match="capacity inventory changed"):
        _apply(capacity_root, inventory, "0" * 64)

    assert _tree_bytes(tmp_path) == before
    assert (pool.stat().st_dev, pool.stat().st_ino) == pool_identity
    result = _apply(capacity_root, inventory, digest)
    assert result == {
        "state": "ready",
        "inventory_digest": digest,
        "stores": 1,
        "requests": 1,
        "tombstones": 0,
    }
    ready = _tree_bytes(tmp_path)
    assert _apply(capacity_root, inventory, digest) == result
    assert _tree_bytes(tmp_path) == ready


@pytest.mark.parametrize("unexpected_contents", ("schema", "malformed", "journal"))
def test_migration_rejects_uninitialized_pool_with_unexpected_contents(tmp_path, unexpected_contents):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "capacity"
    _legacy_index(state_root, checkout, 3)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _private(capacity_root)
    pool = capacity_root / "reservation-capacity.sqlite3"
    pool.touch(mode=0o600)
    match unexpected_contents:
        case "schema":
            with sqlite3.connect(pool) as db:
                db.execute("CREATE TABLE unexpected (value TEXT)")
        case "malformed":
            pool.write_bytes(b"invalid SQLite header")
        case "journal":
            pool.with_name(pool.name + "-journal").touch(mode=0o600)
    before = _tree_bytes(tmp_path)

    with pytest.raises((RunIntegrityError, RunStoreBusy), match="capacity"):
        _preview(capacity_root, inventory)
    with pytest.raises((RunIntegrityError, RunStoreBusy), match="capacity|sidecar|SQLite"):
        _apply(capacity_root, inventory, digest)

    assert _tree_bytes(tmp_path) == before


@pytest.mark.parametrize(
    ("version", "table", "column", "value"),
    [
        (1, "requests", "request_id", ""),
        (1, "requests", "plan_sha256", "incomplete"),
        (2, "requests", "snapshot_sha256", "incomplete"),
        (3, "requests", "run_id", "incomplete"),
        (3, "requests", "policy_sha256", "incomplete"),
        (3, "requests", "created_at_ns", -1),
        (3, "tombstones", "retired_at_ns", -1),
        (3, "tombstones", "retirement_digest", "incomplete"),
        (3, "tombstones", "request_id", "offline:legacy-one-0"),
    ],
)
def test_invalid_saved_capacity_rows_fail_before_migration_mutates_state(tmp_path, version, table, column, value):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = _private(tmp_path / "state") / "cops-operations"
    inventory = _inventory(state_root, checkout)
    database = _legacy_index(state_root, checkout, version, tombstone_count=int(version == 3))
    original_digest, _ = _preview(capacity_root, inventory)
    with sqlite3.connect(database) as local:
        local.execute(f"UPDATE {table} SET {column} = ?", (value,))  # noqa: S608
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent), database.stat().st_ino)

    with pytest.raises(RunIntegrityError, match="reservation|tombstone"):
        _preview(capacity_root, inventory)
    with pytest.raises(RunIntegrityError, match="reservation|tombstone"):
        _apply(capacity_root, inventory, original_digest)

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent), database.stat().st_ino) == before
    assert not capacity_root.exists()


@pytest.mark.parametrize(
    ("version", "target_table", "target_column", "target_label", "source_label"),
    [
        (1, "requests", "request_id", "one-0", "one-1"),
        (3, "requests", "request_id", "one-0", "one-tombstone-0"),
        (3, "tombstones", "request_id", "one-tombstone-0", "one-0"),
        (3, "tombstones", "request_id", "one-tombstone-0", "one-tombstone-1"),
        (3, "tombstones", "run_id", "one-tombstone-0", "one-0"),
    ],
)
@pytest.mark.parametrize("with_manifest", [False, True], ids=["no-pool", "saved-manifest"])
def test_ambiguous_saved_capacity_identifiers_fail_before_migration_mutates_state(
    tmp_path, monkeypatch, version, target_table, target_column, target_label, source_label, with_manifest
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = _private(tmp_path / "state") / "cops-operations"
    inventory = _inventory(state_root, checkout)
    database = _legacy_index(state_root, checkout, version, count=2, tombstone_count=2 if version == 3 else 0)
    digest, _ = _preview(capacity_root, inventory)
    if with_manifest:
        _crash_once(monkeypatch, "manifest")
        with pytest.raises(InjectedMigrationCrash, match="manifest"):
            _apply(capacity_root, inventory, digest)
        assert _pool_state(capacity_root) == ("migrating", digest, 1, 0)

    alias = hashlib.sha256(source_label.encode("utf-8")).hexdigest()[:32]
    with sqlite3.connect(database) as local:
        local.execute(
            f"UPDATE {target_table} SET {target_column} = ? WHERE request_id = ?",  # noqa: S608
            (alias, f"offline:legacy-{target_label}"),
        )
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent), database.stat().st_ino)

    with pytest.raises(RunIntegrityError, match="identifier is ambiguous"):
        _preview(capacity_root, inventory)
    with pytest.raises(RunIntegrityError, match="identifier is ambiguous"):
        _apply(capacity_root, inventory, digest)

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent), database.stat().st_ino) == before
    assert capacity_root.exists() == with_manifest


def test_inventory_allows_request_and_run_identifier_to_match_in_one_row(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = _private(tmp_path / "state") / "cops-operations"
    inventory = _inventory(state_root, checkout)
    database = _legacy_index(state_root, checkout, 1)
    with sqlite3.connect(database) as local:
        local.execute("UPDATE requests SET request_id = run_id")
    digest, _ = _preview(capacity_root, inventory)

    assert _apply(capacity_root, inventory, digest)["requests"] == 1


def test_inventory_rejects_binding_singleton_two_without_check_constraint(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    with sqlite3.connect(database) as local:
        local.execute("UPDATE binding SET singleton = 2")
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="binding|capacity|inventory|schema"):
        RunStore.capacity_migration_status(capacity_root, (), _inventory(state_root, checkout))

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_inventory_rejects_invalid_retention_state_despite_ignored_check(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 3)
    with sqlite3.connect(database) as local:
        local.execute("PRAGMA ignore_check_constraints = ON")
        local.execute("UPDATE requests SET retention_state = 'evil'")
        local.execute("PRAGMA ignore_check_constraints = OFF")
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|inventory|retention|schema"):
        RunStore.capacity_migration_status(capacity_root, (), _inventory(state_root, checkout))

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


@pytest.mark.parametrize(
    "table_option",
    ("ON CONFLICT REPLACE", "ON CONFLICT IGNORE", "ON CONFLICT FAIL", "STRICT"),
)
def test_inventory_rejects_unsupported_sqlite_table_options(tmp_path, table_option):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    option = table_option if table_option.startswith("ON") else ""
    suffix = " STRICT" if table_option == "STRICT" else ""
    with sqlite3.connect(database) as local:
        local.execute("ALTER TABLE binding RENAME TO prior_binding")
        local.execute(
            "CREATE TABLE binding (singleton INTEGER PRIMARY KEY " + option + ", "
            "checkout_key TEXT, checkout_dev TEXT, checkout_ino TEXT, "
            "snapshot_sha256 TEXT)" + suffix
        )
        local.execute("INSERT INTO binding SELECT * FROM prior_binding")
        local.execute("DROP TABLE prior_binding")
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|inventory|schema"):
        RunStore.capacity_migration_status(capacity_root, (), _inventory(state_root, checkout))

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_initial_inventory_rejects_extra_index_before_mutation(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    with sqlite3.connect(database) as local:
        local.execute("CREATE INDEX unexpected_plan_index ON requests(plan_sha256)")
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|schema"):
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


@pytest.mark.parametrize("version", (1, 2, 3))
def test_initial_inventory_rejects_altered_version_schema_before_mutation(
    tmp_path,
    version,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, version)
    with sqlite3.connect(database) as local:
        local.execute("ALTER TABLE requests ADD COLUMN injected_metadata TEXT")
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    before = (_tree_bytes(state_root), _tree_bytes(capacity_root.parent))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|schema"):
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert (_tree_bytes(state_root), _tree_bytes(capacity_root.parent)) == before
    assert not capacity_root.exists()


def test_inventory_rejects_same_path_replacement_during_image_validation(
    tmp_path,
    monkeypatch,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    replacement = database.with_name("replacement.sqlite3")
    shutil.copyfile(database, replacement)
    replacement.chmod(0o600)
    with sqlite3.connect(replacement) as local:
        local.execute("UPDATE requests SET plan_sha256 = ?", ("d" * 64,))
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    replacement_sha256 = _file_sha256(replacement)
    original_identity = (database.stat().st_dev, database.stat().st_ino)
    replaced = False

    def checkpoint(cls, checkpoint: str, _store_key: str | None) -> None:
        del cls
        nonlocal replaced
        if checkpoint == "inventory_image" and not replaced:
            replacement.replace(database)
            replaced = True

    monkeypatch.setattr(
        RunStore,
        "_capacity_migration_checkpoint",
        classmethod(checkpoint),
    )

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|changed"):
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert replaced
    assert (database.stat().st_dev, database.stat().st_ino) != original_identity
    assert _file_sha256(database) == replacement_sha256
    assert not capacity_root.exists()


def test_inventory_rejects_state_root_swap_during_image_validation(
    tmp_path,
    monkeypatch,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    replacement_root = tmp_path / "replacement-legacy"
    shutil.copytree(state_root, replacement_root)
    replacement_root.chmod(0o700)
    moved_root = tmp_path / "original-legacy"
    before = _tree_bytes(state_root)
    swapped = False

    def checkpoint(cls, checkpoint: str, _store_key: str | None) -> None:
        del cls
        nonlocal swapped
        if checkpoint != "inventory_image" or swapped:
            return
        try:
            state_root.rename(moved_root)
            replacement_root.rename(state_root)
        except OSError as exc:
            if moved_root.exists() and not state_root.exists():
                moved_root.rename(state_root)
            pytest.skip(f"platform cannot replace an open state-root directory: {exc}")
        swapped = True

    monkeypatch.setattr(
        RunStore,
        "_capacity_migration_checkpoint",
        classmethod(checkpoint),
    )

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|changed|binding"):
        RunStore.capacity_migration_status(
            capacity_root,
            (),
            _inventory(state_root, checkout),
        )

    assert swapped
    assert _tree_bytes(moved_root) == before
    assert _tree_bytes(state_root) == before
    assert (moved_root / database.relative_to(tmp_path / "legacy")).is_file()
    assert not capacity_root.exists()


@pytest.mark.parametrize("entrypoint", ("preview", "apply"))
def test_inventory_rejects_new_wal_after_image_capture_without_mutation(
    tmp_path,
    monkeypatch,
    entrypoint,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest = _preview(capacity_root, inventory)[0] if entrypoint == "apply" else None
    before = _tree_bytes(state_root)
    wal = Path(f"{database}-wal")
    wal_bytes = b"post-precheck-wal-sidecar"
    injected = False

    def checkpoint(cls, checkpoint: str, _store_key: str | None) -> None:
        del cls
        nonlocal injected
        if checkpoint == "inventory_image" and not injected:
            wal.write_bytes(wal_bytes)
            wal.chmod(0o600)
            injected = True

    monkeypatch.setattr(
        RunStore,
        "_capacity_migration_checkpoint",
        classmethod(checkpoint),
    )

    with pytest.raises(RunStoreError, match="sidecar|capacity|database|inventory|changed"):
        if entrypoint == "preview":
            RunStore.capacity_migration_status(capacity_root, (), inventory)
        else:
            assert digest is not None
            _apply(capacity_root, inventory, digest)

    after = _tree_bytes(state_root)
    assert injected
    assert after.pop(wal.relative_to(state_root).as_posix()) == wal_bytes
    assert after == before
    assert not capacity_root.exists()


@pytest.mark.parametrize("version", (1, 2))
def test_legacy_created_at_is_stable_across_retry_after_clock_change(
    tmp_path,
    monkeypatch,
    version,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, version)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    monkeypatch.setattr(orchestration_store.time, "time_ns", lambda: 10_000)
    _crash_once(monkeypatch, "local_upgrade")

    with pytest.raises(InjectedMigrationCrash, match="local_upgrade"):
        _apply(capacity_root, inventory, digest)
    with sqlite3.connect(database) as db:
        created_at_ns = db.execute("SELECT created_at_ns FROM requests").fetchone()[0]
    assert created_at_ns == 10_000

    monkeypatch.setattr(orchestration_store.time, "time_ns", lambda: 20_000)
    assert _apply(capacity_root, inventory, digest)["state"] == "ready"

    with sqlite3.connect(database) as db:
        assert db.execute("SELECT created_at_ns FROM requests").fetchone() == (created_at_ns,)


def test_saved_progress_state_tamper_cannot_skip_import_and_mark_ready(
    tmp_path,
    monkeypatch,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_once(monkeypatch, "manifest")

    with pytest.raises(InjectedMigrationCrash, match="manifest"):
        _apply(capacity_root, inventory, digest)
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as pool:
        pool.execute("UPDATE migration_entries SET state = 'imported'")

    with pytest.raises(RunIntegrityError, match="capacity|inventory|manifest|migration|progress"):
        _apply(capacity_root, inventory, digest)

    with sqlite3.connect(database) as local:
        assert local.execute("PRAGMA user_version").fetchone() == (2,)
    assert _pool_state(capacity_root) == ("migrating", digest, 1, 1)
    assert _pool_progress(capacity_root) == (1, 0, 0)


@pytest.mark.parametrize(
    "tamper",
    ("missing", "mismatched_original", "mismatched_expected", "orphan"),
)
def test_exact_digest_retry_rejects_tampered_store_progress(
    tmp_path,
    monkeypatch,
    tamper,
):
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

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as pool:
        assert pool.execute("SELECT COUNT(*) FROM migration_progress").fetchone() == (1,)
        if tamper == "missing":
            pool.execute("DELETE FROM migration_progress")
        elif tamper == "mismatched_original":
            pool.execute(
                "UPDATE migration_progress SET original_sha256 = ?",
                ("f" * 64,),
            )
        elif tamper == "mismatched_expected":
            pool.execute(
                "UPDATE migration_progress SET expected_v4_semantic_sha256 = ?",
                ("f" * 64,),
            )
        else:
            pool.execute(
                """INSERT INTO migration_progress
                   (store_key, inventory_digest, ordinal, original_dev, original_ino,
                    original_sha256, original_version, legacy_created_at_ns,
                    expected_v4_semantic_sha256, upgraded_dev, upgraded_ino, upgraded_sha256)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)""",
                ("f" * 64, digest, 999, "1", "1", "e" * 64, 2, 1, "d" * 64),
            )
    before = (capacity_database.read_bytes(), database.read_bytes())

    with pytest.raises(RunIntegrityError, match="capacity|inventory|migration|progress"):
        _apply(capacity_root, inventory, digest)

    assert (capacity_database.read_bytes(), database.read_bytes()) == before
    assert _pool_state(capacity_root)[:2] == ("migrating", digest)


@pytest.mark.parametrize(
    "field",
    ("upgraded_dev", "upgraded_ino", "upgraded_sha256"),
)
def test_exact_digest_retry_rejects_tampered_upgraded_progress_identity(
    tmp_path,
    monkeypatch,
    field,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_once(monkeypatch, "import")

    with pytest.raises(InjectedMigrationCrash, match="import"):
        _apply(capacity_root, inventory, digest)

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as pool:
        value = pool.execute(f"SELECT {field} FROM migration_progress").fetchone()[0]
        assert value is not None
        replacement = "f" * 64 if field == "upgraded_sha256" else f"{value}9"
        if replacement == value:
            replacement = "e" * 64
        pool.execute(f"UPDATE migration_progress SET {field} = ?", (replacement,))
    before = (capacity_database.read_bytes(), database.read_bytes())

    with pytest.raises(RunIntegrityError, match="capacity|inventory|migration|progress"):
        _apply(capacity_root, inventory, digest)

    assert (capacity_database.read_bytes(), database.read_bytes()) == before
    assert _pool_state(capacity_root) == ("migrating", digest, 1, 1)


def test_exact_digest_retry_rejects_swapped_store_progress(
    tmp_path,
    monkeypatch,
):
    checkout = _private(tmp_path / "checkout")
    first_root = _private(tmp_path / "legacy-one")
    second_root = _private(tmp_path / "legacy-two")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    first_database = _legacy_index(first_root, checkout, 2, suffix="one")
    second_database = _legacy_index(second_root, checkout, 2, suffix="two")
    inventory = _inventory(first_root, checkout) + _inventory(second_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_once(monkeypatch, "local_upgrade")

    with pytest.raises(InjectedMigrationCrash, match="local_upgrade"):
        _apply(capacity_root, inventory, digest)

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as pool:
        rows = pool.execute("SELECT store_key, original_sha256 FROM migration_progress ORDER BY ordinal").fetchall()
        assert len(rows) == 2
        assert rows[0][1] != rows[1][1]
        pool.execute(
            "UPDATE migration_progress SET original_sha256 = ? WHERE store_key = ?",
            (rows[1][1], rows[0][0]),
        )
        pool.execute(
            "UPDATE migration_progress SET original_sha256 = ? WHERE store_key = ?",
            (rows[0][1], rows[1][0]),
        )
    before = (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    )

    with pytest.raises(RunIntegrityError, match="capacity|inventory|migration|progress"):
        _apply(capacity_root, inventory, digest)

    assert (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    ) == before
    assert _pool_state(capacity_root)[:2] == ("migrating", digest)


def test_exact_digest_retry_rejects_extra_schema_semantics_before_import(
    tmp_path,
    monkeypatch,
):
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
    with sqlite3.connect(database) as local:
        local.execute("CREATE TRIGGER unexpected_request_trigger AFTER UPDATE ON requests BEGIN SELECT 1; END")
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|migration|schema"):
        _apply(capacity_root, inventory, digest)

    assert _pool_state(capacity_root) == ("migrating", digest, 1, 0)
    assert _pool_progress(capacity_root) == (0, 0, 0)


@pytest.mark.parametrize("tamper", ("content", "identity"))
def test_apply_reauthenticates_inventory_after_manifest_before_local_mutation(
    tmp_path,
    monkeypatch,
    tamper,
):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    injected = False
    injected_bytes = b""
    injected_identity = (0, 0)

    def checkpoint(cls, checkpoint: str, _store_key: str | None) -> None:
        del cls
        nonlocal injected, injected_bytes, injected_identity
        if checkpoint != "manifest" or injected:
            return
        if tamper == "content":
            with sqlite3.connect(database) as local:
                local.execute("UPDATE requests SET plan_sha256 = ?", ("d" * 64,))
                assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        else:
            replacement = database.with_name("replacement.sqlite3")
            shutil.copyfile(database, replacement)
            replacement.chmod(0o600)
            replacement.replace(database)
        injected = True
        injected_bytes = database.read_bytes()
        database_stat = database.stat()
        injected_identity = (database_stat.st_dev, database_stat.st_ino)

    monkeypatch.setattr(
        RunStore,
        "_capacity_migration_checkpoint",
        classmethod(checkpoint),
    )

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|migration|changed"):
        _apply(capacity_root, inventory, digest)

    assert injected
    assert database.read_bytes() == injected_bytes
    database_stat = database.stat()
    assert (database_stat.st_dev, database_stat.st_ino) == injected_identity
    with sqlite3.connect(database) as local:
        assert local.execute("PRAGMA user_version").fetchone() == (2,)
    assert _pool_state(capacity_root) == ("migrating", digest, 1, 0)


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


def test_exact_digest_retry_accepts_authenticated_local_v4_inventory(
    tmp_path,
    monkeypatch,
):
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
    with sqlite3.connect(database) as local:
        assert local.execute("PRAGMA user_version").fetchone() == (4,)

    assert _apply(capacity_root, inventory, digest) == {
        "state": "ready",
        "inventory_digest": digest,
        "stores": 1,
        "requests": 1,
        "tombstones": 0,
    }
    with sqlite3.connect(database) as local:
        assert local.execute("PRAGMA user_version").fetchone() == (4,)
        assert local.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert _pool_state(capacity_root) == ("ready", digest, 1, 1)


def test_exact_digest_retry_rejects_changed_upgraded_database_before_import(
    tmp_path,
    monkeypatch,
):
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

    _mutate_valid_v4_database(database)
    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|migration"):
        _apply(capacity_root, inventory, digest)

    assert _pool_state(capacity_root) == ("migrating", digest, 1, 0)
    assert _pool_progress(capacity_root) == (0, 0, 0)


def test_exact_digest_retry_rejects_same_path_replacement_before_import(
    tmp_path,
    monkeypatch,
):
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

    _replace_valid_v4_database(database)
    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|migration"):
        _apply(capacity_root, inventory, digest)

    assert _pool_state(capacity_root) == ("migrating", digest, 1, 0)
    assert _pool_progress(capacity_root) == (0, 0, 0)


@pytest.mark.parametrize("tamper", ("content", "identity"))
def test_exact_digest_retry_reauthenticates_imported_entry_before_ready(
    tmp_path,
    monkeypatch,
    tamper,
):
    checkout = _private(tmp_path / "checkout")
    first_root = _private(tmp_path / "legacy-one")
    second_root = _private(tmp_path / "legacy-two")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    first_database = _legacy_index(first_root, checkout, 2, suffix="one")
    second_database = _legacy_index(second_root, checkout, 2, suffix="two")
    inventory = _inventory(first_root, checkout) + _inventory(second_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    calls = _crash_on_occurrence(monkeypatch, "local_upgrade", 2)

    with pytest.raises(InjectedMigrationCrash, match="local_upgrade"):
        _apply(capacity_root, inventory, digest)

    assert len([call for call in calls if call[0] == "local_upgrade"]) == 2
    assert _pool_state(capacity_root) == ("migrating", digest, 2, 1)
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as pool:
        manifest_json = pool.execute("SELECT manifest_json FROM migration_entries WHERE state = 'imported'").fetchone()[
            0
        ]
    imported_manifest = json.loads(manifest_json)
    imported_database = (
        Path(imported_manifest["state_root"]) / imported_manifest["checkout_key"] / "reservations.sqlite3"
    )
    assert imported_database in {first_database, second_database}
    if tamper == "content":
        _mutate_valid_v4_database(imported_database)
    else:
        _replace_valid_v4_database(imported_database)

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|migration"):
        _apply(capacity_root, inventory, digest)

    assert _pool_state(capacity_root) == ("migrating", digest, 2, 1)
    assert _pool_progress(capacity_root) == (1, 1, 1)


@pytest.mark.parametrize("tamper", ("content", "identity"))
def test_import_checkpoint_reauthenticates_before_marking_ready(tmp_path, monkeypatch, tamper):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)

    def checkpoint(cls, stage: str, store_key: str | None) -> None:
        del cls, store_key
        if stage == "import":
            if tamper == "content":
                _mutate_valid_v4_database(database)
            else:
                _replace_valid_v4_database(database)

    monkeypatch.setattr(RunStore, "_capacity_migration_checkpoint", classmethod(checkpoint))

    with pytest.raises(RunIntegrityError, match="capacity|database|inventory|migration"):
        _apply(capacity_root, inventory, digest)

    assert _pool_state(capacity_root) == ("migrating", digest, 1, 1)


@pytest.mark.parametrize("tamper", ("import_count", "request_row"))
def test_exact_digest_retry_rejects_imported_pool_row_count_mismatch(
    tmp_path,
    monkeypatch,
    tamper,
):
    checkout = _private(tmp_path / "checkout")
    first_root = _private(tmp_path / "legacy-one")
    second_root = _private(tmp_path / "legacy-two")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    first_database = _legacy_index(first_root, checkout, 2, suffix="one")
    second_database = _legacy_index(second_root, checkout, 2, suffix="two")
    inventory = _inventory(first_root, checkout) + _inventory(second_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_on_occurrence(monkeypatch, "local_upgrade", 2)

    with pytest.raises(InjectedMigrationCrash, match="local_upgrade"):
        _apply(capacity_root, inventory, digest)

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as pool:
        imported_store = pool.execute("SELECT store_key FROM migration_entries WHERE state = 'imported'").fetchone()[0]
        assert pool.execute(
            "SELECT request_count FROM imports WHERE store_key = ?",
            (imported_store,),
        ).fetchone() == (1,)
        assert pool.execute(
            "SELECT COUNT(*) FROM requests WHERE store_key = ?",
            (imported_store,),
        ).fetchone() == (1,)
        if tamper == "import_count":
            pool.execute(
                "UPDATE imports SET request_count = request_count + 1 WHERE store_key = ?",
                (imported_store,),
            )
        else:
            pool.execute("DELETE FROM requests WHERE store_key = ?", (imported_store,))
    before = (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    )

    with pytest.raises(RunIntegrityError, match="capacity|inventory|migration|progress|import"):
        _apply(capacity_root, inventory, digest)

    assert (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    ) == before
    assert _pool_state(capacity_root) == ("migrating", digest, 2, 1)


def test_exact_digest_retry_rejects_same_count_imported_pool_row_substitution(
    tmp_path,
    monkeypatch,
):
    checkout = _private(tmp_path / "checkout")
    first_root = _private(tmp_path / "legacy-one")
    second_root = _private(tmp_path / "legacy-two")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    first_database = _legacy_index(first_root, checkout, 2, suffix="one")
    second_database = _legacy_index(second_root, checkout, 2, suffix="two")
    inventory = _inventory(first_root, checkout) + _inventory(second_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_on_occurrence(monkeypatch, "local_upgrade", 2)

    with pytest.raises(InjectedMigrationCrash, match="local_upgrade"):
        _apply(capacity_root, inventory, digest)

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as pool:
        imported_store = pool.execute("SELECT store_key FROM migration_entries WHERE state = 'imported'").fetchone()[0]
        before_count = pool.execute(
            "SELECT COUNT(*) FROM requests WHERE store_key = ?",
            (imported_store,),
        ).fetchone()[0]
        assert before_count == 1
        pool.execute(
            "UPDATE requests SET plan_sha256 = ? WHERE store_key = ?",
            ("f" * 64, imported_store),
        )
        assert pool.execute(
            "SELECT COUNT(*) FROM requests WHERE store_key = ?",
            (imported_store,),
        ).fetchone() == (before_count,)
    before = (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    )

    with pytest.raises(RunIntegrityError, match="capacity|inventory|migration|progress|import"):
        _apply(capacity_root, inventory, digest)

    assert (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    ) == before
    assert _pool_state(capacity_root) == ("migrating", digest, 2, 1)


def test_migrating_v4_pool_with_imported_entry_fails_closed_on_retry(
    tmp_path,
    monkeypatch,
):
    checkout = _private(tmp_path / "checkout")
    first_root = _private(tmp_path / "legacy-one")
    second_root = _private(tmp_path / "legacy-two")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    first_database = _legacy_index(first_root, checkout, 2, suffix="one")
    second_database = _legacy_index(second_root, checkout, 2, suffix="two")
    inventory = _inventory(first_root, checkout) + _inventory(second_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_on_occurrence(monkeypatch, "local_upgrade", 2)

    with pytest.raises(InjectedMigrationCrash, match="local_upgrade"):
        _apply(capacity_root, inventory, digest)

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    assert _pool_state(capacity_root) == ("migrating", digest, 2, 1)
    with sqlite3.connect(capacity_database) as pool:
        assert pool.execute("PRAGMA user_version").fetchone() == (5,)
        pool.execute("DROP TABLE migration_progress")
        pool.execute("PRAGMA user_version = 4")
    before = (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    )

    with pytest.raises(RunIntegrityError, match="capacity|migration|progress|version"):
        _apply(capacity_root, inventory, digest)

    assert (
        capacity_database.read_bytes(),
        first_database.read_bytes(),
        second_database.read_bytes(),
    ) == before
    with sqlite3.connect(capacity_database) as pool:
        assert pool.execute("PRAGMA user_version").fetchone() == (4,)
        assert pool.execute("SELECT state, inventory_digest FROM migration WHERE singleton = 1").fetchone() == (
            "migrating",
            digest,
        )
        assert pool.execute("SELECT COUNT(*) FROM migration_entries WHERE state = 'imported'").fetchone() == (1,)


def test_exact_digest_retry_after_ready_accepts_authenticated_local_write(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    assert _apply(capacity_root, inventory, digest)["state"] == "ready"
    store = RunStore(
        state_root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    store.create_run_idempotent(
        "offline:post-ready-write",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )

    assert _apply(capacity_root, inventory, digest) == {
        "state": "ready",
        "inventory_digest": digest,
        "stores": 1,
        "requests": 2,
        "tombstones": 0,
    }


def test_ready_v4_pool_write_preserves_exact_retry(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    _legacy_index(state_root, checkout, 2)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    assert _apply(capacity_root, inventory, digest)["state"] == "ready"

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as pool:
        pool.execute("DROP TABLE migration_progress")
        pool.execute("PRAGMA user_version = 4")

    store = RunStore(
        state_root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    store.create_run_idempotent(
        "offline:ready-v4-write",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    with sqlite3.connect(capacity_database) as pool:
        assert pool.execute("PRAGMA user_version").fetchone() == (4,)
    before_retry = capacity_database.read_bytes()

    assert _apply(capacity_root, inventory, digest) == {
        "state": "ready",
        "inventory_digest": digest,
        "stores": 1,
        "requests": 2,
        "tombstones": 0,
    }
    assert capacity_database.read_bytes() == before_retry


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


@pytest.mark.parametrize(
    "tamper_target",
    ("migration_digest", "entry_digest", "capacity_scope_binding"),
)
def test_saved_manifest_tamper_fails_closed_before_import(tmp_path, monkeypatch, tamper_target):
    checkout = _private(tmp_path / "checkout")
    state_root = _private(tmp_path / "legacy")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    database = _legacy_index(state_root, checkout, 3)
    inventory = _inventory(state_root, checkout)
    digest, _ = _preview(capacity_root, inventory)
    _crash_once(monkeypatch, "manifest")
    with pytest.raises(InjectedMigrationCrash, match="manifest"):
        _apply(capacity_root, inventory, digest)

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        if tamper_target == "migration_digest":
            db.execute(
                "UPDATE migration SET inventory_digest = ? WHERE singleton = 1",
                ("d" * 64,),
            )
        elif tamper_target == "entry_digest":
            db.execute("UPDATE migration_entries SET inventory_digest = ?", ("d" * 64,))
        else:
            manifest_json = db.execute("SELECT manifest_json FROM migration_entries").fetchone()[0]
            manifest = json.loads(manifest_json)
            manifest["capacity_scope_key"] = "d" * 64
            db.execute(
                "UPDATE migration_entries SET manifest_json = ?",
                (json.dumps(manifest, sort_keys=True, separators=(",", ":")),),
            )

    with pytest.raises(RunIntegrityError, match="capacity|inventory|manifest|migration"):
        _apply(capacity_root, inventory, digest)

    with sqlite3.connect(database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (3,)
    assert _pool_progress(capacity_root) == (0, 0, 0)


@pytest.mark.parametrize(
    ("first_count", "second_count", "first_tombstones", "second_tombstones"),
    ((33, 32, 0, 0), (0, 0, 513, 512)),
    ids=("reservations", "tombstones"),
)
def test_aggregate_legacy_oversubscription_fails_before_migration_mutation(
    tmp_path,
    first_count,
    second_count,
    first_tombstones,
    second_tombstones,
):
    checkout = _private(tmp_path / "checkout")
    first_root = _private(tmp_path / "legacy-one")
    second_root = _private(tmp_path / "legacy-two")
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    first_database = _legacy_index(
        first_root,
        checkout,
        3,
        suffix="one",
        count=first_count,
        tombstone_count=first_tombstones,
    )
    second_database = _legacy_index(
        second_root,
        checkout,
        3,
        suffix="two",
        count=second_count,
        tombstone_count=second_tombstones,
    )
    inventory = _inventory(first_root, checkout) + _inventory(second_root, checkout)
    digest, preview = _preview(capacity_root, inventory)
    assert preview["state"] == "absent"
    before = (first_database.read_bytes(), second_database.read_bytes())

    with pytest.raises(RunCapacityExceeded, match="capacity|reservation"):
        _apply(capacity_root, inventory, digest)

    assert not (capacity_root / "reservation-capacity.sqlite3").exists()
    assert (first_database.read_bytes(), second_database.read_bytes()) == before
    with sqlite3.connect(first_database) as first, sqlite3.connect(second_database) as second:
        assert first.execute("PRAGMA user_version").fetchone() == (3,)
        assert second.execute("PRAGMA user_version").fetchone() == (3,)


@pytest.mark.parametrize("tombstone_count", (1023, 1024), ids=("last-slot", "exhausted"))
def test_migration_reserves_tombstone_slot_for_legacy_retirement(tmp_path, monkeypatch, tombstone_count):
    checkout = _private(tmp_path / "checkout")
    retiring_root = _private(tmp_path / "legacy-a")
    tombstone_root = _private(tmp_path / "legacy-b")
    capacity_root = _private(tmp_path / "state") / "cops-operations"
    legacy = RunStore(retiring_root, checkout, SNAPSHOT)
    tombstone_database = _legacy_index(tombstone_root, checkout, 3, count=0, tombstone_count=tombstone_count)
    retiring_request = "offline:legacy-retiring"
    competing_request = "offline:legacy-competing"
    retirement_digest = "d" * 64
    for request in (retiring_request, competing_request):
        legacy.create_run_idempotent(
            request,
            PLAN,
            b'{"policy":1}',
            {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
            lambda _run_id: b'{"state":"succeeded"}',
        )

    def crash_after_mark(checkpoint: str, _run_id: str) -> None:
        if checkpoint == "marked":
            raise InjectedMigrationCrash(checkpoint)

    monkeypatch.setattr(legacy, "_retention_checkpoint", crash_after_mark)
    retiring_database = retiring_root / legacy.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(retiring_database) as db:
        db.row_factory = sqlite3.Row
        candidates = {
            row["request_id"]: dict(row)
            for row in db.execute(
                """SELECT request_id, run_id, plan_sha256, policy_sha256,
                          snapshot_sha256, created_at_ns, 1 AS version FROM requests"""
            )
        }
    with pytest.raises(InjectedMigrationCrash, match="marked"):
        legacy.retire_reservations(retirement_digest, [candidates[retiring_request]])
    with sqlite3.connect(retiring_database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (3,)
        assert db.execute(
            "SELECT retention_state, retention_digest FROM requests WHERE request_id = ?",
            (retiring_request,),
        ).fetchone() == ("deleting", retirement_digest)

    inventory = _inventory(retiring_root, checkout) + _inventory(tombstone_root, checkout)
    digest, preview = _preview(capacity_root, inventory)
    assert preview["state"] == "absent"
    assert not capacity_root.exists()
    if tombstone_count == 1024:
        before = (retiring_database.read_bytes(), tombstone_database.read_bytes())
        with pytest.raises(RunCapacityExceeded, match="shared tombstone capacity exceeded"):
            _apply(capacity_root, inventory, digest)
        assert not capacity_root.exists()
        assert (retiring_database.read_bytes(), tombstone_database.read_bytes()) == before
        return

    _crash_once(monkeypatch, "import")
    with pytest.raises(InjectedMigrationCrash, match="import"):
        _apply(capacity_root, inventory, digest)
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        assert db.execute(
            "SELECT state, retirement_digest FROM requests WHERE request_id = ?",
            (retiring_request,),
        ).fetchone() == ("retiring", retirement_digest)

    assert _apply(capacity_root, inventory, digest) == {
        "state": "ready",
        "inventory_digest": digest,
        "stores": 2,
        "requests": 2,
        "tombstones": tombstone_count,
    }
    migrated = RunStore(retiring_root, checkout, SNAPSHOT, capacity_root=capacity_root, capacity_scope=checkout)
    before = migrated.reservation_records()
    with pytest.raises(RunCapacityExceeded, match="shared tombstone capacity"):
        migrated.retire_reservations("f" * 64, [candidates[competing_request]])
    assert migrated.reservation_records() == before

    assert migrated.recover_retirement(retirement_digest) == 1
    with sqlite3.connect(capacity_database) as db:
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (1024,)
        assert db.execute(
            "SELECT retirement_digest FROM tombstones WHERE request_id = ?",
            (retiring_request,),
        ).fetchone() == (retirement_digest,)
        assert db.execute("SELECT request_id, state, retirement_digest FROM requests").fetchall() == [
            (competing_request, "active", None)
        ]


def test_pending_reconciliation_refuses_tombstone_overflow_without_mutation(
    tmp_path,
    monkeypatch,
):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    capacity_root = state_parent / "cops-operations"
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    store = RunStore(
        state_parent / "writer",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )

    def crash_after_shared_reservation(checkpoint: str, _run_id: str) -> None:
        if checkpoint == "reserved":
            raise InjectedMigrationCrash(checkpoint)

    monkeypatch.setattr(store, "_capacity_checkpoint", crash_after_shared_reservation)
    with pytest.raises(InjectedMigrationCrash, match="reserved"):
        store.create_run_idempotent(
            "offline:headless-pending",
            PLAN,
            b'{"policy":1}',
            {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
            lambda _run_id: b'{"state":"succeeded"}',
        )

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        store_key = db.execute("SELECT store_key FROM stores").fetchone()[0]
        db.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
            (
                (
                    store_key,
                    f"offline:retired-{index}",
                    hashlib.sha256(f"retired-{index}".encode()).hexdigest()[:32],
                    1,
                    "e" * 64,
                )
                for index in range(1024)
            ),
        )

    before_ns = (1 << 63) - 1
    preview = RunStore.capacity_pending_status(
        capacity_root,
        checkout,
        before_ns=before_ns,
    )
    assert preview["state"] == "actionable"
    assert [entry["classification"] for entry in preview["pending"]] == ["headless"]
    plan_digest = preview["plan_digest"]
    assert isinstance(plan_digest, str)
    with sqlite3.connect(capacity_database) as db:
        before = (
            db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0],
            db.execute("SELECT store_key, request_id, run_id, state FROM requests").fetchall(),
            db.execute("SELECT COUNT(*) FROM pending_reconciliations").fetchone()[0],
        )

    with pytest.raises(RunCapacityExceeded, match="capacity|tombstone"):
        RunStore.reconcile_shared_capacity_pending(
            capacity_root,
            checkout,
            plan_digest,
            before_ns=before_ns,
            quiesced=True,
        )

    with sqlite3.connect(capacity_database) as db:
        after = (
            db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0],
            db.execute("SELECT store_key, request_id, run_id, state FROM requests").fetchall(),
            db.execute("SELECT COUNT(*) FROM pending_reconciliations").fetchone()[0],
        )
    assert before == after
    assert before[0] == 1024
    assert before[2] == 0
    assert (
        RunStore.capacity_pending_status(
            capacity_root,
            checkout,
            before_ns=before_ns,
        )
        == preview
    )


def test_pending_reconciliation_stale_plan_does_not_upgrade_ready_v4_pool(
    tmp_path,
    monkeypatch,
):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    capacity_root = state_parent / "cops-operations"
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    store = RunStore(
        state_parent / "writer",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )

    def crash_after_shared_reservation(checkpoint: str, _run_id: str) -> None:
        if checkpoint == "reserved":
            raise InjectedMigrationCrash(checkpoint)

    monkeypatch.setattr(store, "_capacity_checkpoint", crash_after_shared_reservation)
    with pytest.raises(InjectedMigrationCrash, match="reserved"):
        store.create_run_idempotent(
            "offline:stale-pending-plan",
            PLAN,
            b'{"policy":1}',
            {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
            lambda _run_id: b'{"state":"succeeded"}',
        )

    # Model an existing ready-v4 pool with a durable pending intent.  A normal
    # reservation write on the current code has already upgraded this fixture.
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        db.execute("DROP TABLE migration_progress")
        db.execute("PRAGMA user_version = 4")

    before_ns = (1 << 63) - 1
    preview = RunStore.capacity_pending_status(
        capacity_root,
        checkout,
        before_ns=before_ns,
    )
    assert preview["state"] == "actionable"
    stale_digest = "f" * 64
    assert stale_digest != preview["plan_digest"]
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)
    before = capacity_database.read_bytes()

    with pytest.raises(RunConflict, match="pending reservation plan changed"):
        RunStore.reconcile_shared_capacity_pending(
            capacity_root,
            checkout,
            stale_digest,
            before_ns=before_ns,
            quiesced=True,
        )

    assert capacity_database.read_bytes() == before
    with sqlite3.connect(capacity_database) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (4,)


def test_retirement_refuses_shared_tombstone_overflow_before_local_mutation(tmp_path):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    capacity_root = state_parent / "cops-operations"
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    first = RunStore(
        state_parent / "first",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    second = RunStore(
        state_parent / "second",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    first.create_run_idempotent(
        "offline:first-store-binding",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    run = second.create_run_idempotent(
        "offline:terminal-retirement",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        first_key = db.execute(
            "SELECT store_key FROM requests WHERE request_id = ?",
            ("offline:first-store-binding",),
        ).fetchone()[0]
        db.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
            (
                (
                    first_key,
                    f"offline:retired-{index}",
                    hashlib.sha256(f"retired-{index}".encode()).hexdigest()[:32],
                    1,
                    "e" * 64,
                )
                for index in range(1024)
            ),
        )

    candidate = {**second.reservation_records()[0], "version": 1}
    run_directory = second.state_root / second.checkout_key / str(run["run_id"])
    before_record = second.reservation_records()
    assert run_directory.is_dir()

    with pytest.raises(RunCapacityExceeded, match="capacity|tombstone"):
        second.retire_reservations("d" * 64, [candidate])

    assert second.reservation_records() == before_record
    assert run_directory.is_dir()
    assert not run_directory.with_name(f".retired-{run['run_id']}").exists()
    with sqlite3.connect(capacity_database) as db:
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (1024,)
        assert db.execute(
            "SELECT state FROM requests WHERE request_id = ?",
            ("offline:terminal-retirement",),
        ).fetchone() == ("active",)


@pytest.mark.parametrize("checkpoint", ("retiring", "local_retired"))
def test_retirement_intent_retry_reserves_shared_tombstone_capacity(
    tmp_path,
    monkeypatch,
    checkpoint,
):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    capacity_root = state_parent / "cops-operations"
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    retiring = RunStore(
        state_parent / "retiring",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    competing = RunStore(
        state_parent / "competing",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    retiring_run = retiring.create_run_idempotent(
        "offline:retiring-capacity",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    competing_run = competing.create_run_idempotent(
        "offline:competing-capacity",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    retiring_candidate = {**retiring.reservation_records()[0], "version": 1}
    competing_candidate = {**competing.reservation_records()[0], "version": 1}
    retirement_digest = "d" * 64
    crashed = False

    def crash_once(saved_checkpoint: str, _run_id: str) -> None:
        nonlocal crashed
        if saved_checkpoint == checkpoint and not crashed:
            crashed = True
            raise InjectedMigrationCrash(saved_checkpoint)

    monkeypatch.setattr(retiring, "_capacity_checkpoint", crash_once)
    with pytest.raises(InjectedMigrationCrash, match=checkpoint):
        retiring.retire_reservations(retirement_digest, [retiring_candidate])

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    retiring_database = retiring.state_root / retiring.checkout_key / "reservations.sqlite3"
    retiring_directory = retiring.state_root / retiring.checkout_key / str(retiring_run["run_id"])
    competing_directory = competing.state_root / competing.checkout_key / str(competing_run["run_id"])
    with sqlite3.connect(capacity_database) as db:
        assert db.execute(
            "SELECT state FROM requests WHERE request_id = ?",
            ("offline:retiring-capacity",),
        ).fetchone() == ("retiring",)
        competing_key = db.execute(
            "SELECT store_key FROM requests WHERE request_id = ?",
            ("offline:competing-capacity",),
        ).fetchone()[0]

    with pytest.raises((RunConflict, RunIntegrityError), match="retir|digest|plan"):
        retiring.retire_reservations("e" * 64, [retiring_candidate])
    with sqlite3.connect(capacity_database) as db:
        assert db.execute(
            "SELECT state FROM requests WHERE request_id = ?",
            ("offline:retiring-capacity",),
        ).fetchone() == ("retiring",)
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (0,)
        db.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
            (
                (
                    competing_key,
                    f"offline:reserved-tombstone-{index}",
                    hashlib.sha256(f"reserved-tombstone-{index}".encode()).hexdigest()[:32],
                    1,
                    "e" * 64,
                )
                for index in range(1023)
            ),
        )

    with sqlite3.connect(retiring_database) as db:
        local_request = db.execute(
            "SELECT retention_state FROM requests WHERE request_id = ?",
            ("offline:retiring-capacity",),
        ).fetchone()
        local_tombstone = db.execute(
            "SELECT retirement_digest FROM tombstones WHERE request_id = ?",
            ("offline:retiring-capacity",),
        ).fetchone()
    if checkpoint == "retiring":
        assert local_request == ("active",)
        assert local_tombstone is None
        assert retiring_directory.is_dir()
    else:
        assert local_request is None
        assert local_tombstone == (retirement_digest,)
        assert not retiring_directory.exists()

    competing_before = competing.reservation_records()
    with pytest.raises(RunCapacityExceeded, match="capacity|tombstone"):
        competing.retire_reservations("f" * 64, [competing_candidate])
    assert competing.reservation_records() == competing_before
    assert competing_directory.is_dir()
    assert not competing_directory.with_name(f".retired-{competing_run['run_id']}").exists()

    assert retiring.retire_reservations(retirement_digest, [retiring_candidate]) == {
        "retired": 1,
        "retirement_digest": retirement_digest,
    }
    with sqlite3.connect(capacity_database) as db:
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (1024,)
        assert db.execute(
            "SELECT state FROM requests WHERE request_id = ?",
            ("offline:competing-capacity",),
        ).fetchone() == ("active",)
        assert (
            db.execute(
                "SELECT 1 FROM requests WHERE request_id = ?",
                ("offline:retiring-capacity",),
            ).fetchone()
            is None
        )
    assert not retiring_directory.exists()
    assert not retiring_directory.with_name(f".retired-{retiring_run['run_id']}").exists()


def test_retirement_retry_reauthenticates_shared_binding_after_local_retired_crash(
    tmp_path,
    monkeypatch,
):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    capacity_root = state_parent / "cops-operations"
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    store = RunStore(
        state_parent / "retiring",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    store.create_run_idempotent(
        "offline:binding-retry",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    candidate = {**store.reservation_records()[0], "version": 1}
    retirement_digest = "d" * 64
    crashed = False

    def crash_once(checkpoint: str, _run_id: str) -> None:
        nonlocal crashed
        if checkpoint == "local_retired" and not crashed:
            crashed = True
            raise InjectedMigrationCrash(checkpoint)

    monkeypatch.setattr(store, "_capacity_checkpoint", crash_once)
    with pytest.raises(InjectedMigrationCrash, match="local_retired"):
        store.retire_reservations(retirement_digest, [candidate])

    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    local_database = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        db.execute(
            "UPDATE requests SET snapshot_sha256 = ? WHERE request_id = ?",
            ("f" * 64, "offline:binding-retry"),
        )
        assert db.execute(
            "SELECT state, retirement_digest FROM requests WHERE request_id = ?",
            ("offline:binding-retry",),
        ).fetchone() == ("retiring", retirement_digest)
    before = (capacity_database.read_bytes(), local_database.read_bytes())

    with pytest.raises(RunIntegrityError, match="binding|shared retirement"):
        store.retire_reservations(retirement_digest, [candidate])

    assert (capacity_database.read_bytes(), local_database.read_bytes()) == before
    with sqlite3.connect(capacity_database) as db:
        assert db.execute(
            "SELECT snapshot_sha256, state FROM requests WHERE request_id = ?",
            ("offline:binding-retry",),
        ).fetchone() == ("f" * 64, "retiring")


def test_retirement_local_tombstone_overflow_rejects_before_shared_intent_mutation(
    tmp_path,
):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    capacity_root = state_parent / "cops-operations"
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    store = RunStore(
        state_parent / "retiring",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    run = store.create_run_idempotent(
        "offline:local-tombstone-headroom",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    candidate = {**store.reservation_records()[0], "version": 1}
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    local_database = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(local_database) as db:
        db.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
            (
                (
                    f"offline:local-retired-{index}",
                    hashlib.sha256(f"local-retired-{index}".encode()).hexdigest()[:32],
                    1,
                    "e" * 64,
                )
                for index in range(1024)
            ),
        )
    run_directory = store.state_root / store.checkout_key / str(run["run_id"])
    before = (capacity_database.read_bytes(), local_database.read_bytes())

    with pytest.raises(RunCapacityExceeded, match="capacity|tombstone"):
        store.retire_reservations("d" * 64, [candidate])

    assert (capacity_database.read_bytes(), local_database.read_bytes()) == before
    assert run_directory.is_dir()
    with sqlite3.connect(capacity_database) as db:
        assert db.execute(
            "SELECT state, retirement_digest FROM requests WHERE request_id = ?",
            ("offline:local-tombstone-headroom",),
        ).fetchone() == ("active", None)


def test_retirement_batch_refuses_tombstone_overflow_before_local_mutation(tmp_path):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    capacity_root = state_parent / "cops-operations"
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    retired = RunStore(
        state_parent / "retired",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    batch = RunStore(
        state_parent / "batch",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    retired.create_run_idempotent(
        "offline:tombstone-owner",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    runs = [
        batch.create_run_idempotent(
            f"offline:batch-{index}",
            PLAN,
            b'{"policy":1}',
            {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
            lambda _run_id: b'{"state":"succeeded"}',
        )
        for index in range(2)
    ]
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        owner_key = db.execute(
            "SELECT store_key FROM requests WHERE request_id = ?",
            ("offline:tombstone-owner",),
        ).fetchone()[0]
        db.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
            (
                (
                    owner_key,
                    f"offline:batch-bound-{index}",
                    hashlib.sha256(f"batch-bound-{index}".encode()).hexdigest()[:32],
                    1,
                    "e" * 64,
                )
                for index in range(1023)
            ),
        )

    candidates = [{**record, "version": 1} for record in batch.reservation_records()]
    before_records = batch.reservation_records()
    run_directories = [batch.state_root / batch.checkout_key / str(run["run_id"]) for run in runs]
    with pytest.raises(RunCapacityExceeded, match="capacity|tombstone"):
        batch.retire_reservations("d" * 64, candidates)

    assert batch.reservation_records() == before_records
    assert all(directory.is_dir() for directory in run_directories)
    assert all(not directory.with_name(f".retired-{directory.name}").exists() for directory in run_directories)
    with sqlite3.connect(capacity_database) as db:
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (1023,)
        assert db.execute(
            "SELECT request_id, state FROM requests WHERE request_id LIKE 'offline:batch-%' ORDER BY request_id"
        ).fetchall() == [
            ("offline:batch-0", "active"),
            ("offline:batch-1", "active"),
        ]


def test_retirement_refuses_store_omitted_from_ready_migration_inventory(tmp_path):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    forgotten_root = state_parent / "forgotten"
    local = RunStore(forgotten_root, checkout, SNAPSHOT)
    run = local.create_run_idempotent(
        "offline:forgotten-store",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    local_database = forgotten_root / local.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(local_database) as db:
        request_id, run_id, created_at_ns = db.execute(
            "SELECT request_id, run_id, created_at_ns FROM requests"
        ).fetchone()
    candidate = {
        "request_id": request_id,
        "run_id": run_id,
        "created_at_ns": created_at_ns,
        "version": 1,
    }
    run_directory = forgotten_root / local.checkout_key / str(run["run_id"])
    before_database = local_database.read_bytes()

    capacity_root = state_parent / "cops-operations"
    digest, preview = _preview(capacity_root, [])
    assert preview["state"] == "absent"
    _apply(capacity_root, [], digest)
    pooled = RunStore(
        forgotten_root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )

    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared|store"):
        pooled.retire_reservations("d" * 64, [candidate])

    assert local_database.read_bytes() == before_database
    assert run_directory.is_dir()
    assert not run_directory.with_name(f".retired-{run['run_id']}").exists()
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM stores").fetchone() == (0,)
        assert db.execute("SELECT COUNT(*) FROM requests").fetchone() == (0,)
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (0,)


def test_admission_refuses_store_omitted_from_ready_migration_inventory(tmp_path):
    state_parent = _private(tmp_path / "state")
    checkout = _private(tmp_path / "checkout")
    forgotten_root = state_parent / "forgotten"
    local = RunStore(forgotten_root, checkout, SNAPSHOT)
    local.create_run_idempotent(
        "offline:forgotten-existing",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )
    local_database = forgotten_root / local.checkout_key / "reservations.sqlite3"
    before_database = local_database.read_bytes()

    capacity_root = state_parent / "cops-operations"
    digest, preview = _preview(capacity_root, [])
    assert preview["state"] == "absent"
    _apply(capacity_root, [], digest)
    pooled = RunStore(
        forgotten_root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )

    with pytest.raises((RunConflict, RunIntegrityError), match="capacity|migration|shared|store"):
        pooled.create_run_idempotent(
            "offline:forgotten-new",
            PLAN,
            b'{"policy":1}',
            {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
            lambda _run_id: b'{"state":"succeeded"}',
        )

    assert local_database.read_bytes() == before_database
    with sqlite3.connect(capacity_root / "reservation-capacity.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM stores").fetchone() == (0,)
        assert db.execute("SELECT COUNT(*) FROM requests").fetchone() == (0,)
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (0,)


@pytest.mark.parametrize(
    "entrypoint",
    ("status_inventory", "status_defaults", "apply_inventory", "apply_defaults"),
)
def test_capacity_public_apis_reject_oversized_inputs_before_path_access(tmp_path, entrypoint):
    capacity_root = tmp_path / "state" / "cops-operations"
    _private(capacity_root.parent)
    digest, _ = _preview(capacity_root, [])
    _apply(capacity_root, [], digest)
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    before_database = capacity_database.read_bytes()
    bomb = UnexpectedPathAccess()
    defaults = [bomb] * 257 if entrypoint.endswith("defaults") else []
    inventory = (
        [
            {
                "state_root": bomb,
                "checkout_root": bomb,
                "capacity_scope": bomb,
            }
        ]
        * 257
        if entrypoint.endswith("inventory")
        else []
    )

    with pytest.raises((ValueError, RunCapacityExceeded), match="capacity|256|large|many"):
        if entrypoint.startswith("status"):
            RunStore.capacity_migration_status(capacity_root, defaults, inventory)
        else:
            RunStore.migrate_shared_capacity(
                capacity_root,
                defaults,
                inventory,
                digest,
                quiesced=True,
                inventory_complete=True,
            )

    assert capacity_database.read_bytes() == before_database


def test_retirement_rejects_oversized_batch_before_candidate_or_path_access(tmp_path):
    checkout = _private(tmp_path / "checkout")
    state_root = tmp_path / "state"
    store = RunStore(state_root, checkout, SNAPSHOT)
    before_entries = tuple(state_root.iterdir())

    with pytest.raises(RunCapacityExceeded, match="capacity|1024|large|many"):
        store.retire_reservations("d" * 64, [UnexpectedCandidateAccess()] * 1025)

    assert tuple(state_root.iterdir()) == before_entries
    assert not (state_root / store.checkout_key / "reservations.sqlite3").exists()
