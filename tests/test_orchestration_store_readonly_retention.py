"""Store regressions for mutation-free retention preview reads."""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime

import pytest

from cops import orchestration_retention as retention
from cops.orchestration_store import RunIntegrityError, RunStore

PLAN = "a" * 64
SNAPSHOT = "b" * 64
SQLITE_JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")


def _store(tmp_path) -> RunStore:
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    return RunStore(tmp_path / "private", checkout, SNAPSHOT)


def _create(store: RunStore, request_id: str) -> dict:
    return store.create_run_idempotent(
        request_id,
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )


def _downgrade_reservations_to_v2(registry) -> None:
    with sqlite3.connect(registry) as db:
        db.execute("""CREATE TABLE requests_v2 (
            request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
            plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
            snapshot_sha256 TEXT NOT NULL
        )""")
        db.execute(
            """INSERT INTO requests_v2
               SELECT request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256 FROM requests"""
        )
        db.execute("DROP TABLE requests")
        db.execute("ALTER TABLE requests_v2 RENAME TO requests")
        db.execute("DROP TABLE tombstones")
        db.execute("PRAGMA user_version = 2")
        db.commit()


def _leave_hot_rollback_journal(registry) -> None:
    script = """
import os
import signal
import sqlite3
import sys

db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("PRAGMA journal_mode = DELETE")
db.execute("PRAGMA synchronous = FULL")
db.execute("PRAGMA cache_size = 1")
db.execute("BEGIN IMMEDIATE")
for index in range(256):
    db.execute(
        "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
        (f"hot-{index}", f"{index + 1:032x}", index + 1, "c" * 64),
    )
os.kill(os.getpid(), signal.SIGKILL)
"""
    completed = subprocess.run(
        [sys.executable, "-c", script, os.fspath(registry)],
        check=False,
        capture_output=True,
        timeout=10,
    )
    assert completed.returncode == -signal.SIGKILL


def test_legacy_v2_retention_preview_requires_explicit_migration_without_mutation(tmp_path, monkeypatch, capsys):
    store = _store(tmp_path)
    _create(store, "legacy-v2")
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    _downgrade_reservations_to_v2(registry)
    before_bytes = registry.read_bytes()
    before_entries = {path.name for path in registry.parent.iterdir()}

    with pytest.raises(RunIntegrityError, match="reservation schema migration required"):
        retention.build_plan(
            store,
            datetime.now(UTC).isoformat(),
            [],
            classifier=lambda _store, _reservation: ("succeeded", True, False, 1),
        )

    assert registry.read_bytes() == before_bytes
    assert {path.name for path in registry.parent.iterdir()} == before_entries
    with sqlite3.connect(registry) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        assert "created_at_ns" not in {row[1] for row in db.execute("PRAGMA table_info(requests)")}

    monkeypatch.setattr(retention, "_retention_stores", lambda: [("offline", store)])
    assert retention.command_retire(datetime.now(UTC).isoformat(), None, []) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": {"code": "integrity_error"},
        "ok": False,
    }
    assert registry.read_bytes() == before_bytes
    assert {path.name for path in registry.parent.iterdir()} == before_entries


def test_writable_admission_migrates_legacy_v2_reservations(tmp_path):
    store = _store(tmp_path)
    _create(store, "legacy-v2")
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    _downgrade_reservations_to_v2(registry)

    _create(store, "explicit-writable-migration")
    with sqlite3.connect(registry) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (3,)
        assert db.execute("SELECT created_at_ns > 0 FROM requests WHERE request_id = 'legacy-v2'").fetchone() == (1,)


@pytest.mark.skipif(os.name != "posix", reason="RunStore and the crash fixture require POSIX")
def test_hot_journal_preview_fails_sanitized_without_recovery_mutation(tmp_path, monkeypatch, capsys):
    store = _store(tmp_path)
    _create(store, "hot-journal")
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    journal = registry.with_name(registry.name + "-journal")
    _leave_hot_rollback_journal(registry)
    assert journal.is_file()
    assert journal.stat().st_size > 512
    assert journal.read_bytes().startswith(SQLITE_JOURNAL_MAGIC)
    before_database = registry.read_bytes()
    before_journal = journal.read_bytes()
    before_entries = {path.name for path in registry.parent.iterdir()}

    monkeypatch.setattr(retention, "_retention_stores", lambda: [("offline", store)])
    assert retention.command_retire(datetime.now(UTC).isoformat(), None, []) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": {"code": "integrity_error"},
        "ok": False,
    }
    assert registry.read_bytes() == before_database
    assert journal.is_file()
    assert journal.read_bytes() == before_journal
    assert {path.name for path in registry.parent.iterdir()} == before_entries
