"""Regression coverage for non-mutating retention preview reads."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from cops import orchestration_retention as retention
from cops.orchestration_store import RunStore
from cops.triad_workflow import TriadWorkflow

PLAN = "a" * 64
SNAPSHOT = "b" * 64
BEFORE = "2999-01-01T00:00:00Z"
_JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")


def _store(tmp_path: Path) -> RunStore:
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    return RunStore(tmp_path / "private", checkout, SNAPSHOT)


def _migrate_legacy_store(store: RunStore) -> RunStore:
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
        SNAPSHOT,
        capacity_root=store.state_root,
        capacity_scope=store.checkout_dir,
    )


def _leave_hot_journal(store: RunStore, run_id: str) -> tuple[Path, Path]:
    database = store.state_root / store.checkout_key / run_id / "run.sqlite3"
    script = textwrap.dedent(
        """
        import hashlib
        import os
        import sqlite3
        import sys

        database = sqlite3.connect(sys.argv[1], isolation_level=None)
        database.execute("PRAGMA cache_size = 1")
        database.execute("BEGIN IMMEDIATE")
        raw = b'{"source":"interrupted-retention-preview"}'
        digest = hashlib.sha256(raw).hexdigest()
        database.execute("INSERT INTO evidence VALUES (?, ?)", (digest, raw))
        database.execute("INSERT INTO handoffs VALUES (?, ?, ?, ?)", ("interrupted", "a", "b", 2))
        database.execute(
            "INSERT INTO history VALUES (?, ?, ?, ?)",
            (2, "interrupted", digest, "recorded"),
        )
        database.execute("UPDATE binding SET version = 2")
        os._exit(0)
        """
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, str(database)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert completed.returncode == 0, completed.stderr
    journal = database.with_name(database.name + "-journal")
    assert journal.read_bytes().startswith(_JOURNAL_MAGIC)
    return database, journal


def test_retention_preview_preserves_hot_run_database_and_journal(tmp_path):
    store = _store(tmp_path)
    run = TriadWorkflow(store).start_idempotent("triad-hot-preview", PLAN, critical=False)
    store = _migrate_legacy_store(store)
    database, journal = _leave_hot_journal(store, run["run_id"])
    run_directory = database.parent
    entries_before = sorted(path.name for path in run_directory.iterdir())
    database_before = database.read_bytes()
    journal_before = journal.read_bytes()

    plan = retention.build_plan(store, BEFORE, [])

    assert plan["eligible"] == []
    assert [(item["request_id"], item["reason"]) for item in plan["blocked"]] == [
        ("triad-hot-preview", "verification_failed")
    ]
    assert sorted(path.name for path in run_directory.iterdir()) == entries_before
    assert database.read_bytes() == database_before
    assert journal.read_bytes() == journal_before


def test_retention_apply_preflight_preserves_hot_run_database_and_journal(tmp_path, monkeypatch):
    store = _store(tmp_path)
    run = TriadWorkflow(store).start_idempotent("triad-hot-apply", PLAN, critical=False)
    store = _migrate_legacy_store(store)
    preview = retention._scoped_plans("triad", store, BEFORE, [])[0][1]
    database, journal = _leave_hot_journal(store, run["run_id"])
    run_directory = database.parent
    entries_before = sorted(path.name for path in run_directory.iterdir())
    database_before = database.read_bytes()
    journal_before = journal.read_bytes()
    monkeypatch.setattr(retention, "_retention_stores", lambda: [("triad", store)])

    with pytest.raises(ValueError, match="--apply must equal the current dry-run plan digest"):
        retention.retire(BEFORE, preview["plan_digest"], [])

    assert sorted(path.name for path in run_directory.iterdir()) == entries_before
    assert database.read_bytes() == database_before
    assert journal.read_bytes() == journal_before


def test_ordinary_read_still_recovers_hot_run(tmp_path):
    store = _store(tmp_path)
    run = TriadWorkflow(store).start_idempotent("triad-hot-runtime", PLAN, critical=False)
    database, journal = _leave_hot_journal(store, run["run_id"])
    database_before = database.read_bytes()

    recovered = store.read_run(run["run_id"])

    assert recovered["version"] == run["version"]
    assert database.read_bytes() != database_before
    assert not journal.exists()
