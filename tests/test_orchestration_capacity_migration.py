from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from cops import cli
from cops import orchestration_capacity_migration as migration
from cops.orchestration_store import (
    RunCapacityPlanChanged,
    RunConflict,
    RunStore,
    RunStoreError,
)

_DIGEST = "a" * 64
_OTHER_DIGEST = "b" * 64
_PLAN = "c" * 64
_SNAPSHOT = "d" * 64
_SQLITE_JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")


def _preview(inventory: list[dict[str, object]] | None = None) -> dict[str, object]:
    return {
        "schema_version": "cops.capacity-migration/v1",
        "state": "migrating",
        "inventory": [] if inventory is None else inventory,
        "inventory_digest": _DIGEST,
        "discovered_legacy_count": len(inventory or []),
        "imported_requests": 0,
        "imported_tombstones": 0,
    }


def _pending_preview(*, state: str = "actionable", digest: str | None = _DIGEST) -> dict[str, object]:
    pending: list[dict[str, object]] = []
    if state == "actionable":
        pending = [
            {
                "request_id_sha256": "e" * 64,
                "run_id": "f" * 32,
                "created_at_ns": 1_765_756_800_000_000_000,
                "classification": "headless",
            }
        ]
    return {
        "schema_version": "cops.capacity-pending/v1",
        "state": state,
        "before_ns": 1_765_756_800_000_000_000,
        "pending": pending,
        "plan_digest": digest,
    }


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


def _create(store: RunStore, request_id: str) -> dict[str, object]:
    return store.create_run_idempotent(
        request_id,
        _PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"succeeded"}',
    )


def _create_tombstones(store: RunStore, *, count: int, offset: int) -> None:
    _create(store, f"tombstone-schema-{offset}")
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as database:
        database.execute("DELETE FROM requests")
        database.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
            (
                (
                    f"legacy-retired-{offset + index}",
                    f"{offset + index + 1:032x}",
                    offset + index + 1,
                    "e" * 64,
                )
                for index in range(count)
            ),
        )


def _write_inventory(path: Path, entries: list[dict[str, object]]) -> None:
    path.write_text(json.dumps(entries), encoding="utf-8")
    path.chmod(0o600)


def _leave_hot_rollback_journal(registry: Path) -> None:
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
        (f"hot-{index}", f"{index + 1:032x}", index + 1, "e" * 64),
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


@pytest.mark.parametrize(
    ("platform", "relative_state_parent"),
    [("darwin", ("Library", "Application Support")), ("linux", (".local", "state"))],
)
def test_preview_is_default_and_does_not_create_fresh_home(
    monkeypatch, tmp_path, capsys, platform, relative_state_parent
):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    marker = home / "marker"
    marker.write_bytes(b"preserve")
    monkeypatch.setenv("HOME", os.fspath(home))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    observed: dict[str, object] = {}

    def status(capacity_root, default_roots, inventory):
        observed.update(
            capacity_root=capacity_root,
            default_roots=tuple(default_roots),
            inventory=inventory,
        )
        return _preview()

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)
    before = _tree(home)

    with monkeypatch.context() as platform_patch:
        platform_patch.setattr(sys, "platform", platform)
        assert cli.main(["state", "migrate-capacity"]) == 0

    assert _tree(home) == before
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["applied"] is False
    assert result["inventory_digest"] == _DIGEST
    assert "arguments" not in result["next_action"]
    assert "historical custom roots cannot be discovered" in result["next_action"]["description"]
    assert observed["inventory"] is None
    state_parent = home.joinpath(*relative_state_parent)
    capacity_root = state_parent / "cops-operations"
    assert observed["capacity_root"] == capacity_root
    assert observed["default_roots"] == (capacity_root, capacity_root / "offline", state_parent / "cops-triad")


def test_real_preview_preserves_fresh_state_tree(monkeypatch, tmp_path, capsys):
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    marker = state_parent / "marker"
    marker.write_bytes(b"preserve")
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    before = _tree(state_parent)

    assert cli.main(["state", "migrate-capacity"]) == 0

    assert _tree(state_parent) == before
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["state"] == "absent"
    assert result["inventory"] == []
    assert result["inventory_digest"] == "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    assert "arguments" not in result["next_action"]
    assert "historical custom roots cannot be discovered" in result["next_action"]["description"]


def test_explicit_empty_inventory_offers_attested_initialization(monkeypatch, tmp_path, capsys):
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(inventory_file, [])
    preview = _preview()
    preview["state"] = "absent"
    seen: list[object] = []

    def status(_capacity_root, _default_roots, supplied):
        seen.append(supplied)
        return preview

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)

    assert cli.main(["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]) == 0

    result = json.loads(capsys.readouterr().out)["result"]
    assert seen == [[]]
    assert result["next_action"]["arguments"] == [
        "python3",
        "-m",
        "cops",
        "state",
        "migrate-capacity",
        "--inventory-file",
        os.fspath(inventory_file),
        "--apply",
        _DIGEST,
        "--confirm-quiesced",
        "--inventory-complete",
    ]


@pytest.mark.parametrize(
    ("platform", "relative_state_parent"),
    [("linux", (".local", "state")), ("darwin", ("Library", "Application Support")), (None, ("xdg-state",))],
    ids=["linux", "macos", "xdg"],
)
def test_real_explicit_empty_inventory_initializes_fresh_capacity_pool(
    monkeypatch, tmp_path, capsys, platform, relative_state_parent
):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    marker = home / "marker"
    marker.write_bytes(b"preserve")
    monkeypatch.setenv("HOME", os.fspath(home))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    state_parent = home.joinpath(*relative_state_parent)
    if platform is None:
        state_parent.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(inventory_file, [])
    preview_args = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]
    attestations = ["--confirm-quiesced", "--inventory-complete"]
    before = _tree(home)

    with monkeypatch.context() as platform_patch:
        if platform is not None:
            platform_patch.setattr(sys, "platform", platform)
        assert cli.main(preview_args) == 0
        preview = json.loads(capsys.readouterr().out)["result"]
        assert preview["state"] == "absent"
        assert preview["inventory"] == []
        assert _tree(home) == before

        assert cli.main([*preview_args, "--apply", _OTHER_DIGEST, *attestations]) == 1
        assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}
        assert _tree(home) == before

        assert cli.main([*preview_args, "--apply", preview["inventory_digest"], *attestations]) == 0

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["state"] == "ready"
    assert result["applied"] is True
    assert result["inventory_digest"] == preview["inventory_digest"]
    assert (state_parent / "cops-operations" / "reservation-capacity.sqlite3").is_file()
    assert marker.read_bytes() == b"preserve"


def test_apply_rejects_default_home_change_before_creating_directories(monkeypatch, tmp_path, capsys):
    original_home = tmp_path / "original-home"
    original_home.mkdir(mode=0o700)
    new_home = tmp_path / "new-home"
    new_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", os.fspath(original_home))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(inventory_file, [])
    preview_args = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]
    assert cli.main(preview_args) == 0
    preview = json.loads(capsys.readouterr().out)["result"]
    original_status = RunStore.capacity_migration_status

    def status(*args):
        result = original_status(*args)
        monkeypatch.setenv("HOME", os.fspath(new_home))
        return result

    monkeypatch.setattr(RunStore, "capacity_migration_status", status)

    assert (
        cli.main([*preview_args, "--apply", preview["inventory_digest"], "--confirm-quiesced", "--inventory-complete"])
        == 1
    )
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "storage_unavailable"}, "ok": False}
    assert list(original_home.iterdir()) == []
    assert list(new_home.iterdir()) == []


def test_custom_inventory_is_private_nofollow_and_passed_to_store(monkeypatch, tmp_path, capsys):
    inventory = [
        {
            "state_root": os.fspath(tmp_path / "legacy"),
            "checkout_root": os.fspath(tmp_path / "checkout"),
            "snapshot_sha256": "c" * 64,
            "capacity_scope": os.fspath(tmp_path / "scope"),
        }
    ]
    source = tmp_path / "inventory.json"
    source.write_text(json.dumps(inventory), encoding="utf-8")
    source.chmod(0o600)
    seen: list[object] = []

    def status(_capacity_root, _default_roots, supplied):
        seen.append(supplied)
        return _preview(inventory)

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)

    assert cli.main(["state", "migrate-capacity", "--inventory-file", os.fspath(source)]) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert seen == [inventory]
    assert result["next_action"]["arguments"][5:7] == ["--inventory-file", os.fspath(source)]

    link = tmp_path / "inventory-link.json"
    link.symlink_to(source)
    assert cli.main(["state", "migrate-capacity", "--inventory-file", os.fspath(link)]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": {"code": "invalid_capacity_migration_request"},
        "ok": False,
    }


@pytest.mark.parametrize("mode", [0o400, 0o640, 0o644])
def test_inventory_requires_owner_only_read_write_mode(monkeypatch, tmp_path, mode, capsys):
    source = tmp_path / "inventory.json"
    _write_inventory(source, [])
    source.chmod(mode)
    called = False

    def status(*_args):
        nonlocal called
        called = True
        return _preview()

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)

    assert cli.main(["state", "migrate-capacity", "--inventory-file", os.fspath(source)]) == 1
    assert called is False
    assert json.loads(capsys.readouterr().out) == {
        "error": {"code": "invalid_capacity_migration_request"},
        "ok": False,
    }


def test_inventory_rejects_symlinked_ancestor(monkeypatch, tmp_path, capsys):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    source = private / "inventory.json"
    _write_inventory(source, [])
    alias = tmp_path / "alias"
    alias.symlink_to(private, target_is_directory=True)
    called = False

    def status(*_args):
        nonlocal called
        called = True
        return _preview()

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)

    assert cli.main(["state", "migrate-capacity", "--inventory-file", os.fspath(alias / source.name)]) == 1
    assert called is False
    assert json.loads(capsys.readouterr().out) == {
        "error": {"code": "invalid_capacity_migration_request"},
        "ok": False,
    }


def test_incomplete_discovery_has_no_apply_command(monkeypatch, capsys):
    preview = _preview()
    preview["inventory_digest"] = None
    preview["missing_inventory"] = ["/reviewed/operator/path/reservations.sqlite3"]
    monkeypatch.setattr(
        migration.RunStore,
        "capacity_migration_status",
        lambda *_args: preview,
        raising=False,
    )

    assert cli.main(["state", "migrate-capacity"]) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["inventory_digest"] is None
    assert "arguments" not in result["next_action"]
    assert "capacity_scope" in result["next_action"]["description"]


@pytest.mark.parametrize(
    ("arguments", "expected_calls"),
    [
        (["--apply", _DIGEST], 0),
        (["--apply", _DIGEST, "--confirm-quiesced"], 0),
        (["--apply", _DIGEST, "--inventory-complete"], 0),
        (["--apply", _DIGEST, "--confirm-quiesced", "--inventory-complete"], 0),
        (["--confirm-quiesced"], 0),
        (["--inventory-complete"], 0),
    ],
)
def test_apply_requires_both_explicit_attestations(monkeypatch, arguments, expected_calls, capsys):
    calls = 0

    def status(*_args):
        nonlocal calls
        calls += 1
        return _preview()

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)

    assert cli.main(["state", "migrate-capacity", *arguments]) == 1
    assert calls == expected_calls
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "invalid_capacity_migration_request"


def test_apply_delegates_digest_validation_to_store_without_preview(monkeypatch, tmp_path, capsys):
    calls: list[tuple[object, ...]] = []
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(inventory_file, [])

    def status(*_args):
        raise AssertionError("apply must not recanonicalize the reviewed inventory")

    def apply(capacity_root, default_roots, supplied, digest, *, quiesced, inventory_complete, create_capacity_root):
        assert callable(create_capacity_root)
        calls.append((capacity_root, tuple(default_roots), supplied, digest, quiesced, inventory_complete))
        raise RunConflict("capacity inventory changed")

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)
    monkeypatch.setattr(migration.RunStore, "migrate_shared_capacity", apply, raising=False)

    assert (
        cli.main(
            [
                "state",
                "migrate-capacity",
                "--inventory-file",
                os.fspath(inventory_file),
                "--apply",
                _OTHER_DIGEST,
                "--confirm-quiesced",
                "--inventory-complete",
            ]
        )
        == 1
    )
    assert calls[0][2:] == ([], _OTHER_DIGEST, True, True)
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}


def test_apply_passes_reviewed_inventory_digest_and_attestations(monkeypatch, tmp_path, capsys):
    inventory = [{"reviewed": "entry"}]
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(inventory_file, inventory)
    calls: list[tuple[object, ...]] = []

    def status(*_args):
        raise AssertionError("apply must not preview after a durable migration checkpoint")

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)

    def apply(capacity_root, default_roots, supplied, digest, *, quiesced, inventory_complete, create_capacity_root):
        assert callable(create_capacity_root)
        calls.append((capacity_root, tuple(default_roots), supplied, digest, quiesced, inventory_complete))
        return {"schema_version": "cops.capacity-migration/v1", "state": "ready", "imported_requests": 65}

    monkeypatch.setattr(migration.RunStore, "migrate_shared_capacity", apply, raising=False)

    assert (
        cli.main(
            [
                "state",
                "migrate-capacity",
                "--inventory-file",
                os.fspath(inventory_file),
                "--apply",
                _DIGEST,
                "--confirm-quiesced",
                "--inventory-complete",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["applied"] is True
    assert result["state"] == "ready"
    assert result["imported_requests"] == 65
    assert calls[0][2:] == (inventory, _DIGEST, True, True)


@pytest.mark.skipif(os.name != "posix", reason="RunStore and migration checkpoints require POSIX")
@pytest.mark.parametrize("checkpoint", ["local_upgrade", "import", "ready"])
def test_real_migration_apply_retries_exact_digest_after_durable_checkpoint(
    monkeypatch,
    tmp_path,
    checkpoint,
    capsys,
):
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    legacy = RunStore(state_parent / "custom-legacy", checkout, _SNAPSHOT)
    _create(legacy, f"lost-ack-{checkpoint}")
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(
        inventory_file,
        [
            {
                "state_root": os.fspath(legacy.state_root),
                "checkout_root": os.fspath(checkout),
                "capacity_scope": os.fspath(checkout),
            }
        ],
    )
    preview_args = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]
    assert cli.main(preview_args) == 0
    digest = json.loads(capsys.readouterr().out)["result"]["inventory_digest"]
    apply_args = [
        *preview_args,
        "--apply",
        digest,
        "--confirm-quiesced",
        "--inventory-complete",
    ]

    class SimulatedLostAcknowledgement(BaseException):
        pass

    def lose_acknowledgement(_cls, observed: str, _store_key: str | None) -> None:
        if observed == checkpoint:
            raise SimulatedLostAcknowledgement

    with monkeypatch.context() as interrupted:
        interrupted.setattr(
            RunStore,
            "_capacity_migration_checkpoint",
            classmethod(lose_acknowledgement),
        )
        with pytest.raises(SimulatedLostAcknowledgement):
            cli.main(apply_args)
    capsys.readouterr()

    assert cli.main(apply_args) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["state"] == "ready"
    assert result["inventory_digest"] == digest
    assert result["requests"] == 1


def test_storage_errors_are_sanitized(monkeypatch, capsys):
    def status(*_args):
        raise RunStoreError("private path and database detail")

    monkeypatch.setattr(migration.RunStore, "capacity_migration_status", status, raising=False)

    assert cli.main(["state", "migrate-capacity"]) == 1
    output = capsys.readouterr().out
    assert "private path" not in output
    assert json.loads(output) == {"error": {"code": "storage_unavailable"}, "ok": False}


@pytest.mark.skipif(os.name != "posix", reason="RunStore and the crash fixture require POSIX")
def test_preview_and_apply_preflight_preserve_hot_legacy_journal(monkeypatch, tmp_path, capsys):
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    state_root = state_parent / "cops-operations"
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    store = RunStore(state_root, checkout, _SNAPSHOT)
    _create(store, "hot-journal")
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(
        inventory_file,
        [
            {
                "state_root": os.fspath(state_root),
                "checkout_root": os.fspath(checkout),
                "capacity_scope": os.fspath(checkout),
            }
        ],
    )
    assert cli.main(["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]) == 0
    digest = json.loads(capsys.readouterr().out)["result"]["inventory_digest"]

    registry = state_root / store.checkout_key / "reservations.sqlite3"
    journal = registry.with_name(registry.name + "-journal")
    _leave_hot_rollback_journal(registry)
    assert journal.is_file()
    assert journal.stat().st_size > 512
    assert journal.read_bytes().startswith(_SQLITE_JOURNAL_MAGIC)
    before_database = registry.read_bytes()
    before_journal = journal.read_bytes()
    before_entries = {path.name for path in registry.parent.iterdir()}

    preview_args = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]
    assert cli.main(preview_args) == 1
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}
    assert registry.read_bytes() == before_database
    assert journal.read_bytes() == before_journal
    assert {path.name for path in registry.parent.iterdir()} == before_entries

    apply_args = [
        *preview_args,
        "--apply",
        digest,
        "--confirm-quiesced",
        "--inventory-complete",
    ]
    assert cli.main(apply_args) == 1
    assert json.loads(capsys.readouterr().out) == {"error": {"code": "conflict"}, "ok": False}
    assert registry.read_bytes() == before_database
    assert journal.read_bytes() == before_journal
    assert {path.name for path in registry.parent.iterdir()} == before_entries


@pytest.mark.parametrize(
    ("row_kind", "first_count", "second_count"),
    (("requests", 33, 32), ("tombstones", 513, 512)),
    ids=("requests", "tombstones"),
)
def test_apply_rejects_oversubscribed_inventory_before_mutation(
    monkeypatch,
    tmp_path,
    capsys,
    row_kind,
    first_count,
    second_count,
):
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    capacity_root = state_parent / "cops-operations"
    stores = (
        RunStore(capacity_root, checkout, _SNAPSHOT),
        RunStore(state_parent / "custom-legacy", checkout, _SNAPSHOT),
    )
    if row_kind == "requests":
        for store_number, (store, count) in enumerate(zip(stores, (first_count, second_count), strict=True)):
            for request_number in range(count):
                _create(store, f"legacy-{store_number}-{request_number}")
    else:
        _create_tombstones(stores[0], count=first_count, offset=0)
        _create_tombstones(stores[1], count=second_count, offset=first_count)
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(
        inventory_file,
        [
            {
                "state_root": os.fspath(store.state_root),
                "checkout_root": os.fspath(checkout),
                "capacity_scope": os.fspath(checkout),
            }
            for store in stores
        ],
    )
    before = tuple(_tree(store.state_root) for store in stores)
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    preview_args = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]
    assert cli.main(preview_args) == 0
    digest = json.loads(capsys.readouterr().out)["result"]["inventory_digest"]
    assert tuple(_tree(store.state_root) for store in stores) == before
    assert not capacity_database.exists()

    assert (
        cli.main(
            [
                *preview_args,
                "--apply",
                digest,
                "--confirm-quiesced",
                "--inventory-complete",
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out) == {
        "error": {"code": "conflict"},
        "ok": False,
    }
    assert tuple(_tree(store.state_root) for store in stores) == before
    assert not capacity_database.exists()


def test_custom_only_preview_is_noncreating_and_apply_creates_pool(monkeypatch, tmp_path, capsys):
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    capacity_root = state_parent / "cops-operations"
    legacy = RunStore(state_parent / "custom-legacy", checkout, _SNAPSHOT)
    _create(legacy, "custom-only")
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(
        inventory_file,
        [
            {
                "state_root": os.fspath(legacy.state_root),
                "checkout_root": os.fspath(checkout),
                "capacity_scope": os.fspath(checkout),
            }
        ],
    )
    preview_args = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]

    assert not capacity_root.exists()
    assert cli.main(preview_args) == 0
    preview = json.loads(capsys.readouterr().out)["result"]
    assert not capacity_root.exists()

    assert (
        cli.main(
            [
                *preview_args,
                "--apply",
                preview["inventory_digest"],
                "--confirm-quiesced",
                "--inventory-complete",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["state"] == "ready"
    assert result["requests"] == 1
    assert capacity_root.is_dir()


@pytest.mark.skipif(os.name != "posix", reason="RunStore and the crash fixture require POSIX")
def test_real_headless_pending_intent_is_previewed_and_reclaimed(monkeypatch, tmp_path, capsys):
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", os.fspath(state_parent))
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    inventory_file = tmp_path / "inventory.json"
    _write_inventory(inventory_file, [])
    migration_args = ["state", "migrate-capacity", "--inventory-file", os.fspath(inventory_file)]

    assert cli.main(migration_args) == 0
    migration_preview = json.loads(capsys.readouterr().out)["result"]
    assert (
        cli.main(
            [
                *migration_args,
                "--apply",
                migration_preview["inventory_digest"],
                "--confirm-quiesced",
                "--inventory-complete",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["result"]["state"] == "ready"

    store = RunStore(
        state_parent / "writer",
        checkout,
        _SNAPSHOT,
        capacity_root=state_parent / "cops-operations",
        capacity_scope=checkout,
    )

    class SimulatedCapacityCrash(BaseException):
        pass

    def crash_after_shared_reservation(checkpoint: str, _run_id: str) -> None:
        if checkpoint == "reserved":
            raise SimulatedCapacityCrash

    monkeypatch.setattr(store, "_capacity_checkpoint", crash_after_shared_reservation)
    with pytest.raises(SimulatedCapacityCrash):
        _create(store, "headless-pending")

    reconcile_args = [
        "state",
        "reconcile-capacity",
        "--capacity-scope",
        os.fspath(checkout),
        "--before",
        "2999-01-01T00:00:00Z",
    ]
    assert cli.main(reconcile_args) == 0
    preview = json.loads(capsys.readouterr().out)["result"]
    assert preview["state"] == "actionable"
    assert [item["classification"] for item in preview["pending"]] == ["headless"]

    apply_args = [
        *reconcile_args,
        "--apply",
        preview["plan_digest"],
        "--confirm-quiesced",
    ]
    original_reconcile = RunStore.reconcile_shared_capacity_pending

    class SimulatedLostAcknowledgement(BaseException):
        pass

    def commit_then_lose_ack(
        _cls,
        capacity_root,
        capacity_scope,
        plan_digest,
        *,
        before_ns,
        quiesced,
    ):
        original_reconcile(
            capacity_root,
            capacity_scope,
            plan_digest,
            before_ns=before_ns,
            quiesced=quiesced,
        )
        raise SimulatedLostAcknowledgement

    with monkeypatch.context() as interrupted:
        interrupted.setattr(
            RunStore,
            "reconcile_shared_capacity_pending",
            classmethod(commit_then_lose_ack),
        )
        with pytest.raises(SimulatedLostAcknowledgement):
            cli.main(apply_args)
    capsys.readouterr()

    assert cli.main(apply_args) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["state"] == "reconciled"
    assert result["promoted_count"] == 0
    assert result["reclaimed_count"] == 1

    assert cli.main(reconcile_args) == 0
    final_preview = json.loads(capsys.readouterr().out)["result"]
    assert final_preview["state"] == "empty"
    assert final_preview["pending"] == []


def test_pending_preview_returns_exact_digest_bound_reconciliation_command(monkeypatch, tmp_path, capsys):
    scope = tmp_path / "checkout"
    scope.mkdir(mode=0o700)
    seen: list[tuple[object, ...]] = []

    def status(capacity_root, capacity_scope, *, before_ns):
        seen.append((capacity_root, capacity_scope, before_ns))
        return _pending_preview()

    monkeypatch.setattr(migration.RunStore, "capacity_pending_status", status, raising=False)

    assert (
        cli.main(
            [
                "state",
                "reconcile-capacity",
                "--capacity-scope",
                os.fspath(scope),
                "--before",
                "2025-12-15T00:00:00+00:00",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["pending"][0]["classification"] == "headless"
    assert result["next_action"]["arguments"] == [
        "python3",
        "-m",
        "cops",
        "state",
        "reconcile-capacity",
        "--capacity-scope",
        os.fspath(scope),
        "--before",
        "2025-12-15T00:00:00Z",
        "--apply",
        _DIGEST,
        "--confirm-quiesced",
    ]
    assert seen[0][1:] == (scope, 1_765_756_800_000_000_000)


@pytest.mark.parametrize(
    "arguments",
    [
        ["--apply", _DIGEST],
        ["--confirm-quiesced"],
    ],
)
def test_pending_apply_requires_explicit_quiescence_before_preview(monkeypatch, tmp_path, arguments, capsys):
    scope = tmp_path / "checkout"
    scope.mkdir(mode=0o700)
    called = False

    def status(*_args, **_kwargs):
        nonlocal called
        called = True
        return _pending_preview()

    monkeypatch.setattr(migration.RunStore, "capacity_pending_status", status, raising=False)

    assert (
        cli.main(
            [
                "state",
                "reconcile-capacity",
                "--capacity-scope",
                os.fspath(scope),
                "--before",
                "2025-12-15T00:00:00Z",
                *arguments,
            ]
        )
        == 1
    )
    assert called is False
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "invalid_capacity_reconciliation_request"


def test_pending_apply_delegates_digest_validation_to_store_without_preview(monkeypatch, tmp_path, capsys):
    scope = tmp_path / "checkout"
    scope.mkdir(mode=0o700)
    applied = False

    def status(*_args, **_kwargs):
        raise AssertionError("apply must not recalculate a plan after a durable receipt")

    monkeypatch.setattr(migration.RunStore, "capacity_pending_status", status, raising=False)

    def apply(*_args, **_kwargs):
        nonlocal applied
        applied = True
        raise RunCapacityPlanChanged("pending reservations changed after preview")

    monkeypatch.setattr(migration.RunStore, "reconcile_shared_capacity_pending", apply, raising=False)

    assert (
        cli.main(
            [
                "state",
                "reconcile-capacity",
                "--capacity-scope",
                os.fspath(scope),
                "--before",
                "2025-12-15T00:00:00Z",
                "--apply",
                _OTHER_DIGEST,
                "--confirm-quiesced",
            ]
        )
        == 1
    )
    assert applied is True
    error = json.loads(capsys.readouterr().out)["error"]
    assert error == {
        "code": "pending_plan_changed",
        "next_action": {
            "description": "rerun preview and review the current pending-intent plan before applying",
            "arguments": [
                "python3",
                "-m",
                "cops",
                "state",
                "reconcile-capacity",
                "--capacity-scope",
                os.fspath(scope),
                "--before",
                "2025-12-15T00:00:00Z",
            ],
        },
    }


def test_pending_store_race_requires_fresh_preview(monkeypatch, tmp_path, capsys):
    scope = tmp_path / "checkout"
    scope.mkdir(mode=0o700)

    def status(*_args, **_kwargs):
        raise AssertionError("apply must defer durable-plan validation to the store")

    monkeypatch.setattr(migration.RunStore, "capacity_pending_status", status, raising=False)

    def apply(*_args, **_kwargs):
        raise RunCapacityPlanChanged("pending reservations changed after preview")

    monkeypatch.setattr(migration.RunStore, "reconcile_shared_capacity_pending", apply, raising=False)

    assert (
        cli.main(
            [
                "state",
                "reconcile-capacity",
                "--capacity-scope",
                os.fspath(scope),
                "--before",
                "2025-12-14T19:00:00-05:00",
                "--apply",
                _DIGEST,
                "--confirm-quiesced",
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out) == {
        "error": {
            "code": "pending_plan_changed",
            "next_action": {
                "description": "rerun preview and review the current pending-intent plan before applying",
                "arguments": [
                    "python3",
                    "-m",
                    "cops",
                    "state",
                    "reconcile-capacity",
                    "--capacity-scope",
                    os.fspath(scope),
                    "--before",
                    "2025-12-15T00:00:00Z",
                ],
            },
        },
        "ok": False,
    }


def test_pending_apply_passes_exact_scope_cutoff_digest_and_quiescence(monkeypatch, tmp_path, capsys):
    scope = tmp_path / "checkout"
    scope.mkdir(mode=0o700)
    calls: list[tuple[object, ...]] = []

    def status(*_args, **_kwargs):
        raise AssertionError("apply must not recalculate a plan after a durable receipt")

    monkeypatch.setattr(migration.RunStore, "capacity_pending_status", status, raising=False)

    def apply(capacity_root, capacity_scope, digest, *, before_ns, quiesced):
        calls.append((capacity_root, capacity_scope, digest, before_ns, quiesced))
        return {
            "schema_version": "cops.capacity-pending/v1",
            "state": "reconciled",
            "plan_digest": digest,
            "promoted_count": 1,
            "reclaimed_count": 1,
        }

    monkeypatch.setattr(migration.RunStore, "reconcile_shared_capacity_pending", apply, raising=False)

    assert (
        cli.main(
            [
                "state",
                "reconcile-capacity",
                "--capacity-scope",
                os.fspath(scope),
                "--before",
                "2025-12-15T00:00:00Z",
                "--apply",
                _DIGEST,
                "--confirm-quiesced",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["state"] == "reconciled"
    assert result["applied"] is True
    assert calls[0][1:] == (scope, _DIGEST, 1_765_756_800_000_000_000, True)
