"""Focused acceptance tests for bounded operator-only state retirement."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import textwrap
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cops import cli
from cops import operations as public_operations
from cops import operations_detection_quality as quality
from cops import operations_lifecycle as lifecycle_module
from cops import operations_security_logging as logging_review
from cops import orchestration_retention as retention
from cops import triad_operations as public_triad
from cops.operations_lifecycle import OfflineDelegations, OperationsLifecycle, _store_error
from cops.orchestration_store import (
    RunCapacityExceeded,
    RunConflict,
    RunIdempotencyExpired,
    RunIntegrityError,
    RunStore,
    RunStoreError,
)

PLAN = "a" * 64
SNAPSHOT = "b" * 64
BEFORE = "2999-01-01T00:00:00Z"


def _capacity_roots(capacity_root: Path) -> tuple[Path, ...]:
    return (capacity_root, capacity_root / "offline", capacity_root.parent / "cops-triad")


def _migrate_empty_capacity(capacity_root: Path, capacity_scope: Path) -> None:
    roots = _capacity_roots(capacity_root)
    preview = RunStore.capacity_migration_status(capacity_root, roots, [])
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    assert (
        RunStore.migrate_shared_capacity(
            capacity_root,
            roots,
            [],
            digest,
            quiesced=True,
            inventory_complete=True,
        )["state"]
        == "ready"
    )


def _bound_store(state_root: Path, checkout: Path, snapshot: str = SNAPSHOT) -> RunStore:
    _migrate_empty_capacity(state_root, checkout)
    return RunStore(
        state_root,
        checkout,
        snapshot,
        capacity_root=state_root,
        capacity_scope=checkout,
    )


@pytest.fixture
def store(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    return _bound_store(tmp_path / "private", checkout)


def _create(store: RunStore, request_id: str = "offline:retention") -> dict:
    return store.create_run_idempotent(
        request_id,
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"queued"}',
    )


def _plan(store: RunStore, *, state="succeeded", terminal=True, abandonable=False):
    return retention.build_plan(
        store,
        BEFORE,
        [],
        classifier=lambda _store, reservation: (state, terminal, abandonable, 1),
    )


def test_cutoff_conversion_uses_exact_integer_nanoseconds():
    canonical, before_ns = retention._before("2026-12-14T12:34:56.000001Z")

    assert canonical == "2026-12-14T12:34:56.000001Z"
    assert before_ns == 1_797_251_696_000_001_000


def test_dry_run_then_exact_apply_releases_reservation_and_expires_key(store):
    run = _create(store)
    plan = _plan(store)

    assert plan["eligible"][0]["version"] == 1
    applied = store.retire_reservations(plan["plan_digest"], plan["eligible"])

    assert applied == {"retired": 1, "retirement_digest": plan["plan_digest"]}
    assert store.reservation_records() == []
    with pytest.raises(RunIdempotencyExpired):
        _create(store)
    assert not (store.state_root / store.checkout_key / run["run_id"]).exists()
    # Retrying the identical durable operation is stable and does not recreate state.
    assert store.retire_reservations(plan["plan_digest"], plan["eligible"])["retired"] == 1


def test_active_guard_only_allows_explicitly_named_abandonable_run(store):
    run = _create(store)
    blocked = retention.build_plan(
        store,
        BEFORE,
        [],
        classifier=lambda _store, _reservation: ("queued", False, True, 1),
    )
    assert blocked["eligible"] == []
    assert blocked["blocked"][0]["reason"] == "active_run"

    allowed = retention.build_plan(
        store,
        BEFORE,
        [run["run_id"]],
        classifier=lambda _store, _reservation: ("queued", False, True, 1),
    )
    assert allowed["eligible"][0]["reason"] == "guarded_abandonment"

    unsafe = retention.build_plan(
        store,
        BEFORE,
        [run["run_id"]],
        classifier=lambda _store, _reservation: ("running", False, False, 1),
    )
    assert unsafe["eligible"] == []


def test_apply_revalidates_authenticated_version_while_locked(store):
    run = _create(store)
    plan = _plan(store)
    store.append_transition(
        run["run_id"],
        1,
        {"handoff_id": "advance", "from_actor": "runtime", "to_actor": "caller"},
        b'{"state":"succeeded"}',
    )

    with pytest.raises(RunConflict):
        store.retire_reservations(plan["plan_digest"], plan["eligible"])
    assert store.reservation_records()[0]["retention_state"] == "active"
    assert store.read_run(run["run_id"])["version"] == 2


def test_legacy_reservations_are_dated_at_migration_not_the_epoch(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_root = tmp_path / "private"
    store = RunStore(state_root, checkout, SNAPSHOT)
    _create(store)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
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

    cutoff = datetime.now(UTC).isoformat()
    inventory = [
        {
            "state_root": os.fspath(state_root),
            "checkout_root": os.fspath(checkout),
            "capacity_scope": os.fspath(checkout),
        }
    ]
    roots = _capacity_roots(state_root)
    preview = RunStore.capacity_migration_status(state_root, roots, inventory)
    digest = preview["inventory_digest"]
    assert isinstance(digest, str)
    assert (
        RunStore.migrate_shared_capacity(
            state_root,
            roots,
            inventory,
            digest,
            quiesced=True,
            inventory_complete=True,
        )["state"]
        == "ready"
    )
    store = RunStore(
        state_root,
        checkout,
        SNAPSHOT,
        capacity_root=state_root,
        capacity_scope=checkout,
    )
    _create(store, "offline:migration-trigger")
    plan = retention.build_plan(
        store,
        cutoff,
        [],
        classifier=lambda _store, _reservation: ("succeeded", True, False, 1),
    )

    legacy = next(item for item in plan["blocked"] if item["request_id"] == "offline:retention")
    assert plan["eligible"] == []
    assert legacy["created_at_ns"] > 0
    assert legacy["reason"] == "newer_than_cutoff"


def test_quarantine_rejects_state_root_replacement_before_mutation(store, monkeypatch):
    run = _create(store)
    plan = _plan(store)
    displaced = store.state_root.with_name("displaced-private")

    def replace_root(checkpoint, _run_id):
        if checkpoint == "marked":
            store.state_root.rename(displaced)
            store.state_root.mkdir(mode=0o700)

    monkeypatch.setattr(store, "_retention_checkpoint", replace_root)
    with pytest.raises(RunIntegrityError, match="state root changed"):
        store.retire_reservations(plan["plan_digest"], plan["eligible"])

    assert (displaced / store.checkout_key / run["run_id"]).is_dir()
    assert not (store.state_root / store.checkout_key).exists()


def test_exact_tombstone_limit_rejects_before_mutation_and_preserves_expired_keys(store):
    run = _create(store)
    plan = _plan(store)
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    expired_request = "expired-0000"
    with sqlite3.connect(registry) as db:
        db.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
            [(f"expired-{index:04d}", f"{index + 1:032x}", 1, "c" * 64) for index in range(1024)],
        )
        db.commit()

    with pytest.raises(RunCapacityExceeded, match="tombstone capacity exhausted"):
        store.retire_reservations(plan["plan_digest"], plan["eligible"])

    assert store.reservation_records()[0]["retention_state"] == "active"
    assert (store.state_root / store.checkout_key / run["run_id"]).is_dir()
    with pytest.raises(RunIdempotencyExpired):
        _create(store, expired_request)


def test_deleting_row_reserves_last_tombstone_slot_across_crash(store, monkeypatch):
    _create(store, "offline:a")
    _create(store, "offline:b")
    records = {record["request_id"]: record for record in store.reservation_records()}
    candidate_a = {**records["offline:a"], "version": 1}
    candidate_b = {**records["offline:b"], "version": 1}
    registry = store.state_root / store.checkout_key / "reservations.sqlite3"
    with sqlite3.connect(registry) as db:
        db.executemany(
            "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
            [(f"expired-{index:04d}", f"{index + 1:032x}", 1, "c" * 64) for index in range(1023)],
        )
        db.commit()

    def crash_after_mark(checkpoint, _run_id):
        if checkpoint == "marked":
            raise RuntimeError("simulated process loss")

    monkeypatch.setattr(store, "_retention_checkpoint", crash_after_mark)
    with pytest.raises(RuntimeError, match="process loss"):
        store.retire_reservations("d" * 64, [candidate_a])

    monkeypatch.setattr(store, "_retention_checkpoint", lambda *_args: None)
    with pytest.raises(RunCapacityExceeded, match="tombstone capacity exhausted"):
        store.retire_reservations("e" * 64, [candidate_b])

    states = {record["request_id"]: record["retention_state"] for record in store.reservation_records()}
    assert states == {"offline:a": "deleting", "offline:b": "active"}
    assert store.retire_reservations("d" * 64, [candidate_a])["retired"] == 1
    with sqlite3.connect(registry) as db:
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0] == 1024
    with pytest.raises(RunIdempotencyExpired):
        _create(store, "offline:a")


def test_high_level_apply_recovers_all_finalized_batch_after_lost_ack(store, monkeypatch):
    _create(store)
    plan = _plan(store)

    def lose_ack(checkpoint, _run_id):
        if checkpoint == "finalized":
            raise RuntimeError("simulated lost acknowledgement")

    monkeypatch.setattr(store, "_retention_checkpoint", lose_ack)
    with pytest.raises(RuntimeError, match="lost acknowledgement"):
        store.retire_reservations(plan["plan_digest"], plan["eligible"])

    monkeypatch.setattr(retention, "_offline_snapshot", lambda: SNAPSHOT)
    monkeypatch.setattr(retention, "_offline_state_root", lambda: store.state_root)
    monkeypatch.setattr(retention, "_capacity_scope_root", lambda _invocation_root: store.checkout_dir)
    monkeypatch.setattr(retention, "_default_state_dir", lambda: store.state_root)
    public_state = store.state_root.parent / "public-state"
    public_state.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", str(public_state))
    recovered = retention.retire(BEFORE, plan["plan_digest"], [])

    assert recovered == {
        "schema_version": "cops.retention-recovery/v1",
        "plan_digest": plan["plan_digest"],
        "applied": True,
        "recovered": True,
        "retired": 1,
        "retirement_digest": plan["plan_digest"],
    }
    with pytest.raises(RunIdempotencyExpired):
        _create(store)


@pytest.mark.parametrize("checkpoint", ["marked", "quarantined", "finalized"])
def test_retirement_recovers_each_durable_crash_point(store, monkeypatch, checkpoint):
    _create(store)
    plan = _plan(store)
    raised = False

    def fail_once(name, _run_id):
        nonlocal raised
        if name == checkpoint and not raised:
            raised = True
            raise RuntimeError("simulated process loss")

    monkeypatch.setattr(store, "_retention_checkpoint", fail_once)
    with pytest.raises(RuntimeError, match="process loss"):
        store.retire_reservations(plan["plan_digest"], plan["eligible"])

    monkeypatch.setattr(store, "_retention_checkpoint", lambda *_args: None)
    store.retire_reservations(plan["plan_digest"], plan["eligible"])
    with pytest.raises(RunIdempotencyExpired):
        _create(store)


def test_same_key_retry_during_deleting_state_fails_closed(store, monkeypatch):
    _create(store)
    plan = _plan(store)
    observed = []

    def retry_at_mark(name, _run_id):
        if name == "marked" and not observed:
            with pytest.raises((RunIdempotencyExpired, RunIntegrityError)):
                _create(store)
            observed.append(name)

    monkeypatch.setattr(store, "_retention_checkpoint", retry_at_mark)
    store.retire_reservations(plan["plan_digest"], plan["eligible"])
    assert observed == ["marked"]


def test_transition_and_retirement_serialize_to_one_coherent_winner(store):
    run = _create(store)
    plan = _plan(store)

    def transition():
        return store.append_transition(
            run["run_id"],
            1,
            {"handoff_id": "race", "from_actor": "runtime", "to_actor": "caller"},
            b'{"state":"succeeded"}',
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(transition),
            pool.submit(store.retire_reservations, plan["plan_digest"], plan["eligible"]),
        ]
    outcomes = []
    for future in futures:
        try:
            outcomes.append(("ok", future.result()))
        except (RunConflict, RunIdempotencyExpired) as error:
            outcomes.append(("blocked", type(error)))
    assert sorted(kind for kind, _value in outcomes) == ["blocked", "ok"]
    records = store.reservation_records()
    if records:
        assert records[0]["retention_state"] == "active"
        assert store.read_run(run["run_id"])["version"] == 2
    else:
        with pytest.raises(RunIdempotencyExpired):
            _create(store)


@pytest.mark.skipif(os.name != "posix", reason="RLIMIT_NOFILE is a POSIX-only regression boundary")
def test_retirement_holds_64_run_locks_under_constrained_descriptor_limit(tmp_path):
    try:
        import resource
    except ImportError:
        pytest.skip("the resource module is unavailable")
    _soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard_limit != resource.RLIM_INFINITY and hard_limit < 256:
        pytest.skip("the process hard descriptor limit is below the regression boundary")

    child = textwrap.dedent(
        """
        import json
        import resource
        import sys
        from pathlib import Path

        from cops.orchestration_store import RunIdempotencyExpired, RunStore

        target_limit = 256
        _soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (target_limit, hard_limit))
        applied_limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        if applied_limit != target_limit:
            raise AssertionError(f"descriptor limit was {applied_limit}, expected {target_limit}")

        checkout = Path(sys.argv[1])
        state_root = Path(sys.argv[2])
        checkout.mkdir(mode=0o700)
        roots = (state_root, state_root / "offline", state_root.parent / "cops-triad")
        preview = RunStore.capacity_migration_status(state_root, roots, [])
        digest = preview["inventory_digest"]
        RunStore.migrate_shared_capacity(
            state_root,
            roots,
            [],
            digest,
            quiesced=True,
            inventory_complete=True,
        )
        store = RunStore(
            state_root,
            checkout,
            "b" * 64,
            capacity_root=state_root,
            capacity_scope=checkout,
        )
        for index in range(64):
            store.create_run_idempotent(
                f"offline:descriptor-{index:02d}",
                "a" * 64,
                b'{"policy":1}',
                {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
                lambda _run_id: b'{"state":"queued"}',
            )
        candidates = [{**record, "version": 1} for record in store.reservation_records()]
        result = store.retire_reservations("d" * 64, candidates)
        if result["retired"] != 64 or store.reservation_records():
            raise AssertionError("the exact 64-candidate retirement did not complete")
        try:
            store.create_run_idempotent(
                "offline:descriptor-00",
                "a" * 64,
                b'{"policy":1}',
                {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
                lambda _run_id: b'{"state":"queued"}',
            )
        except RunIdempotencyExpired:
            pass
        else:
            raise AssertionError("retired request key did not remain expired")
        print(json.dumps({"retired": result["retired"], "soft_limit": applied_limit}))
        """
    )
    completed = subprocess.run(
        [sys.executable, "-c", child, str(tmp_path / "checkout"), str(tmp_path / "private")],
        cwd=Path(__file__).resolve().parents[1],
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"retired": 64, "soft_limit": 256}


def test_security_logging_prefix_cannot_override_authenticated_surface(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_root = tmp_path / "private"
    state_root.mkdir(mode=0o700)
    _migrate_empty_capacity(state_root, checkout)
    lifecycle = OperationsLifecycle(
        checkout,
        state_root,
        capacity_root=state_root,
        capacity_scope=checkout,
    )
    request = "Review both bundled logging examples and recommend what to log in production."
    state = lifecycle.start(logging_review.OPERATION, "offline:logging-retention", request)
    store = RunStore(
        state_root,
        checkout,
        logging_review.snapshot_sha256(),
        capacity_root=state_root,
        capacity_scope=checkout,
    )

    active_plan = retention.build_plan(store, BEFORE, [])
    assert active_plan["eligible"] == []
    assert active_plan["blocked"] == [
        {
            "request_id": "offline:logging-retention",
            "run_id": state["run_id"],
            "created_at_ns": active_plan["blocked"][0]["created_at_ns"],
            "state": "ready",
            "version": state["version"],
            "reason": "active_run",
        }
    ]

    for _attempt in range(logging_review.CLAIM_LIMIT):
        lifecycle.claim(state["run_id"], state["version"])
        state = lifecycle.status(state["run_id"])
        state = lifecycle.recover(state["run_id"], state["version"])
    state = lifecycle.resume(state["run_id"], state["version"])
    assert state["status"] == "budget_exhausted"

    terminal_plan = retention.build_plan(store, BEFORE, [])
    assert [(item["request_id"], item["state"], item["reason"]) for item in terminal_plan["eligible"]] == [
        ("offline:logging-retention", "budget_exhausted", "terminal")
    ]
    assert store.retire_reservations(terminal_plan["plan_digest"], terminal_plan["eligible"])["retired"] == 1
    assert store.reservation_records() == []

    replacement = lifecycle.start(logging_review.OPERATION, "logging-replacement", request)
    assert replacement["status"] == "ready"
    assert [item["request_id"] for item in store.reservation_records()] == ["logging-replacement"]


def test_retirement_fails_closed_while_evaluation_lock_is_held(store):
    import fcntl

    run = _create(store)
    plan = _plan(store)
    lock_path = store.state_root / store.checkout_key / run["run_id"] / "evaluation.lock"
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(RunConflict, match="evaluation claim is still active"):
            store.retire_reservations(plan["plan_digest"], plan["eligible"])
        assert store.reservation_records()[0]["retention_state"] == "deleting"
        assert lock_path.is_file()
    finally:
        os.close(lock_fd)

    assert store.retire_reservations(plan["plan_digest"], plan["eligible"])["retired"] == 1
    assert store.reservation_records() == []


@pytest.mark.parametrize(
    ("surface", "status", "terminal"),
    [("dq", "completed", True), ("dq", "evaluating", False), ("triad", "escalated", True), ("triad", "waiting", False)],
)
def test_cross_surface_classifiers_only_accept_verified_terminal_states(store, monkeypatch, surface, status, terminal):
    first = (
        b'{"event":"admitted","policy":{"operation":"detection-quality-review"}}'
        if surface == "dq"
        else b'{"schema_version":"cops.triad-policy/v1"}'
    )
    run = store.create_run_idempotent(
        f"surface-{surface}-{status}",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: first,
    )
    reservation = store.reservation_records()[0]
    if surface == "dq":

        def verified_state(adapter, saved_run, checkout_root, policy):
            assert adapter.OPERATION == "detection-quality-review"
            assert checkout_root == store.checkout_dir
            assert saved_run["run_id"] == run["run_id"]
            assert policy["operation"] == "detection-quality-review"
            return {"status": status}

        monkeypatch.setattr(retention, "_verified_saved_operation_state", verified_state)
    else:

        class Workflow:
            def __init__(self, _store):
                pass

            def resume(self, _run_id):
                return {"status": status}

        monkeypatch.setattr(retention, "TriadWorkflow", Workflow)

    state, is_terminal, abandonable, version = retention._classify(store, reservation)
    assert (state, is_terminal, abandonable, version) == (status, terminal, False, run["version"])


@pytest.mark.parametrize(
    ("adapter", "request_id", "request_text"),
    [
        (
            quality,
            "dq-upgrade-retention",
            "Check the bundled Sentinel and Splunk rules against their labeled fixtures and explain the coverage gaps.",
        ),
        (
            logging_review,
            "logging-upgrade-retention",
            "Review both bundled logging examples and recommend what to log in production.",
        ),
    ],
)
def test_terminal_operation_preview_uses_authenticated_saved_runtime_binding(
    tmp_path, monkeypatch, adapter, request_id, request_text
):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_root = tmp_path / "private"
    _migrate_empty_capacity(state_root, checkout)
    lifecycle = OperationsLifecycle(
        checkout,
        state_root,
        capacity_root=state_root,
        capacity_scope=checkout,
    )
    state = lifecycle.start(adapter.OPERATION, request_id, request_text)
    state = lifecycle.cancel(state["run_id"], state["version"])
    saved_snapshot = adapter.snapshot_sha256()
    store = RunStore(
        state_root,
        checkout,
        saved_snapshot,
        capacity_root=state_root,
        capacity_scope=checkout,
    )

    monkeypatch.setattr(adapter, "snapshot_sha256", lambda: "f" * 64)

    plan = retention.build_plan(store, BEFORE, [])
    assert [(item["request_id"], item["state"], item["reason"]) for item in plan["eligible"]] == [
        (request_id, "cancelled", "terminal")
    ]
    assert plan["blocked"] == []


def test_terminal_operation_preview_rejects_tampered_saved_runtime_binding(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_root = tmp_path / "private"
    _migrate_empty_capacity(state_root, checkout)
    lifecycle = OperationsLifecycle(
        checkout,
        state_root,
        capacity_root=state_root,
        capacity_scope=checkout,
    )
    request_id = "logging-tampered-retention"
    request = "Review both bundled logging examples and recommend what to log in production."
    state = lifecycle.start(logging_review.OPERATION, request_id, request)
    state = lifecycle.cancel(state["run_id"], state["version"])
    saved_snapshot = logging_review.snapshot_sha256()
    store = RunStore(
        state_root,
        checkout,
        saved_snapshot,
        capacity_root=state_root,
        capacity_scope=checkout,
    )
    db_path = state_root / store.checkout_key / state["run_id"] / "run.sqlite3"

    with sqlite3.connect(db_path) as db:
        saved_digest, raw = db.execute(
            "SELECT evidence.sha256, evidence.json_bytes "
            "FROM history JOIN evidence ON evidence.sha256 = history.evidence_sha256 "
            "WHERE history.version = 1"
        ).fetchone()
        admission = json.loads(raw)
        admission["policy"]["input_sha256"] = "e" * 64
        forged_raw = lifecycle_module._encode(admission)
        forged_digest = hashlib.sha256(forged_raw).hexdigest()
        db.execute(
            "UPDATE evidence SET sha256 = ?, json_bytes = ? WHERE sha256 = ?",
            (forged_digest, forged_raw, saved_digest),
        )
        db.execute("UPDATE history SET evidence_sha256 = ? WHERE version = 1", (forged_digest,))

    monkeypatch.setattr(logging_review, "snapshot_sha256", lambda: "f" * 64)

    plan = retention.build_plan(store, BEFORE, [])
    assert plan["eligible"] == []
    assert plan["blocked"] == [
        {
            "request_id": request_id,
            "run_id": state["run_id"],
            "reason": "verification_failed",
        }
    ]


@pytest.mark.parametrize("pending_recovery", [False, True], ids=["ready", "pending-recovery"])
def test_delegation_classifier_uses_authenticated_persisted_version(tmp_path, monkeypatch, pending_recovery):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_root = tmp_path / "offline"
    state_root.mkdir(mode=0o700)
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    capacity_root = state_parent / "cops-operations"
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_parent))
    _migrate_empty_capacity(capacity_root, checkout)
    monkeypatch.setattr(lifecycle_module, "_offline_config", lambda: state_root)
    monkeypatch.setattr(lifecycle_module, "_offline_snapshot", lambda: SNAPSHOT)

    prepared = OfflineDelegations().prepare({"task": "Review the bounded local case"})
    store = RunStore(
        state_root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
        recover_reads=False,
    )
    reservation = store.reservation_records()[0]

    assert prepared["state"] == "prepared"
    if pending_recovery:
        database = capacity_root / "reservation-capacity.sqlite3"
        before = database.read_bytes()
        journal = database.with_name(database.name + "-journal")
        # The marker is enough to exercise the nonrecovering sidecar check.
        marker = b"simulated pending rollback"
        journal.write_bytes(marker)
        journal.chmod(0o600)

        plan = retention.build_plan(store, BEFORE, [reservation["run_id"]])

        assert plan["eligible"] == []
        assert plan["blocked"] == [
            {"request_id": reservation["request_id"], "run_id": reservation["run_id"], "reason": "verification_failed"}
        ]
        assert (database.read_bytes(), journal.read_bytes()) == (before, marker)
        return
    assert retention._classify(store, reservation) == ("prepared", False, True, 1)


def test_scoped_preview_uses_one_reservation_snapshot_during_insert(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_root = tmp_path / "offline"
    state_root.mkdir(mode=0o700)
    state_parent = tmp_path / "state"
    state_parent.mkdir(mode=0o700)
    capacity_root = state_parent / "cops-operations"
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_parent))
    _migrate_empty_capacity(capacity_root, checkout)
    monkeypatch.setattr(lifecycle_module, "_offline_config", lambda: state_root)
    monkeypatch.setattr(lifecycle_module, "_offline_snapshot", lambda: SNAPSHOT)

    OfflineDelegations().prepare({"task": "Review the first bounded local case"})
    store = RunStore(
        state_root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    initial = store.reservation_records()
    original_records = store.reservation_records
    calls = 0

    def insert_after_snapshot():
        nonlocal calls
        records = original_records()
        calls += 1
        if calls == 1:
            OfflineDelegations().prepare({"task": "Review the concurrently inserted local case"})
        return records

    monkeypatch.setattr(store, "reservation_records", insert_after_snapshot)

    scoped = retention._scoped_plans("offline", store, BEFORE, [])

    assert calls == 1
    assert len(original_records()) == 2
    assert len(scoped) == 1
    plan = scoped[0][1]
    assert plan["eligible"] == []
    assert [item["request_id"] for item in plan["blocked"]] == [initial[0]["request_id"]]


def test_default_preview_skips_absent_optional_xdg_parent_with_runtime_config(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    state_root = tmp_path / "offline"
    state_root.mkdir(mode=0o700)
    config = tmp_path / "runtime.json"
    config.write_text(
        json.dumps(
            {
                "schema_version": "cops.operation-runtime/v1",
                "state_directory": str(state_root),
            }
        )
    )
    config.chmod(0o600)
    monkeypatch.setenv("COPS_RUNTIME_CONFIG", str(config))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "absent-public-state"))
    monkeypatch.chdir(checkout)
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: SNAPSHOT)
    default_state_dir = retention._default_state_dir
    monkeypatch.setattr(retention, "_default_state_dir", lambda: state_root)
    store = _bound_store(state_root, checkout)
    _create(store)

    stores = retention._retention_stores()

    assert [(scope, discovered.state_root) for scope, discovered in stores] == [("offline", state_root)]

    monkeypatch.setattr(retention, "_default_state_dir", default_state_dir)
    invalid_parent = tmp_path / "public-state-file"
    invalid_parent.write_text("not a directory")
    monkeypatch.setenv("XDG_STATE_HOME", str(invalid_parent))
    with pytest.raises(public_operations.OperationError, match="storage_unavailable"):
        retention._retention_stores()

    monkeypatch.setenv("XDG_STATE_HOME", "relative-public-state")
    with pytest.raises(RunStoreError, match="unsafe state directory"):
        retention._retention_stores()


def test_empty_preview_does_not_create_default_or_configured_state_roots(tmp_path, monkeypatch, capsys):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    public_state = tmp_path / "public-state"
    public_state.mkdir(mode=0o700)
    configured_state = tmp_path / "absent-configured-offline"
    config = tmp_path / "runtime.json"
    config.write_text(
        json.dumps(
            {
                "schema_version": "cops.operation-runtime/v1",
                "state_directory": str(configured_state),
            }
        )
    )
    config.chmod(0o600)
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", str(public_state))
    monkeypatch.setenv("COPS_RUNTIME_CONFIG", str(config))
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: SNAPSHOT)

    assert retention.retire(BEFORE, None, []) == {
        "schema_version": "cops.retention-preview/v1",
        "plans": [],
        "applied": False,
    }
    assert not configured_state.exists()
    assert list(public_state.iterdir()) == []

    monkeypatch.delenv("COPS_RUNTIME_CONFIG")
    assert cli.main(["state", "retire", "--before", BEFORE]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == {
        "schema_version": "cops.retention-preview/v1",
        "plans": [],
        "applied": False,
    }
    assert list(public_state.iterdir()) == []


def test_empty_preview_skips_absent_implicit_default_state_parent(tmp_path, monkeypatch, capsys):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.delenv("COPS_RUNTIME_CONFIG", raising=False)
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: SNAPSHOT)

    assert cli.main(["state", "retire", "--before", BEFORE]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == {
        "schema_version": "cops.retention-preview/v1",
        "plans": [],
        "applied": False,
    }
    assert list(home.iterdir()) == []


def test_default_preview_discovers_public_operation_and_triad_state_roots(tmp_path, monkeypatch, capsys):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    public_state = tmp_path / "public-state"
    public_state.mkdir(mode=0o700)
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", str(public_state))
    monkeypatch.setattr(retention, "_offline_state_root", lambda: tmp_path / "absent-offline")
    monkeypatch.setattr(retention, "_offline_snapshot", lambda: SNAPSHOT)
    _migrate_empty_capacity(public_state / "cops-operations", checkout)

    request = {
        "schema_version": "cops.operations-start-request/v1",
        "operation": "logging-recommendations",
        "request_id": "logging-public-retention",
        "request_text": "Review both bundled logging examples and recommend what to log in production.",
    }
    started = public_operations.execute("cops_start", request)
    assert started["ok"] is True
    state = started["result"]
    cancelled = public_operations.execute(
        "cops_cancel",
        {
            "schema_version": "cops.operations-cancel-request/v1",
            "run_id": state["run_id"],
            "expected_version": state["version"],
        },
    )
    assert cancelled["result"]["status"] == "cancelled"

    triad = public_triad.execute(
        "cops_start",
        {
            "schema_version": "cops.triad-start-request/v1",
            "request_id": "triad-public-retention",
            "plan_sha256": PLAN,
            "critical": False,
        },
    )
    assert triad["ok"] is True

    assert cli.main(["state", "retire", "--before", BEFORE]) == 0
    preview = json.loads(capsys.readouterr().out)["result"]
    plans = {plan["scope"]: plan for plan in preview["plans"]}
    assert preview["schema_version"] == "cops.retention-preview/v1"
    assert set(plans) == {"operations", "triad"}
    assert [(item["request_id"], item["state"]) for item in plans["operations"]["eligible"]] == [
        ("logging-public-retention", "cancelled")
    ]
    assert [(item["request_id"], item["state"]) for item in plans["triad"]["blocked"]] == [
        ("triad-public-retention", "waiting")
    ]

    assert cli.main(["state", "retire", "--before", BEFORE, "--apply", plans["operations"]["plan_digest"]]) == 0
    applied = json.loads(capsys.readouterr().out)["result"]
    assert applied["scope"] == "operations"
    assert applied["retired"] == 1
    retry = public_operations.execute("cops_start", request)
    assert retry["ok"] is False
    assert retry["error"]["code"] == "idempotency_expired"


def test_cli_is_dry_run_by_default_and_does_not_change_mcp_catalog(monkeypatch):
    captured = []
    monkeypatch.setattr(
        retention, "command_retire", lambda before, apply, abandon: captured.append((before, apply, abandon)) or 0
    )

    assert cli.main(["state", "retire", "--before", BEFORE]) == 0
    assert captured == [(BEFORE, None, [])]
    parser = cli.build_parser()
    assert parser.parse_args(["mcp"]).command == "mcp"


def test_public_error_mapping_preserves_idempotency_expired():
    assert _store_error(RunIdempotencyExpired("private detail")).code == "idempotency_expired"
