"""Process-level acceptance for checkout-bound orchestration persistence."""

import hashlib
import json
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from pytest_bdd import given, scenarios, then, when

from cops.orchestration_retention import build_plan
from cops.orchestration_store import (
    RunCapacityExceeded,
    RunConflict,
    RunIdempotencyExpired,
    RunIntegrityError,
    RunStore,
)

scenarios("../../specs/features/orchestration_run_store.feature")

PLAN = "a" * 64
SNAPSHOT = "b" * 64
EVIDENCE = b'{ "source": "synthetic", "count": 2 }'
BEFORE = "2999-01-01T00:00:00Z"
HANDOFF = {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"}


class _InjectedCrash(BaseException):
    """Model process loss at a durable capacity checkpoint."""


def _private(path):
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _admit(store, request_id):
    return store.create_run_idempotent(
        request_id,
        PLAN,
        b'{"policy":1}',
        HANDOFF,
        lambda run_id: ('{"run_id":"' + run_id + '"}').encode(),
    )


def _enable_empty_pool(capacity_root, roots):
    preview = RunStore.capacity_migration_status(capacity_root, roots, ())
    assert preview["inventory_digest"] is not None
    receipt = RunStore.migrate_shared_capacity(
        capacity_root,
        roots,
        (),
        preview["inventory_digest"],
        quiesced=True,
        inventory_complete=True,
    )
    assert receipt["state"] == "ready"


@pytest.fixture
def state(tmp_path):
    return {"tmp": tmp_path}


@given("a private store bound to a checkout snapshot")
def bound_store(state):
    checkout = state["tmp"] / "checkout"
    checkout.mkdir(mode=0o700)
    state.update(checkout=checkout, root=state["tmp"] / "private")
    state["store"] = RunStore(state["root"], checkout, SNAPSHOT)
    state["run"] = state["store"].create_run(PLAN)


@given("a private store with a new run")
def new_run(state):
    bound_store(state)


def _reserved_store(state):
    checkout = _private(state["tmp"] / "checkout")
    root = _private(state["tmp"] / "private")
    capacity_root = _private(state["tmp"] / "capacity")
    _enable_empty_pool(capacity_root, (root,))
    state.update(checkout=checkout, root=root, capacity_root=capacity_root)
    state["store"] = RunStore(
        root,
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    state["run"] = state["store"].create_run_idempotent(
        "offline:retention-feature",
        PLAN,
        b'{"policy":1}',
        {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
        lambda _run_id: b'{"state":"queued"}',
    )


@given("a private store with one terminal reserved run")
def terminal_reserved_run(state):
    _reserved_store(state)


@given("a private store with one active reserved run")
def active_reserved_run(state):
    _reserved_store(state)


@given("a private store with one committed handoff")
def one_handoff(state):
    bound_store(state)
    state["run"] = state["store"].append_transition(
        state["run"]["run_id"],
        0,
        {"handoff_id": "first", "from_actor": "planner", "to_actor": "reviewer"},
        EVIDENCE,
    )


@when("two handoffs with the same evidence are written and the store reopens in a new process")
def restart(state):
    store = state["store"]
    run_id = state["run"]["run_id"]
    for version, handoff_id in enumerate(("first", "second")):
        store.append_transition(
            run_id,
            version,
            {"handoff_id": handoff_id, "from_actor": "planner", "to_actor": "reviewer"},
            EVIDENCE,
        )
    script = """
import json, sys
from cops.orchestration_store import RunStore
print(json.dumps(RunStore(sys.argv[1], sys.argv[2], sys.argv[3]).read_run(sys.argv[4])))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(state["root"]), str(state["checkout"]), SNAPSHOT, run_id],
        check=True,
        capture_output=True,
        text=True,
    )
    state["reopened"] = json.loads(result.stdout)


@then("the run retains its plan, ordered handoffs, versions, and exact deduplicated evidence")
def retained(state):
    run = state["reopened"]
    digest = hashlib.sha256(EVIDENCE).hexdigest()
    assert run["plan_sha256"] == PLAN
    assert run["snapshot_sha256"] == SNAPSHOT
    assert run["version"] == 2
    assert [value["handoff_id"] for value in run["handoffs"]] == ["first", "second"]
    assert [value["version"] for value in run["history"]] == [1, 2]
    assert [value["evidence_sha256"] for value in run["history"]] == [digest, digest]
    assert run["evidence"] == [{"sha256": digest, "json": EVIDENCE.decode("utf-8")}]


@when("two independent writers append against version zero")
def concurrent_writers(state):
    run_id = state["run"]["run_id"]
    marker = state["tmp"] / "release"
    script = """
import pathlib, sys, time
from cops.orchestration_store import RunConflict, RunStore
store = RunStore(sys.argv[1], sys.argv[2], sys.argv[3])
pathlib.Path(sys.argv[5] + sys.argv[6]).write_text('ready')
deadline = time.monotonic() + 10
while not pathlib.Path(sys.argv[5]).exists():
    if time.monotonic() > deadline:
        raise RuntimeError('barrier timed out')
    time.sleep(0.01)
try:
    store.append_transition(sys.argv[4], 0,
        {'handoff_id': sys.argv[6], 'from_actor': 'a', 'to_actor': 'b'},
        ('{"writer":"' + sys.argv[6] + '"}').encode())
except RunConflict:
    print('conflict')
else:
    print('ok')
"""
    processes = [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                script,
                str(state["root"]),
                str(state["checkout"]),
                SNAPSHOT,
                run_id,
                str(marker),
                writer,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for writer in ("one", "two")
    ]
    try:
        deadline = time.monotonic() + 10
        while not all((state["tmp"] / ("release" + writer)).exists() for writer in ("one", "two")):
            if time.monotonic() > deadline:
                raise AssertionError("writers did not reach the barrier")
            time.sleep(0.01)
        marker.write_text("go")
        state["outcomes"] = [process.communicate(timeout=15) for process in processes]
        assert all(process.returncode == 0 for process in processes), state["outcomes"]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()


@then("exactly one transition commits and the loser leaves no rows")
def one_winner(state):
    assert sorted(stdout.strip() for stdout, _stderr in state["outcomes"]) == ["conflict", "ok"]
    run = state["store"].read_run(state["run"]["run_id"])
    assert run["version"] == 1
    assert len(run["handoffs"]) == len(run["history"]) == len(run["evidence"]) == 1
    assert run["history"][0]["handoff_id"] == run["handoffs"][0]["handoff_id"]
    assert run["history"][0]["evidence_sha256"] == run["evidence"][0]["sha256"]


@when("another process exits in the middle of a transaction")
def interrupted_write(state):
    run_id = state["run"]["run_id"]
    db_path = state["root"] / state["store"].checkout_key / run_id / "run.sqlite3"
    script = """
import hashlib, os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute('PRAGMA foreign_keys = ON')
db.execute('BEGIN IMMEDIATE')
raw = b'{"source":"interrupted"}'
digest = hashlib.sha256(raw).hexdigest()
db.execute('INSERT INTO evidence VALUES (?, ?)', (digest, raw))
db.execute('INSERT INTO handoffs VALUES (?, ?, ?, ?)', ('interrupted', 'a', 'b', 2))
db.execute('INSERT INTO history VALUES (?, ?, ?, ?)', (2, 'interrupted', digest, 'recorded'))
db.execute('UPDATE binding SET version = 2')
os._exit(0)
"""
    subprocess.run([sys.executable, "-c", script, str(db_path)], check=True)
    state["after_crash"] = state["store"].read_run(run_id)
    state["retried"] = state["store"].append_transition(
        run_id,
        1,
        {"handoff_id": "retry", "from_actor": "a", "to_actor": "b"},
        EVIDENCE,
    )


@then("the committed state survives and a complete retry can commit")
def recovered(state):
    assert state["after_crash"] == state["run"]
    assert state["retried"]["version"] == 2
    assert [item["handoff_id"] for item in state["retried"]["handoffs"]] == ["first", "retry"]
    assert len(state["retried"]["history"]) == 2


@when("the snapshot or physical checkout directory changes")
def drift(state):
    run_id = state["run"]["run_id"]
    with pytest.raises(RunIntegrityError):
        RunStore(state["root"], state["checkout"], "c" * 64).read_run(run_id)
    previous = state["tmp"] / "previous-checkout"
    state["checkout"].rename(previous)
    state["checkout"].mkdir(mode=0o700)
    with pytest.raises(RunIntegrityError):
        state["store"].read_run(run_id)
    state["replacement"] = RunStore(state["root"], state["checkout"], SNAPSHOT)


@then("the saved run cannot be resumed through the changed binding")
def drift_rejected(state):
    with pytest.raises(RunIntegrityError):
        state["replacement"].read_run(state["run"]["run_id"])


@given("four surface stores with sixty-three reservations in one physical checkout")
def nearly_full_shared_pool(state):
    capacity_root = _private(state["tmp"] / "capacity")
    checkout = _private(state["tmp"] / "checkout")
    other_checkout = _private(state["tmp"] / "other-checkout")
    stores = tuple(
        RunStore(
            state["tmp"] / f"surface-{index}",
            checkout,
            SNAPSHOT,
            capacity_root=capacity_root,
            capacity_scope=checkout,
        )
        for index in range(4)
    )
    other_store = RunStore(
        state["tmp"] / "other-surface",
        other_checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=other_checkout,
    )
    _enable_empty_pool(capacity_root, tuple(store.state_root for store in (*stores, other_store)))
    namespaces = ("offline", "delegation", "detection-quality", "triad")
    existing = {}
    for index in range(63):
        store = stores[index % len(stores)]
        request_id = f"{namespaces[index % len(namespaces)]}:{index}"
        existing[request_id] = (store, _admit(store, request_id))
    state.update(
        capacity_root=capacity_root,
        checkout=checkout,
        stores=stores,
        other_store=other_store,
        existing=existing,
    )


@when("two surfaces race for its final slot and another checkout admits a request")
def final_shared_slot_and_isolated_checkout(state):
    contenders = (
        (state["stores"][2], "detection-quality:final"),
        (state["stores"][3], "triad:final"),
    )

    def race(contender):
        store, request_id = contender
        try:
            return _admit(store, request_id)
        except RunCapacityExceeded:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(race, contenders))
    other = _admit(state["other_store"], "triad:other-checkout")
    state.update(contenders=contenders, results=results, other=other)


@then("the first checkout has exactly sixty-four active requests and the other checkout is independent")
def bounded_shared_scope_and_isolation(state):
    winners = [
        (contender, result)
        for contender, result in zip(state["contenders"], state["results"])
        if result is not None
    ]
    assert len(winners) == 1
    database = state["capacity_root"] / "reservation-capacity.sqlite3"
    with sqlite3.connect(database) as db:
        counts = sorted(
            row[0]
            for row in db.execute(
                "SELECT COUNT(*) FROM requests JOIN stores USING (store_key) "
                "GROUP BY capacity_scope_key"
            )
        )
    assert counts == [1, 64]
    saved_store, saved = state["existing"]["offline:0"]
    assert _admit(saved_store, "offline:0")["run_id"] == saved["run_id"]
    winner_store, winner_request = winners[0][0]
    assert _admit(winner_store, winner_request)["run_id"] == winners[0][1]["run_id"]
    with pytest.raises(RunCapacityExceeded):
        _admit(state["stores"][0], "offline:overflow")
    assert _admit(state["other_store"], "triad:other-checkout")["run_id"] == state["other"]["run_id"]


@given("capacity-bound stores with no shared migration receipt")
def unmigrated_capacity_stores(state):
    capacity_root = _private(state["tmp"] / "capacity")
    checkout = _private(state["tmp"] / "checkout")
    stores = tuple(
        RunStore(
            state["tmp"] / f"unmigrated-{index}",
            checkout,
            SNAPSHOT,
            capacity_root=capacity_root,
            capacity_scope=checkout,
        )
        for index in range(2)
    )
    state.update(capacity_root=capacity_root, checkout=checkout, stores=stores)


@when("admission is attempted before and after applying the exact empty-inventory digest")
def fail_closed_then_migrate(state):
    database = state["capacity_root"] / "reservation-capacity.sqlite3"
    with pytest.raises(RunConflict, match="migration required"):
        _admit(state["stores"][0], "offline:first")
    assert not database.exists()
    assert all(
        not (store.state_root / store.checkout_key / "reservations.sqlite3").exists()
        for store in state["stores"]
    )

    roots = tuple(store.state_root for store in state["stores"])
    preview = RunStore.capacity_migration_status(state["capacity_root"], roots, ())
    with pytest.raises(RunConflict, match="inventory changed"):
        RunStore.migrate_shared_capacity(
            state["capacity_root"],
            roots,
            (),
            "0" * 64,
            quiesced=True,
            inventory_complete=True,
        )
    assert not database.exists()
    receipt = RunStore.migrate_shared_capacity(
        state["capacity_root"],
        roots,
        (),
        preview["inventory_digest"],
        quiesced=True,
        inventory_complete=True,
    )
    state.update(migration_receipt=receipt, admitted=_admit(state["stores"][1], "triad:first"))


@then("first use fails closed without a pool and the reviewed migration enables admission")
def exact_migration_enables_admission(state):
    assert state["migration_receipt"]["state"] == "ready"
    assert state["admitted"]["version"] == 1
    with sqlite3.connect(state["capacity_root"] / "reservation-capacity.sqlite3") as db:
        assert db.execute("SELECT state FROM migration").fetchone() == ("ready",)
        assert db.execute("SELECT COUNT(*) FROM requests").fetchone() == (1,)


@given("a ready shared pool and a writer that crashes after reserving shared capacity")
def headless_pending_intent(state, monkeypatch):
    capacity_root = _private(state["tmp"] / "capacity")
    checkout = _private(state["tmp"] / "checkout")
    store = RunStore(
        state["tmp"] / "writer",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    _enable_empty_pool(capacity_root, (store.state_root,))

    def crash_after_reservation(checkpoint, _run_id):
        if checkpoint == "reserved":
            raise _InjectedCrash(checkpoint)

    monkeypatch.setattr(store, "_capacity_checkpoint", crash_after_reservation)
    with pytest.raises(_InjectedCrash, match="reserved"):
        _admit(store, "offline:headless")
    state.update(capacity_root=capacity_root, checkout=checkout, store=store)


@when("the operator previews and applies the exact pending reconciliation digest")
def reconcile_headless_pending(state):
    before_ns = (1 << 63) - 1
    preview = RunStore.capacity_pending_status(
        state["capacity_root"],
        state["checkout"],
        before_ns=before_ns,
    )
    assert preview["state"] == "actionable"
    assert [item["classification"] for item in preview["pending"]] == ["headless"]
    receipt = RunStore.reconcile_shared_capacity_pending(
        state["capacity_root"],
        state["checkout"],
        preview["plan_digest"],
        before_ns=before_ns,
        quiesced=True,
    )
    state.update(pending_before_ns=before_ns, pending_receipt=receipt)


@then("the headless intent is durably reclaimed and its request key remains expired")
def headless_pending_reclaimed(state):
    assert state["pending_receipt"]["state"] == "reconciled"
    assert state["pending_receipt"]["reclaimed_count"] == 1
    assert state["pending_receipt"]["promoted_count"] == 0
    preview = RunStore.capacity_pending_status(
        state["capacity_root"],
        state["checkout"],
        before_ns=state["pending_before_ns"],
    )
    assert preview["state"] == "empty"
    with pytest.raises(RunIdempotencyExpired):
        _admit(state["store"], "offline:headless")


@given("a ready shared pool with a terminal reservation and one thousand twenty-four tombstones")
def full_shared_tombstone_pool(state):
    state_parent = _private(state["tmp"] / "state")
    checkout = _private(state["tmp"] / "checkout")
    capacity_root = state_parent / "capacity"
    _enable_empty_pool(capacity_root, ())
    binding_store = RunStore(
        state_parent / "binding",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    retiring_store = RunStore(
        state_parent / "retiring",
        checkout,
        SNAPSHOT,
        capacity_root=capacity_root,
        capacity_scope=checkout,
    )
    _admit(binding_store, "offline:tombstone-owner")
    run = retiring_store.create_run_idempotent(
        "offline:terminal-headroom",
        PLAN,
        b'{"policy":1}',
        HANDOFF,
        lambda _run_id: b'{"state":"succeeded"}',
    )
    capacity_database = capacity_root / "reservation-capacity.sqlite3"
    with sqlite3.connect(capacity_database) as db:
        store_key = db.execute(
            "SELECT store_key FROM requests WHERE request_id = ?",
            ("offline:tombstone-owner",),
        ).fetchone()[0]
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
    candidate = {**retiring_store.reservation_records()[0], "version": 1}
    run_directory = retiring_store.state_root / retiring_store.checkout_key / run["run_id"]
    state.update(
        retiring_store=retiring_store,
        retirement_candidate=candidate,
        retirement_run_directory=run_directory,
        retirement_before=retiring_store.reservation_records(),
        capacity_database=capacity_database,
    )


@when("the operator applies an exact retirement that has no tombstone headroom")
def retire_without_shared_tombstone_headroom(state):
    with pytest.raises(RunCapacityExceeded, match="capacity|tombstone"):
        state["retiring_store"].retire_reservations(
            "d" * 64,
            [state["retirement_candidate"]],
        )


@then("retirement fails before releasing capacity or deleting the local run")
def retirement_fails_before_local_mutation(state):
    assert state["retiring_store"].reservation_records() == state["retirement_before"]
    assert state["retirement_run_directory"].is_dir()
    run_id = state["retirement_candidate"]["run_id"]
    retired_directory = state["retirement_run_directory"].with_name(f".retired-{run_id}")
    assert not retired_directory.exists()
    with sqlite3.connect(state["capacity_database"]) as db:
        assert db.execute("SELECT COUNT(*) FROM tombstones").fetchone() == (1024,)
        assert db.execute(
            "SELECT state FROM requests WHERE request_id = ?",
            ("offline:terminal-headroom",),
        ).fetchone() == ("active",)


@when("the operator previews and applies the exact retention digest")
def preview_and_apply(state):
    state["plan"] = build_plan(
        state["store"],
        BEFORE,
        [],
        classifier=lambda _store, _reservation: ("succeeded", True, False, 1),
    )
    state["store"].retire_reservations(state["plan"]["plan_digest"], state["plan"]["eligible"])


@then("the reservation is released and its request key remains expired")
def reservation_released(state):
    assert state["store"].reservation_records() == []
    with pytest.raises(RunIdempotencyExpired):
        state["store"].create_run_idempotent(
            "offline:retention-feature",
            PLAN,
            b'{"policy":1}',
            {"handoff_id": "admit", "from_actor": "caller", "to_actor": "runtime"},
            lambda _run_id: b'{"state":"queued"}',
        )


@when("the operator previews retirement without naming that run")
def preview_active(state):
    state["plan"] = build_plan(
        state["store"],
        BEFORE,
        [],
        classifier=lambda _store, _reservation: ("queued", False, True, 1),
    )


@then("the active reservation remains blocked and unchanged")
def active_remains(state):
    assert state["plan"]["eligible"] == []
    assert state["plan"]["blocked"][0]["reason"] == "active_run"
    assert state["store"].reservation_records()[0]["retention_state"] == "active"
