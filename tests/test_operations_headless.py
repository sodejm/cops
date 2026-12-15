"""Real-process acceptance for the bundled Detection Quality lifecycle."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from pytest_bdd import given, scenario, then, when

from cops.evidence.canonical import canonical, digest
from cops.orchestration_store import RunStore

SOURCE = Path(__file__).resolve().parents[1]
QUERY = "Check the bundled Sentinel and Splunk rules against their labeled fixtures and explain the coverage gaps."
ALTERNATE_QUERY = "Please run both Detection Quality fixture sets and report the gaps."
OPERATION = "detection-quality-review"
SENTINEL = "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN"
SPLUNK = "RULE-SPL-DEFENDER-POWERSHELL-EXEC"
ORACLE = {
    "total_cases": 18,
    "evaluated_cases": 15,
    "schema_error_cases": 3,
    "false_positives": 0,
    "false_negatives": 0,
}
ACTIONS = ("start", "advance", "status", "cancel", "recover", "resume")


@pytest.fixture
def operator(tmp_path):
    checkout = tmp_path / "checkout"
    state = tmp_path / "state"
    for directory in (checkout, state):
        directory.mkdir(mode=0o700)
    env = {**os.environ, "XDG_STATE_HOME": str(state), "PYTHONPATH": str(SOURCE), "PYTHONDONTWRITEBYTECODE": "1"}
    return {"checkout": checkout, "state": state, "env": env, "python": sys.executable}


def run(operator, argv, payload=None, *, cwd=None, timeout=20):
    return subprocess.run(
        argv,
        input=payload,
        text=True,
        capture_output=True,
        cwd=cwd or operator["checkout"],
        env=operator["env"],
        timeout=timeout,
        check=False,
    )


def json_line(stdout, stderr):
    assert len(stdout.splitlines()) == 1, (stdout, stderr)
    return json.loads(stdout)


def cli_reply(returncode, stdout, stderr):
    envelope = json_line(stdout, stderr)
    assert envelope["schema_version"] == "cops.operations-response/v1"
    assert envelope["ok"] == (returncode == 0), (envelope, stderr)
    assert set(envelope) == {"schema_version", "ok", "result" if envelope["ok"] else "error"}
    return envelope


def cli(operator, action, request=None, *, raw=None, prefix=None, cwd=None):
    command = prefix or operator.get("entry") or [operator["python"], "-m", "cops"]
    payload = raw if raw is not None else json.dumps(request) if request is not None else None
    proc = run(operator, [*command, "operations", action], payload, cwd=cwd)
    return cli_reply(proc.returncode, proc.stdout, proc.stderr)


def rpc(operator, command, method, params=None, *, cwd=None):
    line = json.dumps({"jsonrpc": "2.0", "id": 361, "method": method, "params": params or {}}) + "\n"
    proc = run(operator, [operator["python"], "-m", "cops", *command], line, cwd=cwd)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    response = json_line(proc.stdout, proc.stderr)
    assert response["jsonrpc"] == "2.0" and response["id"] == 361
    assert "error" not in response, response
    return response["result"]


def mcp(operator, action, request=None):
    if action == "list":
        return rpc(operator, ["operations", "mcp"], "tools/list")
    result = rpc(operator, ["operations", "mcp"], "tools/call", {"name": f"cops_{action}", "arguments": request})
    envelope = result["structuredContent"]
    assert envelope["schema_version"] == "cops.operations-response/v1"
    assert json.loads(result["content"][0]["text"]) == envelope
    assert result["isError"] == (not envelope["ok"])
    assert set(envelope) == {"schema_version", "ok", "result" if envelope["ok"] else "error"}
    return envelope


def start_request(request_id, request_text=QUERY, **fields):
    return {
        "schema_version": "cops.operations-start-request/v1",
        "request_id": request_id,
        "operation": OPERATION,
        "request_text": request_text,
        **fields,
    }


def state_request(action, state):
    request = {"schema_version": f"cops.operations-{action}-request/v1", "run_id": state["run_id"]}
    if action != "status":
        request["expected_version"] = state["version"]
    return request


def good(envelope):
    assert envelope["ok"] is True, envelope
    state = envelope["result"]
    assert state["schema_version"] == "cops.operation-state/v1"
    assert state["operation"] == OPERATION
    assert state["execution_authorized"] is False
    return state


def rejected(envelope, *, code=None):
    assert envelope["ok"] is False, envelope
    error = envelope["error"]
    assert set(error) == {"code", "message"}
    assert re.fullmatch(r"[a-z_]{1,64}", error["code"])
    assert isinstance(error["message"], str) and 0 < len(error["message"]) <= 200
    assert not any(
        secret in error["message"] for secret in (str(SOURCE), "Traceback", "secret.invalid", "tenant-secret")
    )
    if code:
        assert error["code"] == code, error
    return error


def start(operator, request_id="quality", *, via=cli):
    enable_empty_shared_capacity(operator)
    return good(via(operator, "start", start_request(request_id)))


def change(operator, action, state, *, via=cli, **options):
    return good(via(operator, action, state_request(action, state), **options))


def assert_oracle(state):
    assert state["status"] == "completed" and state["next_suite"] is None
    assert state["totals"] == ORACLE
    receipts = state["receipts"]
    assert [receipt["rule_id"] for receipt in receipts] == [SENTINEL, SPLUNK]
    expected = (
        ("sentinel_kql", (11, 9, 2, 0, 0), "IPAddress", {"CASE-BND-MISSING-FIELD", "CASE-BND-NULL-IP"}),
        ("splunk_spl", (7, 6, 1, 0, 0), "ScriptBlockText", {"CASE-SPL-BND-MISSING"}),
    )
    for receipt, (platform, counts, missing, case_ids) in zip(receipts, expected, strict=True):
        assert re.fullmatch(r"[a-f0-9]{64}", receipt["receipt_digest"])
        assert re.fullmatch(r"[a-f0-9]{64}", receipt["assignment_id"])
        assert re.fullmatch(r"[a-f0-9]{64}", receipt["report_sha256"])
        assert receipt["platform"] == platform
        assert receipt["missing_fields"] == [missing]
        assert {key: receipt["metrics"][key] for key in ORACLE} == dict(zip(ORACLE, counts, strict=True))
        assert receipt["metrics"]["precision_on_labeled_fixtures"] is None
        assert receipt["metrics"]["recall_on_labeled_fixtures"] is None
        assert len(receipt["gaps"]) == len(case_ids)
        assert {gap["case_id"] for gap in receipt["gaps"]} == case_ids
        assert all(
            gap["outcome_classification"] == "missing_field_error" and missing in gap["details"]
            for gap in receipt["gaps"]
        )


def run_files(operator):
    return list(operator["state"].rglob("run.sqlite3"))


def enable_empty_shared_capacity(operator):
    capacity_root = Path(operator["env"]["XDG_STATE_HOME"]) / "cops-operations"
    capacity_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    capacity_root.chmod(0o700)
    roots = (capacity_root, capacity_root / "offline", capacity_root.parent / "cops-triad")
    status = RunStore.capacity_migration_status(capacity_root, roots, ())
    if status["state"] == "ready":
        return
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


# Only the child boundaries are instrumented. The public CLI and the evaluator
# still run when a parked child is released.
INSTRUMENT = """
import sys
import time
from pathlib import Path

from cops.cli import main
from cops.workflows import detection_quality

mode, raw_marker, raw_release = sys.argv[1:4]
del sys.argv[1:4]
marker, release = Path(raw_marker), Path(raw_release)
evaluate = detection_quality.evaluate

def traced(package, suite):
    with marker.open("a", encoding="utf-8") as log:
        print(suite, file=log)
    if mode == "park":
        deadline = time.monotonic() + 30
        while not release.exists():
            if time.monotonic() >= deadline:
                raise RuntimeError("test did not release the evaluator")
            time.sleep(0.01)
    elif mode == "forbidden":
        raise AssertionError("a replay called the evaluator")
    return evaluate(package, suite)

detection_quality.evaluate = traced
raise SystemExit(main())
"""


def instrument(operator, mode, marker, release=None):
    return [operator["python"], "-c", INSTRUMENT, mode, str(marker), str(release or marker)]


@contextmanager
def parked_evaluator(operator, state, marker, release):
    argv = [*instrument(operator, "park", marker, release), "operations", "advance"]
    with subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=operator["env"],
        cwd=operator["checkout"],
        text=True,
    ) as proc:
        try:
            proc.stdin.write(json.dumps(state_request("advance", state)))
            proc.stdin.close()
            proc.stdin = None
            deadline = time.monotonic() + 15
            while not marker.exists() or not marker.read_text(encoding="utf-8").strip():
                if proc.poll() is not None:
                    pytest.fail(f"evaluator exited before reaching its pause: {proc.communicate()}")
                assert time.monotonic() < deadline, "evaluator did not reach its pause"
                time.sleep(0.01)
            assert marker.read_text(encoding="utf-8").splitlines() == [state["next_suite"]]
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.communicate(timeout=10)


def test_discovery_equivalent_and_inert(operator):
    listed = cli(operator, "list")
    assert listed["ok"] is True
    tools = mcp(operator, "list")["tools"]
    assert {tool["name"] for tool in tools} == {f"cops_{action}" for action in ACTIONS}
    assert set(listed["result"]) == {tool["name"] for tool in tools} and len(tools) == len(ACTIONS)
    for tool in tools:
        action = tool["name"].removeprefix("cops_")
        schema = tool["inputSchema"]
        assert schema == listed["result"][tool["name"]]["input_schema"]
        assert schema["additionalProperties"] is False
        assert schema["properties"]["schema_version"]["const"] == f"cops.operations-{action}-request/v1"
        required = {"schema_version"}
        if action == "start":
            required.update(("operation", "request_id", "request_text"))
        else:
            required.add("run_id")
            if action != "status":
                required.add("expected_version")
        assert set(schema["required"]) == set(schema["properties"]) == required
    assert list(operator["state"].iterdir()) == []


def test_duplicate_admission_one_run(operator):
    enable_empty_shared_capacity(operator)
    request = start_request("four-concurrent-clients")
    barrier = threading.Barrier(4, timeout=10)

    def admit(transport):
        barrier.wait()
        return good(transport(operator, "start", request))

    with ThreadPoolExecutor(max_workers=4) as pool:
        states = list(pool.map(admit, (cli, mcp, cli, mcp), timeout=30))
    state = states[0]
    assert states == [state] * 4
    assert state["status"] == "ready" and state["next_suite"] == SENTINEL and state["receipts"] == []
    assert state["selection"] == {
        "specialist": "cops-detection-engineer",
        "workbench": "detection-quality-workbench",
        "skill": OPERATION,
    }
    for field in ("request_sha256", "input_sha256", "snapshot_sha256"):
        assert re.fullmatch(r"[a-f0-9]{64}", state[field])
    assert len(run_files(operator)) == 1


def test_conflicting_admission(operator):
    state = start(operator)
    changed = start_request("quality", ALTERNATE_QUERY)
    rejected(mcp(operator, "start", changed), code="conflict")
    assert change(operator, "status", state) == state
    assert len(run_files(operator)) == 1
    alternative = good(cli(operator, "start", {**changed, "request_id": "fresh-request"}))
    assert alternative["run_id"] != state["run_id"]


def test_interrupted_admission_recovers(operator):
    cli(operator, "list")
    enable_empty_shared_capacity(operator)
    crash = """
import os
from cops.cli import main
from cops.orchestration_store import RunStore

def die_after_reservation(*args, **kwargs):
    os._exit(73)

RunStore._create_run_files = die_after_reservation
raise SystemExit(main())
"""
    request = start_request("interrupted-admission")
    proc = run(operator, [operator["python"], "-c", crash, "operations", "start"], json.dumps(request))
    assert proc.returncode == 73 and proc.stdout == "", (proc.returncode, proc.stdout, proc.stderr)
    reservations = list(operator["state"].rglob("reservations.sqlite3"))
    assert len(reservations) == 1
    with closing(sqlite3.connect(reservations[0].as_uri() + "?mode=ro", uri=True)) as db:
        (reserved_id,) = db.execute(
            "SELECT run_id FROM requests WHERE request_id = ?", (request["request_id"],)
        ).fetchone()
    rejected(cli(operator, "status", state_request("status", {"run_id": reserved_id})))
    state = good(mcp(operator, "start", request))
    assert state["run_id"] == reserved_id
    assert state["status"] == "ready" and state["next_suite"] == SENTINEL and state["receipts"] == []
    assert good(cli(operator, "start", request)) == state
    assert len(run_files(operator)) == 1


def test_concurrent_advance_one_receipt(operator, tmp_path):
    initial = start(operator)
    release = tmp_path / "release"
    with parked_evaluator(operator, initial, tmp_path / "entered", release) as claimant:
        rejected(mcp(operator, "advance", state_request("advance", initial)), code="conflict")
        assert claimant.poll() is None
        release.touch()
        stdout, stderr = claimant.communicate(timeout=20)
        winner = good(cli_reply(claimant.returncode, stdout, stderr))
    assert winner["version"] > initial["version"] and winner["next_suite"] == SPLUNK
    assert [item["rule_id"] for item in winner["receipts"]] == [SENTINEL]
    assert change(operator, "status", winner, via=mcp) == winner


def test_interrupted_evaluation_recovery(operator, tmp_path):
    initial = start(operator)
    with parked_evaluator(operator, initial, tmp_path / "entered", tmp_path / "release") as evaluator:
        active = change(operator, "status", initial, via=mcp)
        assert active["status"] == "evaluating" and active["next_suite"] == SENTINEL and active["receipts"] == []
        rejected(mcp(operator, "recover", state_request("recover", active)), code="conflict")
        assert change(operator, "status", active) == active
        evaluator.kill()
        stdout, _ = evaluator.communicate(timeout=10)
        assert evaluator.returncode < 0 and stdout == ""
    recovered = change(operator, "recover", active, via=mcp)
    assert recovered["version"] > active["version"]
    assert recovered["status"] == "ready" and recovered["next_suite"] == SENTINEL and recovered["receipts"] == []
    first = change(operator, "advance", recovered)
    assert [receipt["rule_id"] for receipt in first["receipts"]] == [SENTINEL]
    assert first["next_suite"] == SPLUNK


def test_restart_after_sentinel(operator, tmp_path):
    initial = start(operator)
    first_log = tmp_path / "first"
    first = change(operator, "advance", initial, prefix=instrument(operator, "trace", first_log))
    assert first_log.read_text(encoding="utf-8").splitlines() == [SENTINEL]
    assert [receipt["rule_id"] for receipt in first["receipts"]] == [SENTINEL]
    replay_log = tmp_path / "replay"
    replayed = change(operator, "status", first, prefix=instrument(operator, "forbidden", replay_log))
    assert replayed == first and not replay_log.exists()
    resumed_log = tmp_path / "resumed"
    resumed = change(operator, "resume", replayed, prefix=instrument(operator, "trace", resumed_log))
    assert resumed_log.read_text(encoding="utf-8").splitlines() == [SPLUNK]
    assert resumed["receipts"][0] == first["receipts"][0]
    assert_oracle(resumed)


def test_cancel_blocks_late_completion(operator, tmp_path):
    initial = start(operator)
    accepted = change(operator, "advance", initial)
    release = tmp_path / "release"
    with parked_evaluator(operator, accepted, tmp_path / "entered", release) as evaluator:
        active = change(operator, "status", accepted, via=mcp)
        cancelled = change(operator, "cancel", active, via=mcp)
        assert evaluator.poll() is None and cancelled["status"] == "cancelled"
        assert cancelled["version"] > active["version"] and cancelled["next_suite"] is None
        assert cancelled["receipts"] == accepted["receipts"]
        release.touch()
        stdout, stderr = evaluator.communicate(timeout=20)
        rejected(cli_reply(evaluator.returncode, stdout, stderr), code="conflict")
    assert change(operator, "status", initial) == cancelled
    rejected(cli(operator, "advance", state_request("advance", cancelled)), code="conflict")
    assert change(operator, "resume", cancelled, via=mcp) == cancelled
    assert change(operator, "status", initial, via=mcp) == cancelled


def test_verified_terminal_replay(operator, tmp_path):
    initial = start(operator)
    completed = change(operator, "resume", initial, via=mcp)
    assert_oracle(completed)
    replay_log = tmp_path / "terminal-replay"
    for _ in range(2):
        assert change(operator, "status", completed, prefix=instrument(operator, "forbidden", replay_log)) == completed
        assert change(operator, "status", completed, via=mcp) == completed
    assert not replay_log.exists()
    rejected(cli(operator, "advance", state_request("advance", completed)), code="conflict")
    rejected(mcp(operator, "cancel", state_request("cancel", completed)), code="conflict")
    assert change(operator, "status", completed) == completed


def replace_event(db, old_digest, event):
    raw = canonical(event)
    new_digest = hashlib.sha256(raw).hexdigest()
    db.execute("INSERT INTO evidence (sha256, json_bytes) VALUES (?, ?)", (new_digest, raw))
    changed = db.execute("UPDATE history SET evidence_sha256 = ? WHERE evidence_sha256 = ?", (new_digest, old_digest))
    assert changed.rowcount == 1
    db.execute("DELETE FROM evidence WHERE sha256 = ?", (old_digest,))


def alter_verified_evidence(db, damage):
    # Maintain the database's evidence hashes and references so the lifecycle
    # must verify the meaning of the stored events.
    events = {}
    for row_digest, raw in db.execute("SELECT sha256, json_bytes FROM evidence"):
        event = json.loads(raw)
        events[event["event"]] = (row_digest, event)

    _, policy_digest = db.execute("SELECT run_id, plan_sha256 FROM binding").fetchone()
    if damage == "fingerprint":
        admission_digest, admission = events["admitted"]
        admission["policy"]["input_sha256"] = "b" * 64
        policy_digest = digest(admission["policy"])
        db.execute("UPDATE binding SET plan_sha256 = ?", (policy_digest,))
        replace_event(db, admission_digest, admission)
        return

    old_digest, accepted = events["accepted"]
    if damage == "report":
        accepted["producer_return"]["report"]["static_checks"]["missing_fields"] = ["InventedField"]
        accepted["producer_return"]["report_sha256"] = digest(accepted["producer_return"]["report"])
    if damage == "receipt":
        accepted["receipt_digest"] = "b" * 64
    else:
        accepted["receipt_digest"] = digest(
            [
                "cops.detection-quality-receipt/v2",
                accepted["assignment_id"],
                accepted["producer_return"]["report_sha256"],
                accepted["producer_return"]["report"],
            ]
        )
    replace_event(db, old_digest, accepted)


@pytest.mark.parametrize("damage", ["evidence", "report", "receipt", "fingerprint", "snapshot", "permissions"])
def test_integrity_and_stale_versions_fail_closed(operator, tmp_path, damage):
    initial = start(operator)
    accepted = change(operator, "advance", initial)
    for action in ("advance", "cancel", "recover", "resume"):
        rejected(mcp(operator, action, state_request(action, initial)), code="conflict")
        assert change(operator, "status", accepted) == accepted

    foreign = tmp_path / "foreign-checkout"
    foreign.mkdir(mode=0o700)
    rejected(cli(operator, "status", state_request("status", accepted), cwd=foreign))

    (path,) = run_files(operator)
    code = "integrity_error"
    if damage == "permissions":
        path.chmod(0o644)
        code = "storage_unavailable"
    with closing(sqlite3.connect(path)) as db, db:
        if damage == "evidence":
            (row_digest,) = db.execute("SELECT evidence_sha256 FROM history ORDER BY version DESC LIMIT 1").fetchone()
            edited = db.execute("UPDATE evidence SET json_bytes = ? WHERE sha256 = ?", (b"{}", row_digest))
            assert edited.rowcount == 1
        elif damage == "snapshot":
            edited = db.execute("UPDATE binding SET snapshot_sha256 = ?", ("b" * 64,))
            assert edited.rowcount == 1
        elif damage != "permissions":
            alter_verified_evidence(db, damage)
        saved_history = db.execute("SELECT * FROM history ORDER BY version").fetchall()

    rejected(cli(operator, "status", state_request("status", accepted)), code=code)
    rejected(mcp(operator, "resume", state_request("resume", accepted)), code=code)
    if damage == "permissions":
        path.chmod(0o600)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT * FROM history ORDER BY version").fetchall() == saved_history


def test_unsupported_requests_create_no_run(operator):
    for index, text in enumerate(
        (
            "Do not " + QUERY,
            "Explain how to " + QUERY,
            "Run the Sentinel Detection Quality fixture set.",
            "Run both Detection Quality fixture sets except Splunk.",
            "Run both Detection Quality fixture sets against my tenant tenant-secret.",
            QUERY + " Also run the fixtures at https://secret.invalid/fixtures.",
            QUERY + " Deploy both rules.",
        )
    ):
        for via in (cli, mcp):
            rejected(via(operator, "start", start_request(f"invalid-text-{index}", text)))

    payload = start_request("invalid-field")
    for update in (
        {"operation": "triad"},
        {"schema_version": "x"},
        {"request_id": "not an opaque ASCII token"},
        {"execution_authorized": True},
        {"path": "/tenant-secret"},
        {"request_text": None},
    ):
        for via in (cli, mcp):
            rejected(via(operator, "start", {**payload, **update}))

    for malformed in (
        json.dumps(payload)[:-1] + ', "request_id": "duplicate"}',
        json.dumps({**payload, "request_text": float("nan")}),
        json.dumps({**payload, "request_text": "x" * 131072}),
        json.dumps(payload) + "\n" + json.dumps(payload),
    ):
        rejected(cli(operator, "start", raw=malformed))
    assert run_files(operator) == []
    for path in operator["state"].rglob("reservations.sqlite3"):
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("SELECT request_id FROM requests").fetchall() == []


def cross_transport(operator, admitted_via, recovered_via, request_id):
    initial = start(operator, request_id, via=admitted_via)
    sentinel = change(operator, "advance", initial, via=admitted_via)
    assert [receipt["rule_id"] for receipt in sentinel["receipts"]] == [SENTINEL]
    assert change(operator, "status", sentinel, via=recovered_via) == sentinel
    terminal = change(operator, "resume", sentinel, via=recovered_via)
    assert terminal["receipts"][:1] == sentinel["receipts"]
    assert change(operator, "status", terminal, via=admitted_via) == terminal
    assert_oracle(terminal)


@scenario(
    "../specs/features/detection_quality_headless.feature", "Each transport resumes a review admitted by the other"
)
def test_cross_transport_recovery():
    pass


def test_cross_transport_recovery_direct(operator):
    cross_transport(operator, cli, mcp, "direct-cli-to-mcp")
    cross_transport(operator, mcp, cli, "direct-mcp-to-cli")
    assert len(run_files(operator)) == 2


@given("an empty private checkout", target_fixture="private_checkout")
def empty_checkout(operator):
    assert not list(operator["state"].iterdir())
    return operator


@when("the review resumes through both CLI-to-MCP and MCP-to-CLI handoffs", target_fixture="completed_checkouts")
def handoff_in_both_directions(private_checkout):
    cross_transport(private_checkout, cli, mcp, "cli-to-mcp")
    cross_transport(private_checkout, mcp, cli, "mcp-to-cli")
    return private_checkout


@then("the handoffs produce two verified runs with the bundled fixture totals")
def verified_handoffs(completed_checkouts):
    assert len(run_files(completed_checkouts)) == 2


@scenario(
    "../specs/features/detection_quality_headless.feature", "Restarted transports preserve bound specialist returns"
)
def test_bound_returns_after_transport_restart():
    pass


@when("the Sentinel stage completes through CLI and Splunk resumes through MCP", target_fixture="bound_review")
def resumed_bound_review(private_checkout):
    initial = start(private_checkout, "bound-restart", via=cli)
    sentinel = change(private_checkout, "advance", initial, via=cli)
    assert change(private_checkout, "status", sentinel, via=mcp) == sentinel
    terminal = change(private_checkout, "resume", sentinel, via=mcp)
    assert change(private_checkout, "status", terminal, via=cli) == terminal
    return terminal


@then("both receipts bind distinct assignments and the fixed report oracle")
def bound_receipts_match_oracle(bound_review):
    assert_oracle(bound_review)
    assert bound_review["receipts"][0]["assignment_id"] != bound_review["receipts"][1]["assignment_id"]


@scenario("../specs/features/detection_quality_headless.feature", "Discovery leaves private state empty")
def test_operations_discovery_scenario():
    pass


@when("the client requests discovery from each transport")
def discovery_requests(private_checkout):
    assert cli(private_checkout, "list")["ok"]
    assert len(mcp(private_checkout, "list")["tools"]) == len(ACTIONS)


@then("the private state remains empty")
def private_state_remains_empty(private_checkout):
    assert not list(private_checkout["state"].iterdir())


def test_existing_entrypoints_remain_compatible(operator, tmp_path):
    review = start(operator, "independent-review")
    entry = [operator["python"], "-m", "cops"]
    triad = run(
        operator,
        [*entry, "triad", "start"],
        json.dumps(
            {
                "schema_version": "cops.triad-start-request/v1",
                "request_id": "legacy-triad",
                "plan_sha256": "a" * 64,
                "critical": False,
            }
        ),
    )
    assert triad.returncode == 0, triad.stderr
    triad_state = json_line(triad.stdout, triad.stderr)["result"]
    assert triad_state["execution_authorized"] is False
    triad_mcp = rpc(
        operator,
        ["triad", "mcp"],
        "tools/call",
        {
            "name": "cops_status",
            "arguments": {"schema_version": "cops.triad-status-request/v1", "run_id": triad_state["run_id"]},
        },
    )
    assert triad_mcp["structuredContent"]["result"] == triad_state

    registered = json.loads((SOURCE / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["cops"]["tools"]
    listed = rpc(operator, ["mcp"], "tools/list", cwd=SOURCE)
    assert [tool["name"] for tool in listed["tools"]] == registered

    def copilot_request(arguments):
        response = rpc(operator, ["mcp"], "tools/call", {"name": "request", "arguments": arguments}, cwd=SOURCE)
        return json.loads(response["content"][0]["text"])

    ticket = copilot_request({"request": QUERY})
    assert ticket["status"] == "accepted"
    report = copilot_request({"run_id": ticket["run_id"]})
    assert report["status"] == "verified" and report["totals"] == ORACLE

    legacy_dir = tmp_path / "legacy-pilot"
    for args in ((QUERY, "--run-dir", str(legacy_dir)), ("--resume", str(legacy_dir))):
        ask = run(operator, [*entry, "ask", *args, "--json"], cwd=SOURCE)
        assert ask.returncode == 0, (ask.stdout, ask.stderr)
        report = json.loads(ask.stdout)
        assert report["status"] == "verified" and report["totals"] == ORACLE
    assert [suite["disposition"] for suite in report["suites"]] == ["reused", "reused"]
    generated = run(operator, [*entry, "generate", "--check"], cwd=SOURCE, timeout=30)
    assert generated.returncode == 0, (generated.stdout, generated.stderr)
    assert change(operator, "status", review) == review


def test_installed_wheel_lifecycle(operator, tmp_path):
    assert cli(operator, "list")["ok"]
    uv = shutil.which("uv")
    assert uv, "the installed-wheel acceptance requires uv"
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    built = run(operator, [uv, "build", "--wheel", "--offline", "--out-dir", str(wheelhouse), str(SOURCE)], timeout=120)
    assert built.returncode == 0, built.stderr
    venv = tmp_path / "installed"
    created = run(operator, [operator["python"], "-m", "venv", str(venv)], timeout=60)
    assert created.returncode == 0, created.stderr
    python = venv / "bin" / "python"
    (wheel,) = wheelhouse.glob("cops-*.whl")
    install = run(
        operator, [uv, "pip", "install", "--python", str(python), "--no-deps", "--offline", str(wheel)], timeout=60
    )
    assert install.returncode == 0, install.stderr

    installed = {
        **operator,
        "entry": [str(venv / "bin" / "cops")],
        "python": str(python),
        "env": {key: value for key, value in operator["env"].items() if key not in {"PYTHONPATH", "PYTHONHOME"}},
    }
    package = run(installed, [str(python), "-c", "import cops; print(cops.__file__)"])
    assert package.returncode == 0, package.stderr
    assert Path(package.stdout.strip()).is_relative_to(venv)
    cross_transport(installed, cli, mcp, "wheel-cli-to-mcp")
    cross_transport(installed, mcp, cli, "wheel-mcp-to-cli")
