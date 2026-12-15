"""Fresh-process recovery acceptance for issue #363 logging coordination."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest
from test_operations_headless import enable_empty_shared_capacity

OPERATION = "logging-recommendations"
REQUEST = "Review both bundled logging examples and recommend what to log in production."
SOURCE = Path(__file__).resolve().parents[1]


@pytest.fixture
def operator(tmp_path: Path) -> dict:
    checkout = tmp_path / "checkout"
    state = tmp_path / "state"
    for directory in (checkout, state):
        directory.mkdir(mode=0o700)
    env = {
        **os.environ,
        "XDG_STATE_HOME": str(state),
        "PYTHONPATH": str(SOURCE),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    prepared = {"checkout": checkout, "state": state, "env": env, "python": sys.executable}
    enable_empty_shared_capacity(prepared)
    return prepared


def run(operator: dict, argv: list[str], payload: str | None = None, *, timeout: int = 20):
    return subprocess.run(
        argv,
        input=payload,
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=timeout,
        check=False,
    )


def json_line(stdout: str, stderr: str) -> dict:
    assert len(stdout.splitlines()) == 1, (stdout, stderr)
    return json.loads(stdout)


def cli(operator: dict, action: str, request: dict | None = None) -> dict:
    proc = run(
        operator,
        [operator["python"], "-m", "cops", "operations", action],
        json.dumps(request) if request is not None else None,
    )
    envelope = json_line(proc.stdout, proc.stderr)
    assert envelope["schema_version"] == "cops.operations-response/v1"
    assert envelope["ok"] == (proc.returncode == 0), (envelope, proc.stderr)
    return envelope


def mcp(operator: dict, action: str, request: dict | None = None) -> dict:
    line = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 363,
                "method": "tools/call",
                "params": {"name": f"cops_{action}", "arguments": request},
            }
        )
        + "\n"
    )
    proc = run(operator, [operator["python"], "-m", "cops", "operations", "mcp"], line)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    response = json_line(proc.stdout, proc.stderr)
    assert response["jsonrpc"] == "2.0" and response["id"] == 363
    result = response["result"]
    envelope = result["structuredContent"]
    assert json.loads(result["content"][0]["text"]) == envelope
    assert result["isError"] == (not envelope["ok"])
    return envelope


def state_request(action: str, state: dict) -> dict:
    request = {"schema_version": f"cops.operations-{action}-request/v1", "run_id": state["run_id"]}
    if action != "status":
        request["expected_version"] = state["version"]
    return request


def rejected(envelope: dict, *, code: str) -> dict:
    assert envelope["ok"] is False, envelope
    error = envelope["error"]
    assert error["code"] == code, error
    assert re.fullmatch(r"[a-z_]{1,64}", error["code"])
    assert "Traceback" not in error["message"]
    return error


def run_files(operator: dict) -> list[Path]:
    return list(operator["state"].rglob("run.sqlite3"))


def start_request(request_id: str) -> dict:
    return {
        "schema_version": "cops.operations-start-request/v1",
        "operation": OPERATION,
        "request_id": request_id,
        "request_text": REQUEST,
    }


def logging_state(envelope: dict) -> dict:
    assert envelope["ok"] is True, envelope
    state = envelope["result"]
    assert state["schema_version"] == "cops.operation-state/v1"
    assert state["operation"] == OPERATION
    assert state["execution_authorized"] is False
    return state


def assert_completed(
    state: dict,
    *,
    claims_used: int = 2,
    stage_claim_counts: dict[str, int] | None = None,
) -> None:
    assert state["status"] == "completed"
    assert state["receipt_count"] == len(state["receipts"]) == 2
    assert state["claims_used"] == claims_used
    assert state["stage_claim_counts"] == (stage_claim_counts or {"complete-context": 1, "partial-context": 1})
    assert [receipt["rule_id"] for receipt in state["receipts"]] == [
        "complete-context",
        "partial-context",
    ]
    assert len({receipt["assignment_id"] for receipt in state["receipts"]}) == 2
    assert all(receipt["report"]["network_access"] == "denied" for receipt in state["receipts"])


CRASH_BEFORE_ACCEPT = """
import os
from cops.cli import main
from cops.operations_lifecycle import OperationsLifecycle

def crash(*_args, **_kwargs):
    os._exit(73)

OperationsLifecycle.accept_return = crash
raise SystemExit(main())
"""


CRASH_AFTER_ACCEPT = """
import os
from cops.cli import main
from cops.operations_lifecycle import OperationsLifecycle

original_record = OperationsLifecycle._record

def record_then_crash(self, adapter, store, state, event):
    saved = original_record(self, adapter, store, state, event)
    if event.get("event") == "accepted":
        os._exit(74)
    return saved

OperationsLifecycle._record = record_then_crash
raise SystemExit(main())
"""


BLOCK_DURING_EVALUATION = """
import os
import time
from pathlib import Path
from cops.cli import main
from cops import operations_security_logging as logging_review

original = logging_review.execute_assignment

def blocked(*args, **kwargs):
    Path(os.environ["COPS_TEST_EVALUATOR_STARTED"]).write_text("started", encoding="utf-8")
    release = Path(os.environ["COPS_TEST_EVALUATOR_RELEASE"])
    deadline = time.monotonic() + 30
    while not release.exists():
        if time.monotonic() >= deadline:
            raise RuntimeError("test evaluator release timed out")
        time.sleep(0.01)
    return original(*args, **kwargs)

logging_review.execute_assignment = blocked
raise SystemExit(main())
"""


def crash_resume(operator: dict, script: str, state: dict, expected_code: int) -> None:
    proc = run(
        operator,
        [operator["python"], "-c", script, "operations", "resume"],
        json.dumps(state_request("resume", state)),
    )
    assert proc.returncode == expected_code, (proc.returncode, proc.stdout, proc.stderr)
    assert proc.stdout == ""


def test_logging_subprocess_crash_windows(operator) -> None:
    before = logging_state(cli(operator, "start", start_request("crash-before-accept")))
    crash_resume(operator, CRASH_BEFORE_ACCEPT, before, 73)
    interrupted = logging_state(mcp(operator, "status", state_request("status", before)))
    assert interrupted["status"] == "evaluating"
    assert interrupted["receipt_count"] == 0
    assert interrupted["stage_claim_counts"] == {"complete-context": 1, "partial-context": 0}
    recovered = logging_state(mcp(operator, "resume", state_request("resume", interrupted)))
    assert_completed(
        recovered,
        claims_used=3,
        stage_claim_counts={"complete-context": 2, "partial-context": 1},
    )

    after = logging_state(mcp(operator, "start", start_request("crash-after-accept")))
    crash_resume(operator, CRASH_AFTER_ACCEPT, after, 74)
    accepted = logging_state(cli(operator, "status", state_request("status", after)))
    assert accepted["status"] == "ready"
    assert accepted["receipt_count"] == 1
    assert accepted["stage_claim_counts"] == {"complete-context": 1, "partial-context": 0}
    completed = logging_state(cli(operator, "resume", state_request("resume", accepted)))
    assert_completed(completed)


def test_logging_concurrent_subprocess_resume_has_one_effective_writer(operator) -> None:
    initial = logging_state(cli(operator, "start", start_request("concurrent-process-resume")))
    request = state_request("resume", initial)

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _item: cli(operator, "resume", request), range(2)))

    assert sum(reply["ok"] for reply in replies) == 1
    rejected(next(reply for reply in replies if not reply["ok"]), code="conflict")
    completed = logging_state(mcp(operator, "status", state_request("status", initial)))
    assert_completed(completed)


def test_logging_concurrent_subprocess_recovery_charges_one_retry(operator) -> None:
    initial = logging_state(cli(operator, "start", start_request("concurrent-process-recover")))
    crash_resume(operator, CRASH_BEFORE_ACCEPT, initial, 73)
    interrupted = logging_state(cli(operator, "status", state_request("status", initial)))
    request = state_request("recover", interrupted)

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _item: mcp(operator, "recover", request), range(2)))

    assert sum(reply["ok"] for reply in replies) == 1
    rejected(next(reply for reply in replies if not reply["ok"]), code="conflict")
    recovered = logging_state(cli(operator, "status", state_request("status", initial)))
    assert recovered["status"] == "ready"
    assert recovered["claims_used"] == 1
    completed = logging_state(cli(operator, "resume", state_request("resume", recovered)))
    assert_completed(
        completed,
        claims_used=3,
        stage_claim_counts={"complete-context": 2, "partial-context": 1},
    )


def test_logging_cancel_during_subprocess_evaluation_preserves_stage_reasons(operator) -> None:
    initial = logging_state(cli(operator, "start", start_request("cancel-during-evaluation")))
    started = operator["checkout"] / "evaluator-started"
    release = operator["checkout"] / "release-evaluator"
    environment = {
        **operator["env"],
        "COPS_TEST_EVALUATOR_STARTED": str(started),
        "COPS_TEST_EVALUATOR_RELEASE": str(release),
    }
    worker = subprocess.Popen(
        [operator["python"], "-c", BLOCK_DURING_EVALUATION, "operations", "resume"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=operator["checkout"],
        env=environment,
    )
    try:
        assert worker.stdin is not None
        worker.stdin.write(json.dumps(state_request("resume", initial)))
        worker.stdin.close()
        deadline = time.monotonic() + 20
        while not started.exists() and worker.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert started.exists(), (worker.returncode, worker.stderr.read() if worker.poll() is not None else "")

        evaluating = logging_state(mcp(operator, "status", state_request("status", initial)))
        assert evaluating["status"] == "evaluating"
        assert evaluating["claims_used"] == 1
        cancelled = logging_state(cli(operator, "cancel", state_request("cancel", evaluating)))
        assert cancelled["status"] == "cancelled"
        assert cancelled["receipt_count"] == 0
        assert cancelled["claims_used"] == 1
        assert cancelled["outstanding_stages"] == [
            {"stage": "complete-context", "reason": "cancelled_during_evaluation"},
            {"stage": "partial-context", "reason": "not_started_due_to_cancellation"},
        ]
    finally:
        release.write_text("release", encoding="utf-8")
        worker.wait(timeout=20)

    assert worker.stdout is not None and worker.stderr is not None
    rejected(json_line(worker.stdout.read(), worker.stderr.read()), code="conflict")
    final = logging_state(mcp(operator, "status", state_request("status", initial)))
    assert final == cancelled
    assert logging_state(cli(operator, "resume", state_request("resume", final))) == final


def test_logging_sqlite_busy_is_recoverable_and_not_corruption(operator) -> None:
    initial = logging_state(cli(operator, "start", start_request("sqlite-busy")))
    (database,) = run_files(operator)
    with closing(sqlite3.connect(database, isolation_level=None, timeout=0)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        reply = cli(operator, "cancel", state_request("cancel", initial))
        rejected(reply, code="conflict")
        connection.rollback()

    unchanged = logging_state(mcp(operator, "status", state_request("status", initial)))
    assert unchanged == initial
    assert_completed(logging_state(cli(operator, "resume", state_request("resume", unchanged))))


def test_logging_damaged_sqlite_fails_closed_as_integrity_error(operator) -> None:
    initial = logging_state(cli(operator, "start", start_request("sqlite-corruption")))
    (database,) = run_files(operator)
    with database.open("r+b", buffering=0) as stream:
        stream.write(b"not-a-sqlite-database")
        os.fsync(stream.fileno())

    rejected(cli(operator, "status", state_request("status", initial)), code="integrity_error")
    rejected(mcp(operator, "resume", state_request("resume", initial)), code="integrity_error")
