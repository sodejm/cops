"""Public-process acceptance for durable offline runs and task-only delegation."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest

from cops._schema_validation import validate as validate_schema
from cops.operations_lifecycle import _encode, _offline_handoff, _offline_snapshot
from cops.orchestration_store import RunStore

ROOT = Path(__file__).resolve().parents[1]
ASSESSMENT_FIXTURE = json.loads((ROOT / "tests/fixtures/artifact_assessment_cases_v1.json").read_text(encoding="utf-8"))
SOC_CASE = json.loads(
    (ROOT / "plugins/detection-hunting/soc-investigation-workbench/examples/case.json").read_text(encoding="utf-8")
)
SOC_OBSERVATION = json.loads(
    (ROOT / "plugins/detection-hunting/soc-investigation-workbench/examples/signin-result.json").read_text(
        encoding="utf-8"
    )
)
ASSESSMENT_IDS = tuple(
    "cops.assess." + capability
    for capability in (
        "application_security",
        "foundry_security",
        "compliance_evidence",
        "forensic_evidence",
        "malware_static",
        "cloud_configuration",
        "supply_chain",
        "credential_history",
        "network_segmentation",
        "transport_identity",
    )
)
SOC_IDS = tuple("cops.soc." + action for action in ("validate", "next", "handoff", "import", "revise", "report"))
WORK_IDS = tuple("cops.work." + action for action in ("request", "note", "escalate"))
OFFLINE_IDS = (*ASSESSMENT_IDS, *SOC_IDS, *WORK_IDS)
RESULT_FIELDS = {
    "schema_version",
    "operation_id",
    "request_id",
    "status",
    "result",
    "error",
    "next_action",
    "limitations",
}
REJECTED = {"needs_input", "blocked", "failed"}
PUBLIC_MESSAGE_LIMIT = 8 * 1024 * 1024


@pytest.fixture
def runtime_operator(tmp_path: Path) -> dict:
    checkout = tmp_path / "caller-checkout"
    checkout.mkdir(mode=0o700)
    sentinel = checkout / "caller-owned.txt"
    sentinel.write_text("caller-owned evidence\n", encoding="utf-8")
    state = tmp_path / "installation-state"
    state_home = tmp_path / "state-home"
    state_home.mkdir(mode=0o700)
    config = tmp_path / "runtime.json"
    config.write_text(
        json.dumps({"schema_version": "cops.operation-runtime/v1", "state_directory": str(state)}),
        encoding="utf-8",
    )
    config.chmod(0o600)
    env = {
        **os.environ,
        "COPS_RUNTIME_CONFIG": str(config),
        "XDG_STATE_HOME": str(state_home),
        "PYTHONPATH": str(ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    prepared = {
        "checkout": checkout,
        "sentinel": sentinel,
        "state": state,
        "config": config,
        "env": env,
        "python": sys.executable,
    }
    _enable_empty_shared_capacity(prepared)
    return prepared


def _enable_empty_shared_capacity(operator: dict) -> None:
    capacity_root = Path(operator["env"]["XDG_STATE_HOME"]) / "cops-operations"
    capacity_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    capacity_root.chmod(0o700)
    roots = (
        capacity_root,
        capacity_root / "offline",
        capacity_root.parent / "cops-triad",
        operator["state"],
    )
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


def _runtime_run_store(operator: dict, snapshot_sha256: str | None = None) -> RunStore:
    capacity_root = Path(operator["env"]["XDG_STATE_HOME"]) / "cops-operations"
    return RunStore(
        operator["state"],
        operator["checkout"],
        _offline_snapshot() if snapshot_sha256 is None else snapshot_sha256,
        capacity_root=capacity_root,
        capacity_scope=operator["checkout"],
    )


def _request(operation_id: str, arguments: dict, request_id: str) -> dict:
    return {
        "schema_version": "cops.operation-request/v1",
        "operation_id": operation_id,
        "request_id": request_id,
        "arguments": arguments,
    }


def _nested_work_request(task: str = "Inspect supplied evidence", request_id: str = "nested-01") -> dict:
    return _request("cops.work.request", {"task": task, "artifacts": ["evidence:case-17"]}, request_id)


def _valid_arguments(operation_id: str) -> dict:
    if operation_id.startswith("cops.assess."):
        case = next(case for case in ASSESSMENT_FIXTURE["cases"] if operation_id.endswith(case["capability"]))
        return {"artifacts": case["artifacts"], "as_of": ASSESSMENT_FIXTURE["as_of"]}
    if operation_id == "cops.soc.handoff":
        return {"case": SOC_CASE, "step_id": "signin"}
    if operation_id == "cops.soc.import":
        return {"case": SOC_CASE, "observation": SOC_OBSERVATION}
    if operation_id == "cops.soc.revise":
        return {"case": SOC_CASE, "steps": SOC_CASE["steps"]}
    if operation_id.startswith("cops.soc."):
        return {"case": SOC_CASE}
    request = {"schema_version": "cops.work-request/v1", "task": "Inspect supplied evidence"}
    if operation_id == "cops.work.request":
        return {"task": request["task"], "artifacts": ["evidence:case-17"]}
    if operation_id == "cops.work.note":
        return {"request": request, "note": "Record an exploratory observation"}
    return {"request": request, "action": "Run the sample in a lab"}


def _assert_envelope(envelope: dict, operation_id: str) -> dict:
    assert set(envelope) == RESULT_FIELDS
    assert envelope["schema_version"] == "cops.operation-result/v1"
    assert envelope["operation_id"] == operation_id
    assert isinstance(envelope["limitations"], list) and envelope["limitations"]
    return envelope


def _cli(operator: dict, operation_id: str, arguments: dict, request_id: str) -> dict:
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "invoke", "--request", "-"],
        input=json.dumps(_request(operation_id, arguments, request_id), separators=(",", ":")),
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=30,
        check=False,
    )
    assert len(process.stdout.splitlines()) == 1, (process.returncode, process.stdout, process.stderr)
    envelope = _assert_envelope(json.loads(process.stdout), operation_id)
    assert process.returncode == (2 if envelope["status"] in REJECTED else 0), (envelope, process.stderr)
    assert "Traceback" not in process.stdout + process.stderr
    assert str(ROOT) not in process.stdout + process.stderr
    return envelope


def _mcp(operator: dict, operation_id: str, arguments: dict, identifier: int) -> dict:
    request = {
        "jsonrpc": "2.0",
        "id": identifier,
        "method": "tools/call",
        "params": {"name": operation_id.replace(".", "_"), "arguments": arguments},
    }
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        input=json.dumps(request, separators=(",", ":")) + "\n",
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=30,
        check=False,
    )
    assert process.returncode == 0, (process.stdout, process.stderr)
    assert len(process.stdout.splitlines()) == 1, (process.stdout, process.stderr)
    response = json.loads(process.stdout)
    assert response["jsonrpc"] == "2.0" and response["id"] == identifier
    assert "error" not in response, response
    result = response["result"]
    envelope = _assert_envelope(result["structuredContent"], operation_id)
    assert json.loads(result["content"][0]["text"]) == envelope
    assert result["isError"] == (envelope["status"] in REJECTED)
    assert "Traceback" not in process.stdout + process.stderr
    assert str(ROOT) not in process.stdout + process.stderr
    return envelope


def _mcp_requests(operator: dict, calls: list[tuple[str, dict]]) -> list[dict]:
    requests = [
        {
            "jsonrpc": "2.0",
            "id": identifier,
            "method": "tools/call",
            "params": {"name": operation_id.replace(".", "_"), "arguments": arguments},
        }
        for identifier, (operation_id, arguments) in enumerate(calls, start=1)
    ]
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        input="".join(json.dumps(request, separators=(",", ":")) + "\n" for request in requests),
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=60,
        check=False,
    )
    assert process.returncode == 0, (process.stdout, process.stderr)
    responses = [json.loads(line) for line in process.stdout.splitlines()]
    assert len(responses) == len(requests), (process.stdout, process.stderr)
    envelopes = []
    for request, response, (operation_id, _) in zip(requests, responses, calls, strict=True):
        assert response["jsonrpc"] == "2.0" and response["id"] == request["id"]
        assert "error" not in response, response
        result = response["result"]
        envelope = _assert_envelope(result["structuredContent"], operation_id)
        assert json.loads(result["content"][0]["text"]) == envelope
        assert result["isError"] == (envelope["status"] in REJECTED)
        envelopes.append(envelope)
    assert "Traceback" not in process.stdout + process.stderr
    return envelopes


def _succeeded(envelope: dict) -> dict:
    assert envelope["status"] == "succeeded", json.dumps(envelope, sort_keys=True)
    assert envelope["error"] is None
    assert isinstance(envelope["result"], dict)
    return envelope["result"]


def _rejected(envelope: dict, code: str) -> None:
    assert envelope["status"] in REJECTED, envelope
    assert envelope["error"] == {"code": code}
    assert re.fullmatch(r"[a-z_]{1,96}", code)


def test_cli_mcp_restart_uses_installation_owned_configuration(runtime_operator: dict) -> None:
    before = runtime_operator["sentinel"].read_bytes()
    create_arguments = {
        "request": _nested_work_request(),
        "idempotency_key": "restart-acceptance",
    }
    created = _succeeded(_cli(runtime_operator, "cops.run.create", create_arguments, "create-01"))
    run_id = created["run_id"]
    assert created["state"] == "queued" and created["attempt"] == 0
    run_schema = json.loads((ROOT / "catalog/schemas/operation-run.schema.json").read_text(encoding="utf-8"))
    validate_schema(created, run_schema)
    correlated = {
        "request": _nested_work_request(),
        "idempotency_key": "restart-acceptance",
    }
    assert _succeeded(_mcp(runtime_operator, "cops.run.create", correlated, 100)) == created
    changed_correlation = {
        "request": _nested_work_request(request_id="nested-transport-retry"),
        "idempotency_key": "restart-acceptance",
    }
    _rejected(
        _mcp(runtime_operator, "cops.run.create", changed_correlation, 104),
        "idempotency_conflict",
    )
    changed = {
        "request": _nested_work_request("A changed task", request_id="nested-conflict"),
        "idempotency_key": "restart-acceptance",
    }
    _rejected(_cli(runtime_operator, "cops.run.create", changed, "create-conflict"), "idempotency_conflict")

    # Each call is a fresh process, and both public transports resolve the same private state root.
    status = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": run_id}, 101))
    assert status == created
    validate_schema(status, run_schema)
    resumed = _succeeded(_mcp(runtime_operator, "cops.run.resume", {"run_id": run_id}, 102))
    assert resumed["state"] == "succeeded" and resumed["attempt"] == 1
    validate_schema(resumed, run_schema)
    assert resumed["operation_result"]["operation_id"] == "cops.work.request"
    assert resumed["operation_result"]["request_id"] == "nested-01"
    assert _succeeded(_cli(runtime_operator, "cops.run.status", {"run_id": run_id}, "status-01")) == resumed

    cancelled_run = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _nested_work_request("Preserve cancellation", "nested-02")},
            "create-02",
        )
    )
    cancelled = _succeeded(_mcp(runtime_operator, "cops.run.cancel", {"run_id": cancelled_run["run_id"]}, 103))
    assert cancelled["state"] == "cancelled"
    assert cancelled["cancellation_requested"] is True
    assert cancelled["operation_result"] is None
    recovered = _succeeded(
        _cli(runtime_operator, "cops.run.recover", {"run_id": cancelled_run["run_id"]}, "recover-01")
    )
    assert recovered == cancelled
    assert runtime_operator["sentinel"].read_bytes() == before


def test_reservation_index_lock_reports_busy_without_consuming_create(runtime_operator: dict) -> None:
    existing = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _nested_work_request("Existing reservation", "nested-existing")},
            "existing-reservation",
        )
    )
    store = _runtime_run_store(runtime_operator)
    namespace = runtime_operator["state"] / store.checkout_key
    reservation_index = namespace / "reservations.sqlite3"
    before_entries = sorted(path.name for path in namespace.iterdir())
    arguments = {
        "request": _nested_work_request("Retry after reservation contention", "nested-contended"),
        "idempotency_key": "contended-reservation",
    }

    writer = sqlite3.connect(reservation_index, isolation_level=None, timeout=0)
    writer.execute("BEGIN IMMEDIATE")
    try:
        _rejected(
            _mcp(runtime_operator, "cops.run.create", arguments, 105),
            "run_busy",
        )
    finally:
        writer.rollback()
        writer.close()

    assert sorted(path.name for path in namespace.iterdir()) == before_entries
    assert (
        _succeeded(_cli(runtime_operator, "cops.run.status", {"run_id": existing["run_id"]}, "existing-after-lock"))
        == existing
    )
    created = _succeeded(_cli(runtime_operator, "cops.run.create", arguments, "create-after-lock"))
    assert created["state"] == "queued"
    assert _succeeded(_mcp(runtime_operator, "cops.run.create", arguments, 106)) == created


@pytest.mark.parametrize("operation_id", OFFLINE_IDS, ids=OFFLINE_IDS)
def test_each_offline_operation_runs_durably_across_cli_and_mcp(
    runtime_operator: dict,
    operation_id: str,
) -> None:
    suffix = operation_id.replace("cops.", "").replace("_", "-").replace(".", "-")
    nested = _request(operation_id, _valid_arguments(operation_id), "nested-" + suffix)
    created = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": nested, "idempotency_key": "durable-" + suffix},
            "create-" + suffix,
        )
    )
    resumed = _succeeded(_mcp(runtime_operator, "cops.run.resume", {"run_id": created["run_id"]}, 400))
    assert resumed["attempt"] == 1
    expected_state = "failed" if operation_id == "cops.work.escalate" else "succeeded"
    assert resumed["state"] == expected_state
    assert resumed["operation_result"]["schema_version"] == "cops.operation-result/v1"
    assert resumed["operation_result"]["operation_id"] == operation_id
    assert resumed["operation_result"]["status"] == ("blocked" if operation_id == "cops.work.escalate" else "succeeded")
    assert (
        _succeeded(_cli(runtime_operator, "cops.run.status", {"run_id": created["run_id"]}, "status-" + suffix))
        == resumed
    )


def _create_legacy_worker_run(operator: dict) -> str:
    store = _runtime_run_store(operator)
    policy = json.dumps(
        {
            "schema_version": "cops.controlled-admission/v1",
            "actor": "legacy-worker",
            "admission_policy": "human_review_required",
            "execution_authorized": False,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    run = store.create_run_idempotent(
        "legacy-worker-admission",
        "1" * 64,
        policy,
        {"handoff_id": "legacy-admission", "from_actor": "controller", "to_actor": "legacy-worker"},
        lambda run_id: json.dumps(
            {
                "schema_version": "cops.controlled-admission-event/v1",
                "event": "approval_required",
                "run_id": run_id,
                "actor": "legacy-worker",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8"),
    )
    return run["run_id"]


def _saved_state_bytes(state: Path) -> dict[Path, bytes]:
    return {path.relative_to(state): path.read_bytes() for path in state.rglob("*") if path.is_file()}


def test_legacy_worker_run_cannot_be_read_or_advanced(runtime_operator: dict) -> None:
    run_id = _create_legacy_worker_run(runtime_operator)
    before = _saved_state_bytes(runtime_operator["state"])
    for identifier, action in enumerate(("status", "resume", "recover", "cancel"), start=201):
        _rejected(_mcp(runtime_operator, f"cops.run.{action}", {"run_id": run_id}, identifier), "offline_run_required")
    assert _saved_state_bytes(runtime_operator["state"]) == before


def test_configuration_rejects_legacy_dispatch_settings_before_creating_state(
    runtime_operator: dict,
) -> None:
    state = runtime_operator["state"]
    runtime_operator["config"].write_text(
        json.dumps(
            {
                "schema_version": "cops.operation-runtime/v1",
                "state_directory": str(state),
                "controlled": {},
            }
        ),
        encoding="utf-8",
    )
    runtime_operator["config"].chmod(0o600)
    _rejected(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _nested_work_request()},
            "legacy-config",
        ),
        "invalid_runtime_configuration",
    )
    assert not state.exists()


def test_delegation_rejects_substituted_binding_before_acceptance(runtime_operator: dict) -> None:
    arguments = {
        "task": "Review the supplied case",
        "scope_ref": "tenant-a",
        "specialist_id": "cops-soc-analyst",
        "skill_id": "soc-investigation-planning",
        "operation_id": "cops.soc.next",
    }
    prepared = _succeeded(_cli(runtime_operator, "cops.delegate.prepare", arguments, "original-binding"))
    alternate = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.prepare",
            {**arguments, "skill_id": "soc-investigation-review"},
            "alternate-skill",
        )
    )
    assert prepared["binding_digest"] != alternate["binding_digest"]
    response = {"binding_digest": prepared["binding_digest"], "scope_ref": arguments["scope_ref"]}
    delegation_id = prepared["delegation_id"]
    store = _runtime_run_store(runtime_operator)
    run_id = delegation_id.removeprefix("del-")
    original = store.read_run(run_id)
    for identifier, (changes, code) in enumerate(
        (
            ({"binding_digest": alternate["binding_digest"]}, "peer_binding_mismatch"),
            ({"scope_ref": "tenant-b"}, "peer_binding_mismatch"),
            ({"skill_id": "soc-investigation-review"}, "invalid_peer_response"),
            ({"specialist_id": "cops-logging-architect"}, "invalid_peer_response"),
        ),
        start=320,
    ):
        _rejected(
            _mcp(
                runtime_operator,
                "cops.delegate.accept",
                {"delegation_id": delegation_id, "peer_response": {**response, **changes}},
                identifier,
            ),
            code,
        )
        assert store.read_run(run_id) == original

    accepted = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": delegation_id, "peer_response": response},
            "original-response",
        )
    )
    assert accepted == {
        **prepared,
        "state": "accepted",
        "peer_response": response,
        "verification": "untrusted_peer_claims_only",
    }


def test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers(
    runtime_operator: dict,
) -> None:
    prepared = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.prepare",
            {
                "task": "Review the supplied case",
                "scope_ref": "tenant-a",
                "specialist_id": "cops-soc-analyst",
                "skill_id": "soc-investigation-planning",
                "operation_id": "cops.soc.next",
            },
            "delegate-prepare",
        )
    )
    assert prepared["state"] == "prepared"
    assert prepared["execution_authorized"] is False

    wrong_operation = _cli(runtime_operator, "cops.soc.report", {"case": SOC_CASE}, "wrong-operation")
    wrong_peer = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": "tenant-a",
        "operation_result": wrong_operation,
        "notes": [],
    }
    _rejected(
        _mcp(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": prepared["delegation_id"], "peer_response": wrong_peer},
            301,
        ),
        "peer_operation_mismatch",
    )

    correct_operation = _cli(runtime_operator, "cops.soc.next", {"case": SOC_CASE}, "correct-operation")
    fake_authority = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": "tenant-a",
        "operation_result": correct_operation,
        "notes": [],
        "execution_authorized": True,
    }
    _rejected(
        _mcp(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": prepared["delegation_id"], "peer_response": fake_authority},
            302,
        ),
        "invalid_peer_response",
    )

    peer_response = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": "tenant-a",
        "operation_result": correct_operation,
        "notes": ["Peer claims the public operation result is relevant."],
    }
    accepted_envelope = _cli(
        runtime_operator,
        "cops.delegate.accept",
        {"delegation_id": prepared["delegation_id"], "peer_response": peer_response},
        "delegate-accept",
    )
    accepted = _succeeded(accepted_envelope)
    assert accepted["state"] == "accepted"
    assert accepted["execution_authorized"] is False
    assert accepted["verification"] == "untrusted_peer_claims_only"
    _rejected(
        _mcp(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": prepared["delegation_id"], "peer_response": peer_response},
            303,
        ),
        "delegation_replayed",
    )

    conflicting_response = {**peer_response, "notes": ["A substituted replay."]}
    _rejected(
        _cli(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": prepared["delegation_id"], "peer_response": conflicting_response},
            "delegate-conflict",
        ),
        "delegation_replayed",
    )

    competing = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.prepare",
            {"task": "Accept exactly one of two competing peer responses"},
            "competing-delegation-prepare",
        )
    )
    responses = (
        {
            "binding_digest": competing["binding_digest"],
            "scope_ref": None,
            "notes": ["Competing writer A."],
        },
        {
            "binding_digest": competing["binding_digest"],
            "scope_ref": None,
            "notes": ["Competing writer B."],
        },
    )
    barrier = Barrier(3)

    def accept_competing(response: dict, request_id: str) -> dict:
        barrier.wait(timeout=10)
        return _cli(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": competing["delegation_id"], "peer_response": response},
            request_id,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = (
            executor.submit(accept_competing, responses[0], "competing-accept-a"),
            executor.submit(accept_competing, responses[1], "competing-accept-b"),
        )
        barrier.wait(timeout=10)
        outcomes = tuple(future.result(timeout=30) for future in futures)

    winners = [
        (response, outcome)
        for response, outcome in zip(responses, outcomes, strict=True)
        if outcome["status"] == "succeeded"
    ]
    losers = [outcome for outcome in outcomes if outcome["status"] in REJECTED]
    assert len(winners) == len(losers) == 1, outcomes
    winning_response, winning_envelope = winners[0]
    winning_receipt = _succeeded(winning_envelope)
    assert winning_receipt == {
        **competing,
        "state": "accepted",
        "peer_response": winning_response,
        "verification": "untrusted_peer_claims_only",
    }
    _rejected(losers[0], "delegation_replayed")

    store = _runtime_run_store(runtime_operator)
    run_id = competing["delegation_id"].removeprefix("del-")
    saved = store.read_run(run_id)
    saved_response = store.read_payload(run_id, "delegation-response")
    assert saved["version"] == 2 and len(saved["history"]) == 2
    evidence = {item["sha256"]: json.loads(item["json"]) for item in saved["evidence"]}
    assert [evidence[item["evidence_sha256"]]["event"] for item in saved["history"]] == [
        "prepared",
        "accepted",
    ]
    assert json.loads(saved_response) == winning_response

    _rejected(
        _mcp(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": competing["delegation_id"], "peer_response": winning_response},
            307,
        ),
        "delegation_replayed",
    )
    assert store.read_run(run_id) == saved
    assert store.read_payload(run_id, "delegation-response") == saved_response


def test_delegation_rejects_nested_fake_authority_without_committing(
    runtime_operator: dict,
) -> None:
    prepared = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.prepare",
            {"task": "Review an untrusted peer operation result"},
            "nested-authority-prepare",
        )
    )
    operation_result = _cli(
        runtime_operator,
        "cops.work.note",
        {"task": "Peer review", "note": "Untrusted peer claim."},
        "nested-authority-operation",
    )
    operation_result["execution_authorized"] = True
    _rejected(
        _mcp(
            runtime_operator,
            "cops.delegate.accept",
            {
                "delegation_id": prepared["delegation_id"],
                "peer_response": {
                    "binding_digest": prepared["binding_digest"],
                    "scope_ref": None,
                    "operation_result": operation_result,
                    "notes": [],
                },
            },
            304,
        ),
        "invalid_peer_response",
    )

    # The malformed nested result must be rejected before the acceptance event
    # is committed, so the same prepared delegation remains usable.
    accepted = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.accept",
            {
                "delegation_id": prepared["delegation_id"],
                "peer_response": {
                    "binding_digest": prepared["binding_digest"],
                    "scope_ref": None,
                    "notes": ["Bounded replacement after nested authority rejection."],
                },
            },
            "nested-authority-fallback",
        )
    )
    assert accepted["state"] == "accepted"
    assert accepted["execution_authorized"] is False


def test_delegation_accept_lock_reports_busy_then_commits_once(runtime_operator: dict) -> None:
    prepared = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.prepare",
            {"task": "Accept a peer response after transient local contention"},
            "locked-delegation-prepare",
        )
    )
    peer_response = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": None,
        "notes": ["Bounded peer response after lock release."],
    }
    arguments = {"delegation_id": prepared["delegation_id"], "peer_response": peer_response}
    store = _runtime_run_store(runtime_operator)
    run_id = prepared["delegation_id"].removeprefix("del-")
    database = runtime_operator["state"] / store.checkout_key / run_id / "run.sqlite3"

    writer = sqlite3.connect(database, isolation_level=None, timeout=0)
    writer.execute("BEGIN IMMEDIATE")
    try:
        _rejected(
            _mcp(runtime_operator, "cops.delegate.accept", arguments, 305),
            "run_busy",
        )
    finally:
        writer.rollback()
        writer.close()

    before_accept = store.read_run(run_id)
    assert before_accept["version"] == 1
    accepted = _succeeded(_cli(runtime_operator, "cops.delegate.accept", arguments, "locked-delegation-accept"))
    assert accepted["state"] == "accepted"
    _rejected(_mcp(runtime_operator, "cops.delegate.accept", arguments, 306), "delegation_replayed")
    after_replay = store.read_run(run_id)
    assert after_replay["version"] == 2
    assert len(after_replay["history"]) == 2


def test_near_limit_delegation_accept_is_atomic_and_one_use(runtime_operator: dict) -> None:
    prepared = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.prepare",
            {"task": "Preserve an externally observable receipt at the public output boundary"},
            "near-limit-prepare",
        )
    )
    operation_result = {
        "schema_version": "cops.operation-result/v1",
        "operation_id": "cops.work.request",
        "request_id": "near-limit-peer",
        "status": "succeeded",
        "result": {"supplied_peer_evidence": ""},
        "error": None,
        "next_action": "Review the untrusted peer evidence.",
        "limitations": ["Untrusted peer-supplied evidence; no execution authority."],
    }
    peer_response = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": None,
        "operation_result": operation_result,
        "notes": [],
    }
    arguments = {"delegation_id": prepared["delegation_id"], "peer_response": peer_response}
    unpadded = json.dumps(
        _request("cops.delegate.accept", arguments, "near-limit-accept"),
        separators=(",", ":"),
    ).encode("ascii")
    operation_result["result"]["supplied_peer_evidence"] = "x" * (PUBLIC_MESSAGE_LIMIT - len(unpadded) - 64)
    encoded_request = json.dumps(
        _request("cops.delegate.accept", arguments, "near-limit-accept"),
        separators=(",", ":"),
    ).encode("ascii")
    assert PUBLIC_MESSAGE_LIMIT - 128 < len(encoded_request) < PUBLIC_MESSAGE_LIMIT

    first = _cli(
        runtime_operator,
        "cops.delegate.accept",
        arguments,
        "near-limit-accept",
    )
    if first["status"] == "succeeded":
        # The original receipt is externally observable, but the committed
        # delegation remains strictly one-use across process restarts.
        assert _succeeded(first)["state"] == "accepted"
        _rejected(
            _cli(
                runtime_operator,
                "cops.delegate.accept",
                arguments,
                "near-limit-replay",
            ),
            "delegation_replayed",
        )
        return

    # Rejection at the public output boundary is valid only while the delegation
    # remains prepared. A smaller valid response must still be accepted.
    _rejected(first, "output_size_limit")
    fallback = {
        "binding_digest": prepared["binding_digest"],
        "scope_ref": None,
        "notes": ["Bounded replacement after a pre-commit size rejection."],
    }
    accepted = _succeeded(
        _cli(
            runtime_operator,
            "cops.delegate.accept",
            {"delegation_id": prepared["delegation_id"], "peer_response": fallback},
            "bounded-accept",
        )
    )
    assert accepted["state"] == "accepted"


def test_state_capacity_is_shared_by_runs_and_delegations(runtime_operator: dict) -> None:
    calls = [
        (
            "cops.run.create",
            {
                "request": _nested_work_request(f"Capacity item {index}", f"nested-capacity-{index}"),
                "idempotency_key": f"capacity-{index}",
            },
        )
        for index in range(63)
    ]
    calls.append(("cops.delegate.prepare", {"task": "The sixty-fourth durable record"}))
    accepted = _mcp_requests(runtime_operator, calls)
    assert all(_succeeded(envelope)["state"] in {"queued", "prepared"} for envelope in accepted)

    _rejected(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _nested_work_request("Over capacity", "nested-over-capacity")},
            "capacity-overflow",
        ),
        "state_capacity_exhausted",
    )


def test_runtime_configuration_and_state_storage_fail_closed(runtime_operator: dict) -> None:
    runtime_operator["config"].chmod(0o644)
    _rejected(
        _cli(runtime_operator, "cops.run.create", {"request": _nested_work_request()}, "unsafe-config"),
        "unsafe_runtime_configuration",
    )
    assert not runtime_operator["state"].exists()

    runtime_operator["config"].chmod(0o600)
    redirected = runtime_operator["config"].parent / "redirected-state"
    redirected.mkdir(mode=0o700)
    outside = redirected / "outside.txt"
    outside.write_text("must remain unchanged\n", encoding="utf-8")
    runtime_operator["state"].symlink_to(redirected, target_is_directory=True)
    _rejected(
        _mcp(runtime_operator, "cops.delegate.prepare", {"task": "Do not follow a storage link"}, 701),
        "unsafe_state",
    )
    assert outside.read_text(encoding="utf-8") == "must remain unchanged\n"
    assert list(redirected.iterdir()) == [outside]


@pytest.mark.parametrize("xdg_state_home", ("", "relative-xdg-state"))
def test_unsafe_xdg_state_home_is_rejected_before_creating_cwd_relative_storage(
    runtime_operator: dict, xdg_state_home: str
) -> None:
    operator = dict(runtime_operator)
    operator["env"] = dict(runtime_operator["env"])
    operator["env"].pop("COPS_RUNTIME_CONFIG")
    operator["env"]["XDG_STATE_HOME"] = xdg_state_home

    relative_base = operator["checkout"] / xdg_state_home
    if xdg_state_home:
        relative_base.mkdir(mode=0o700)
    attempted_state = relative_base / "cops-operations"
    assert not attempted_state.exists()

    _rejected(
        _cli(
            operator,
            "cops.run.create",
            {"request": _nested_work_request("Reject unsafe default storage", "nested-unsafe-xdg")},
            "unsafe-xdg-create",
        ),
        "unsafe_state",
    )
    assert not attempted_state.exists()
    assert runtime_operator["sentinel"].read_text(encoding="utf-8") == "caller-owned evidence\n"


def test_fresh_xdg_state_home_creates_default_private_lifecycle_storage(runtime_operator: dict) -> None:
    xdg_state = runtime_operator["config"].parent / "fresh-xdg-state"
    xdg_state.mkdir(mode=0o700)
    assert list(xdg_state.iterdir()) == []

    operator = dict(runtime_operator)
    operator["env"] = dict(runtime_operator["env"])
    operator["env"].pop("COPS_RUNTIME_CONFIG")
    operator["env"]["XDG_STATE_HOME"] = str(xdg_state)
    operator["state"] = xdg_state / "cops-operations" / "offline"
    _enable_empty_shared_capacity(operator)

    created = _succeeded(
        _cli(
            operator,
            "cops.run.create",
            {"request": _nested_work_request("Use fresh default storage", "nested-fresh-xdg")},
            "fresh-xdg-create",
        )
    )
    installation_state = xdg_state / "cops-operations"
    assert installation_state.is_dir() and not installation_state.is_symlink()
    assert operator["state"].is_dir() and not operator["state"].is_symlink()
    assert installation_state.stat().st_mode & 0o777 == 0o700
    assert operator["state"].stat().st_mode & 0o777 == 0o700

    restarted = _succeeded(_mcp(operator, "cops.run.status", {"run_id": created["run_id"]}, 702))
    assert restarted == created
    assert runtime_operator["sentinel"].read_text(encoding="utf-8") == "caller-owned evidence\n"


def _large_soc_request() -> dict:
    case = json.loads(json.dumps(SOC_CASE))
    case["budget"] = {"max_steps": 600, "max_cost": 600, "max_no_progress": 600}
    original = case["steps"][0]
    padding = "\\" * 1200
    steps = []
    for index in range(500):
        step = json.loads(json.dumps(original))
        step["id"] = f"long-{index:03d}"
        step["question"] = padding
        step["basis"] = []
        step["depends_on"] = []
        step["when"] = []
        step["query"]["start"] = f"2026-01-{1 + index // 1440:02d}T{index // 60 % 24:02d}:{index % 60:02d}:00Z"
        step["expected"] = {key: padding for key in step["expected"]}
        step["value"] = {"information_gain": 1, "urgency": 1, "impact": 1, "cost": 1}
        steps.append(step)
    case["steps"] = steps
    observation = {
        "id": "long-result",
        "step_id": "long-000",
        "outcome": "empty",
        "coverage": "complete",
        "cost": 1,
        "evidence": [],
    }
    nested = _request("cops.soc.import", {"case": case, "observation": observation}, "nested-concurrency")
    assert len(json.dumps(nested, separators=(",", ":")).encode()) < 8 * 1024 * 1024
    return nested


def _large_soc_report_request() -> dict:
    case = json.loads(json.dumps(SOC_CASE))
    case["budget"] = {"max_steps": 1000, "max_cost": 1000, "max_no_progress": 1000}
    entities = [
        {"id": f"e{index:04d}" + "x" * 59, "key": f"{index:064x}"[-64:], "kind": "account"} for index in range(1000)
    ]
    hypotheses = [
        {
            "id": f"h{index:04d}" + "y" * 58,
            "statement": "Hypothesis",
            "kind": "malicious" if index % 2 == 0 else "benign",
        }
        for index in range(1000)
    ]
    evidence = [
        {
            "id": f"v{index:03d}" + "x" * 60,
            "source": "measurement",
            "record_ref": f"{index + 10000:064x}"[-64:],
            "event_time": case["scope"]["start"],
            "scope": {
                "tenant": case["scope"]["tenant"],
                "workspace": case["scope"]["workspace"],
            },
            "entities": [entity["id"] for entity in entities],
            "summary": "Measured evidence",
            "assessments": [
                {
                    "hypothesis_id": hypotheses[0]["id"],
                    "stance": "supports" if assessment % 2 == 0 else "refutes",
                    "reason": "r",
                }
                for assessment in range(2)
            ],
        }
        for index in range(90)
    ]
    step = json.loads(json.dumps(case["steps"][0]))
    step["hypothesis_ids"] = [hypotheses[0]["id"]]
    step["basis"] = []
    step["depends_on"] = []
    step["when"] = []
    step["query"]["entities"] = [entities[0]["id"]]
    case["entities"] = entities
    case["hypotheses"] = hypotheses
    case["evidence"] = evidence
    case["results"] = []
    case["steps"] = [step]
    nested = _request("cops.soc.report", {"case": case}, "nested-large-report")
    assert len(json.dumps(nested, separators=(",", ":")).encode()) < PUBLIC_MESSAGE_LIMIT
    return nested


def _start_cli_invoke(operator: dict, operation_id: str, arguments: dict, request_id: str) -> subprocess.Popen:
    process = subprocess.Popen(
        [operator["python"], "-B", "-m", "cops", "tools", "invoke", "--request", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=operator["checkout"],
        env=operator["env"],
    )
    assert process.stdin is not None
    process.stdin.write(json.dumps(_request(operation_id, arguments, request_id), separators=(",", ":")))
    process.stdin.close()
    return process


def _read_started_cli(process: subprocess.Popen, operation_id: str, timeout: float = 45) -> dict:
    process.wait(timeout=timeout)
    assert process.stdout is not None and process.stderr is not None
    stdout, stderr = process.stdout.read(), process.stderr.read()
    assert len(stdout.splitlines()) == 1, (process.returncode, stdout, stderr)
    envelope = _assert_envelope(json.loads(stdout), operation_id)
    assert process.returncode == (2 if envelope["status"] in REJECTED else 0), (envelope, stderr)
    assert "Traceback" not in stdout + stderr
    return envelope


def test_large_valid_soc_report_rejection_is_terminal_after_durable_claim(runtime_operator: dict) -> None:
    nested = _large_soc_report_request()
    create_arguments = {"request": nested, "idempotency_key": "large-report-run"}
    encoded_create = json.dumps(
        _request("cops.run.create", create_arguments, "large-report-create"),
    ).encode()
    assert len(encoded_create) < PUBLIC_MESSAGE_LIMIT
    created = _succeeded(_cli(runtime_operator, "cops.run.create", create_arguments, "large-report-create"))
    store = _runtime_run_store(runtime_operator)

    _rejected(
        _cli(runtime_operator, "cops.run.resume", {"run_id": created["run_id"]}, "large-report-resume"),
        "output_size_limit",
    )
    rejected = store.read_run(created["run_id"])
    evidence = {item["sha256"]: json.loads(item["json"]) for item in rejected["evidence"]}
    events = [evidence[item["evidence_sha256"]] for item in rejected["history"]]
    assert [event["event"] for event in events] == ["admitted", "claimed", "result_rejected"]
    assert events[-1]["reason"] == "output_size_limit"
    assert rejected["version"] == 3

    status = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": created["run_id"]}, 799))
    assert status == {
        **created,
        "state": "failed",
        "attempt": 1,
    }
    assert status["operation_result"] is None
    assert status["cancellation_requested"] is False
    assert (
        _succeeded(_cli(runtime_operator, "cops.run.resume", {"run_id": created["run_id"]}, "large-report-no-rerun"))
        == status
    )
    assert _succeeded(_mcp(runtime_operator, "cops.run.recover", {"run_id": created["run_id"]}, 800)) == status
    assert store.read_run(created["run_id"]) == rejected


def test_competing_resume_cancel_and_recover_are_fenced_across_processes(runtime_operator: dict) -> None:
    created = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _large_soc_request(), "idempotency_key": "concurrent-run"},
            "concurrent-create",
        )
    )
    run_id = created["run_id"]
    store = _runtime_run_store(runtime_operator)
    run_dir = runtime_operator["state"] / store.checkout_key / run_id
    worker = _start_cli_invoke(runtime_operator, "cops.run.resume", {"run_id": run_id}, "resume-worker")
    try:
        deadline = time.monotonic() + 15
        claimed = None
        while time.monotonic() < deadline and worker.poll() is None:
            saved = store.read_run(run_id)
            if saved["version"] >= 2:
                claimed = saved
                break
        assert claimed is not None and claimed["version"] == 2 and worker.poll() is None

        journal = run_dir / "run.sqlite3-journal"
        database = run_dir / "run.sqlite3"
        # A version-2 claim becomes visible before append_transition closes its
        # SQLite connection. Stop only after that transaction and any read have
        # released their locks, so the test actually pauses evaluation.
        while True:
            assert worker.poll() is None, "worker finished before the evaluation pause"
            os.kill(worker.pid, signal.SIGSTOP)
            stopped_pid, stopped_status = os.waitpid(worker.pid, os.WUNTRACED)
            assert stopped_pid == worker.pid and os.WIFSTOPPED(stopped_status)
            if not journal.exists():
                with closing(sqlite3.connect(database, isolation_level=None, timeout=0)) as probe:
                    try:
                        probe.execute("BEGIN EXCLUSIVE")
                    except sqlite3.OperationalError as error:
                        assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY
                    else:
                        probe.rollback()
                        break
            assert time.monotonic() < deadline, "worker retained a SQLite lock during evaluation"
            os.kill(worker.pid, signal.SIGCONT)
            time.sleep(0.001)

        assert not journal.exists(), "worker must be stopped during evaluation, outside a SQLite write"

        running = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": run_id}, 801))
        stable = _succeeded(_cli(runtime_operator, "cops.run.status", {"run_id": run_id}, "stable-running"))
        assert stable == running
        assert running["state"] == "running" and running["attempt"] == 1
        assert not journal.exists(), "read-only status must not create a rollback journal"

        _rejected(_mcp(runtime_operator, "cops.run.resume", {"run_id": run_id}, 802), "run_busy")
        _rejected(_cli(runtime_operator, "cops.run.recover", {"run_id": run_id}, "recover-busy"), "run_busy")
        cancellation = _succeeded(_mcp(runtime_operator, "cops.run.cancel", {"run_id": run_id}, 803))
        assert cancellation["state"] == "running"
        assert cancellation["attempt"] == 1
        assert cancellation["cancellation_requested"] is True
        os.kill(worker.pid, signal.SIGCONT)
        worker_result = _succeeded(_read_started_cli(worker, "cops.run.resume"))
        assert worker_result["state"] == "cancelled"
        assert worker_result["attempt"] == 1
        assert worker_result["operation_result"] is None
        assert (
            _succeeded(_cli(runtime_operator, "cops.run.recover", {"run_id": run_id}, "recover-cancelled"))
            == worker_result
        )

        saved = store.read_run(run_id)
        evidence = {item["sha256"]: json.loads(item["json"]) for item in saved["evidence"]}
        events = [evidence[item["evidence_sha256"]]["event"] for item in saved["history"]]
        assert events == ["admitted", "claimed", "cancellation_requested", "cancelled"]
    finally:
        if worker.poll() is None:
            os.kill(worker.pid, signal.SIGCONT)
            worker.kill()
            worker.wait(timeout=5)


def test_sqlite_lock_contention_is_busy_while_corruption_remains_integrity(runtime_operator: dict) -> None:
    created = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _nested_work_request("Lock classification", "nested-lock")},
            "lock-create",
        )
    )
    store = _runtime_run_store(runtime_operator)
    run_dir = runtime_operator["state"] / store.checkout_key / created["run_id"]
    database = run_dir / "run.sqlite3"
    before = store.read_run(created["run_id"])

    writer = sqlite3.connect(database, isolation_level=None, timeout=0)
    writer.execute("BEGIN IMMEDIATE")
    try:
        _rejected(
            _mcp(runtime_operator, "cops.run.cancel", {"run_id": created["run_id"]}, 821),
            "run_busy",
        )
    finally:
        writer.rollback()
        writer.close()

    assert store.read_run(created["run_id"]) == before
    assert (
        _succeeded(_cli(runtime_operator, "cops.run.status", {"run_id": created["run_id"]}, "status-after-lock"))
        == created
    )
    cancelled = _succeeded(_mcp(runtime_operator, "cops.run.cancel", {"run_id": created["run_id"]}, 822))
    assert cancelled["state"] == "cancelled"

    corrupt = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _nested_work_request("Corruption classification", "nested-corrupt")},
            "corrupt-create",
        )
    )
    corrupt_database = runtime_operator["state"] / store.checkout_key / corrupt["run_id"] / "run.sqlite3"
    with corrupt_database.open("r+b") as stream:
        stream.write(b"corrupt database")
        stream.flush()
        os.fsync(stream.fileno())
    _rejected(
        _cli(runtime_operator, "cops.run.status", {"run_id": corrupt["run_id"]}, "status-corrupt"),
        "run_integrity_error",
    )


def test_interrupted_resume_is_recovered_after_claim_without_stale_completion(runtime_operator: dict) -> None:
    created = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _large_soc_request(), "idempotency_key": "interrupted-run"},
            "interrupted-create",
        )
    )
    run_id = created["run_id"]
    store = _runtime_run_store(runtime_operator)
    run_dir = runtime_operator["state"] / store.checkout_key / run_id
    database = run_dir / "run.sqlite3"
    journal = run_dir / "run.sqlite3-journal"
    worker = _start_cli_invoke(runtime_operator, "cops.run.resume", {"run_id": run_id}, "interrupted-worker")
    try:
        deadline = time.monotonic() + 15
        claimed = None
        while time.monotonic() < deadline and worker.poll() is None:
            saved = store.read_run(run_id)
            if saved["version"] >= 2:
                claimed = saved
                break
        assert claimed is not None and claimed["version"] == 2 and worker.poll() is None

        # Seeing the durable claim does not prove the worker is still evaluating:
        # it may already be opening the terminal SQLite transaction. Suspend it
        # only after both the rollback journal and an exclusive-lock probe show
        # that no write is in progress. This keeps the interruption deterministic
        # even when the full protected gate is competing for CPU.
        while True:
            assert worker.poll() is None, "worker finished before the interruption point"
            os.kill(worker.pid, signal.SIGSTOP)
            stopped_pid, stopped_status = os.waitpid(worker.pid, os.WUNTRACED)
            assert stopped_pid == worker.pid and os.WIFSTOPPED(stopped_status)
            if not journal.exists():
                with closing(sqlite3.connect(database, isolation_level=None, timeout=0)) as probe:
                    try:
                        probe.execute("BEGIN EXCLUSIVE")
                    except sqlite3.OperationalError as error:
                        assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY
                    else:
                        probe.rollback()
                        break
            assert time.monotonic() < deadline, "worker retained a SQLite lock before interruption"
            os.kill(worker.pid, signal.SIGCONT)
            time.sleep(0.001)

        assert not journal.exists(), "worker must be stopped during evaluation, outside a SQLite write"
        running = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": run_id}, 851))
        assert running["state"] == "running" and running["attempt"] == 1

        worker.kill()
        worker.wait(timeout=5)
        assert worker.returncode == -signal.SIGKILL
        still_claimed = _succeeded(_cli(runtime_operator, "cops.run.status", {"run_id": run_id}, "claimed-status"))
        assert still_claimed == running

        recovered = _succeeded(_mcp(runtime_operator, "cops.run.recover", {"run_id": run_id}, 852))
        assert recovered["state"] == "queued"
        assert recovered["attempt"] == 1
        assert recovered["operation_result"] is None

        completed = _succeeded(_cli(runtime_operator, "cops.run.resume", {"run_id": run_id}, "resume-recovered"))
        assert completed["state"] == "succeeded"
        assert completed["attempt"] == 2
        assert completed["operation_result"]["operation_id"] == "cops.soc.import"

        saved = store.read_run(run_id)
        evidence = {item["sha256"]: json.loads(item["json"]) for item in saved["evidence"]}
        events = [evidence[item["evidence_sha256"]]["event"] for item in saved["history"]]
        assert events == ["admitted", "claimed", "recovered", "claimed", "completed"]
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait(timeout=5)


def test_cancelled_active_evaluation_recovers_terminal_after_worker_crash_without_rerun(
    runtime_operator: dict,
) -> None:
    created = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _large_soc_request(), "idempotency_key": "cancelled-crash-run"},
            "cancelled-crash-create",
        )
    )
    run_id = created["run_id"]
    store = _runtime_run_store(runtime_operator)
    run_dir = runtime_operator["state"] / store.checkout_key / run_id
    database = run_dir / "run.sqlite3"
    journal = run_dir / "run.sqlite3-journal"
    worker = _start_cli_invoke(
        runtime_operator,
        "cops.run.resume",
        {"run_id": run_id},
        "cancelled-crash-worker",
    )
    try:
        deadline = time.monotonic() + 15
        claimed = None
        while time.monotonic() < deadline and worker.poll() is None:
            saved = store.read_run(run_id)
            if saved["version"] >= 2:
                claimed = saved
                break
        assert claimed is not None and claimed["version"] == 2 and worker.poll() is None

        # Pause only after the durable claim has closed and no terminal write
        # is in progress, proving cancellation is acknowledged during active
        # evaluation rather than racing a completed result.
        while True:
            assert worker.poll() is None, "worker finished before cancellation could be acknowledged"
            os.kill(worker.pid, signal.SIGSTOP)
            stopped_pid, stopped_status = os.waitpid(worker.pid, os.WUNTRACED)
            assert stopped_pid == worker.pid and os.WIFSTOPPED(stopped_status)
            if not journal.exists():
                with closing(sqlite3.connect(database, isolation_level=None, timeout=0)) as probe:
                    try:
                        probe.execute("BEGIN EXCLUSIVE")
                    except sqlite3.OperationalError as error:
                        assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY
                    else:
                        probe.rollback()
                        break
            assert time.monotonic() < deadline, "worker retained a SQLite lock before cancellation"
            os.kill(worker.pid, signal.SIGCONT)
            time.sleep(0.001)

        acknowledged = _succeeded(_mcp(runtime_operator, "cops.run.cancel", {"run_id": run_id}, 853))
        assert acknowledged == {
            **created,
            "state": "running",
            "attempt": 1,
            "cancellation_requested": True,
        }

        worker.kill()
        worker.wait(timeout=5)
        assert worker.returncode == -signal.SIGKILL

        recovered = _succeeded(
            _cli(runtime_operator, "cops.run.recover", {"run_id": run_id}, "recover-cancelled-crash")
        )
        assert recovered == {**acknowledged, "state": "cancelled"}

        terminal = store.read_run(run_id)
        assert _succeeded(_mcp(runtime_operator, "cops.run.recover", {"run_id": run_id}, 854)) == recovered
        assert (
            _succeeded(_cli(runtime_operator, "cops.run.recover", {"run_id": run_id}, "recover-cancelled-again"))
            == recovered
        )
        assert store.read_run(run_id) == terminal

        evidence = {item["sha256"]: json.loads(item["json"]) for item in terminal["evidence"]}
        events = [evidence[item["evidence_sha256"]]["event"] for item in terminal["history"]]
        assert events == ["admitted", "claimed", "cancellation_requested", "cancelled"]
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait(timeout=5)


def test_resume_preserves_a_terminal_slot_at_the_transition_boundary(runtime_operator: dict) -> None:
    created = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _nested_work_request("Boundary work", "nested-boundary")},
            "boundary-create",
        )
    )
    store = _runtime_run_store(runtime_operator)
    run = store.read_run(created["run_id"])
    for attempt in range(1, 512):
        claim_id = f"{attempt:032x}"
        run = store.append_transition(
            created["run_id"],
            run["version"],
            _offline_handoff(run["version"] + 1),
            _encode(
                {
                    "event": "claimed",
                    "attempt": attempt,
                    "claim_id": claim_id,
                    "request_digest": created["request_digest"],
                    "binding_digest": created["binding_digest"],
                }
            ),
        )
        run = store.append_transition(
            created["run_id"],
            run["version"],
            _offline_handoff(run["version"] + 1),
            _encode({"event": "recovered", "attempt": attempt, "claim_id": claim_id}),
        )

    assert run["version"] == 1023
    before = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": created["run_id"]}, 901))
    assert before["state"] == "queued"
    assert before["attempt"] == 511

    _rejected(
        _cli(runtime_operator, "cops.run.resume", {"run_id": created["run_id"]}, "boundary-resume"),
        "state_capacity_exhausted",
    )
    after = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": created["run_id"]}, 902))
    assert after == before
    assert store.read_run(created["run_id"])["version"] == 1023

    cancelled = _succeeded(_cli(runtime_operator, "cops.run.cancel", {"run_id": created["run_id"]}, "boundary-cancel"))
    assert cancelled["state"] == "cancelled"
    assert cancelled["attempt"] == 511
    assert cancelled["operation_result"] is None
    assert store.read_run(created["run_id"])["version"] == 1024


def test_crashed_boundary_claim_can_recover_and_preserve_terminal_capacity(runtime_operator: dict) -> None:
    created = _succeeded(
        _cli(
            runtime_operator,
            "cops.run.create",
            {"request": _large_soc_request(), "idempotency_key": "boundary-crash-run"},
            "boundary-crash-create",
        )
    )
    run_id = created["run_id"]
    store = _runtime_run_store(runtime_operator)
    run = store.read_run(run_id)
    for attempt in range(1, 511):
        claim_id = f"{attempt:032x}"
        run = store.append_transition(
            run_id,
            run["version"],
            _offline_handoff(run["version"] + 1),
            _encode(
                {
                    "event": "claimed",
                    "attempt": attempt,
                    "claim_id": claim_id,
                    "request_digest": created["request_digest"],
                    "binding_digest": created["binding_digest"],
                }
            ),
        )
        run = store.append_transition(
            run_id,
            run["version"],
            _offline_handoff(run["version"] + 1),
            _encode({"event": "recovered", "attempt": attempt, "claim_id": claim_id}),
        )

    assert run["version"] == 1021
    queued = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": run_id}, 911))
    assert queued["state"] == "queued" and queued["attempt"] == 510

    run_dir = runtime_operator["state"] / store.checkout_key / run_id
    database = run_dir / "run.sqlite3"
    journal = run_dir / "run.sqlite3-journal"
    worker = _start_cli_invoke(runtime_operator, "cops.run.resume", {"run_id": run_id}, "boundary-worker")
    try:
        deadline = time.monotonic() + 15
        saved = None
        while time.monotonic() < deadline and worker.poll() is None:
            saved = store.read_run(run_id)
            if saved["version"] >= 1022:
                break
        assert saved is not None and saved["version"] == 1022 and worker.poll() is None

        while True:
            assert worker.poll() is None, "worker finished before the boundary evaluation pause"
            os.kill(worker.pid, signal.SIGSTOP)
            stopped_pid, stopped_status = os.waitpid(worker.pid, os.WUNTRACED)
            assert stopped_pid == worker.pid and os.WIFSTOPPED(stopped_status)
            if not journal.exists():
                with closing(sqlite3.connect(database, isolation_level=None, timeout=0)) as probe:
                    try:
                        probe.execute("BEGIN EXCLUSIVE")
                    except sqlite3.OperationalError as error:
                        assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY
                    else:
                        probe.rollback()
                        break
            assert time.monotonic() < deadline, "worker retained a SQLite lock at the boundary"
            os.kill(worker.pid, signal.SIGCONT)
            time.sleep(0.001)

        assert not journal.exists(), "worker must be stopped during boundary evaluation"
        running = _succeeded(_mcp(runtime_operator, "cops.run.status", {"run_id": run_id}, 912))
        assert running["state"] == "running" and running["attempt"] == 511
        assert store.read_run(run_id)["version"] == 1022

        worker.kill()
        worker.wait(timeout=5)
        assert worker.returncode == -signal.SIGKILL

        recovered = _succeeded(_mcp(runtime_operator, "cops.run.recover", {"run_id": run_id}, 913))
        assert recovered["state"] == "queued"
        assert recovered["attempt"] == 511
        assert recovered["operation_result"] is None
        assert store.read_run(run_id)["version"] == 1023

        _rejected(
            _cli(runtime_operator, "cops.run.resume", {"run_id": run_id}, "boundary-resume-rejected"),
            "state_capacity_exhausted",
        )
        cancelled = _succeeded(_mcp(runtime_operator, "cops.run.cancel", {"run_id": run_id}, 914))
        assert cancelled["state"] == "cancelled"
        assert cancelled["attempt"] == 511
        assert cancelled["operation_result"] is None
        assert store.read_run(run_id)["version"] == 1024
    finally:
        if worker.poll() is None:
            os.kill(worker.pid, signal.SIGCONT)
            worker.kill()
            worker.wait(timeout=5)


def _installed_wheel_operator(runtime_operator: dict, tmp_path: Path) -> tuple[dict, Path]:
    uv = shutil.which("uv")
    assert uv, "the installed-wheel acceptance requires uv"
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    uv_cache = tmp_path / "uv-cache"
    uv_cache.mkdir(mode=0o700)
    uv_env = {**runtime_operator["env"], "UV_CACHE_DIR": str(uv_cache)}
    sourcehouse = tmp_path / "sourcehouse"
    sourcehouse.mkdir()
    source = subprocess.run(
        [uv, "build", "--sdist", "--no-cache", "--out-dir", str(sourcehouse), str(ROOT)],
        text=True,
        capture_output=True,
        cwd=runtime_operator["checkout"],
        env=uv_env,
        timeout=120,
        check=False,
    )
    assert source.returncode == 0, source.stderr
    (sdist,) = sourcehouse.glob("cops-*.tar.gz")
    source_root = tmp_path / "source"
    with tarfile.open(sdist, "r:gz") as archive:
        archive.extractall(source_root, filter="data")
    (build_source,) = source_root.iterdir()
    built = subprocess.run(
        [
            uv,
            "build",
            "--wheel",
            "--no-cache",
            "--python",
            runtime_operator["python"],
            "--out-dir",
            str(wheelhouse),
            str(build_source),
        ],
        text=True,
        capture_output=True,
        cwd=runtime_operator["checkout"],
        env=uv_env,
        timeout=120,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    venv = tmp_path / "installed"
    created = subprocess.run(
        [runtime_operator["python"], "-m", "venv", str(venv)],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert created.returncode == 0, created.stderr
    python = venv / "bin" / "python"
    (wheel,) = wheelhouse.glob("cops-*.whl")
    installed = subprocess.run(
        [
            uv,
            "pip",
            "install",
            "--python",
            str(python),
            "--no-deps",
            "--offline",
            "--no-cache",
            str(wheel),
        ],
        text=True,
        capture_output=True,
        env=uv_env,
        timeout=60,
        check=False,
    )
    assert installed.returncode == 0, installed.stderr

    operator = {
        **runtime_operator,
        "python": str(python),
        "env": {
            key: value for key, value in runtime_operator["env"].items() if key not in {"PYTHONPATH", "PYTHONHOME"}
        },
    }
    package = subprocess.run(
        [str(python), "-c", "import cops; print(cops.__file__)"],
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert package.returncode == 0, package.stderr
    package_root = Path(package.stdout.strip()).parent
    assert package_root.is_relative_to(venv)
    return operator, package_root


def test_installed_wheel_preserves_cli_mcp_lifecycle_restart(runtime_operator: dict, tmp_path: Path) -> None:
    operator, _package_root = _installed_wheel_operator(runtime_operator, tmp_path)

    created_run = _succeeded(
        _cli(
            operator,
            "cops.run.create",
            {"request": _nested_work_request("Installed-wheel restart", "wheel-nested")},
            "wheel-create",
        )
    )
    run_id = created_run["run_id"]
    assert _succeeded(_mcp(operator, "cops.run.status", {"run_id": run_id}, 901)) == created_run
    resumed = _succeeded(_mcp(operator, "cops.run.resume", {"run_id": run_id}, 902))
    assert resumed["state"] == "succeeded" and resumed["attempt"] == 1
    assert _succeeded(_cli(operator, "cops.run.status", {"run_id": run_id}, "wheel-status")) == resumed


def test_installed_copy_dependency_drift_rejects_resume_before_execution(
    runtime_operator: dict, tmp_path: Path
) -> None:
    operator, package_root = _installed_wheel_operator(runtime_operator, tmp_path)
    created = _succeeded(
        _cli(
            operator,
            "cops.run.create",
            {
                "request": _request(
                    "cops.soc.validate",
                    {"case": SOC_CASE},
                    "installed-drift-nested",
                )
            },
            "installed-drift-create",
        )
    )
    state_before_resume = _saved_state_bytes(operator["state"])
    dependency = package_root / "_soc_engine.py"
    original = dependency.read_bytes()
    try:
        dependency.write_bytes(original + b"\n# acceptance-only installed dependency drift\n")
        rejected = _cli(
            operator,
            "cops.run.resume",
            {"run_id": created["run_id"]},
            "installed-drift-resume",
        )
        _rejected(rejected, "run_integrity_error")
        assert _saved_state_bytes(operator["state"]) == state_before_resume
    finally:
        dependency.write_bytes(original)

    assert (
        _succeeded(_cli(operator, "cops.run.status", {"run_id": created["run_id"]}, "installed-drift-status"))
        == created
    )
