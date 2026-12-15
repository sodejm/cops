"""Subprocess acceptance for the offline Triad CLI and stdio MCP interface."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cops.orchestration_store import RunStore

SOURCE = Path(__file__).resolve().parents[1]
PLAN = "a" * 64
SCHEMA = "cops.triad-response/v1"


@pytest.fixture
def operator(tmp_path: Path) -> dict:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    env = {
        **os.environ,
        "XDG_STATE_HOME": str(state),
        "PYTHONPATH": str(SOURCE),
    }
    return {"state": state, "checkout": checkout, "env": env}


def cli(
    operator: dict, action: str, request: dict | None = None, *, executable: str | None = None, cwd: Path | None = None
) -> dict:
    if action == "start":
        enable_empty_shared_capacity(operator)
    argv = [executable] if executable else [sys.executable, "-m", "cops"]
    completed = subprocess.run(
        [*argv, "triad", action],
        input=None if request is None else json.dumps(request, separators=(",", ":")),
        text=True,
        capture_output=True,
        cwd=cwd or operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert len(completed.stdout.splitlines()) == 1, (completed.returncode, completed.stdout, completed.stderr)
    envelope = json.loads(completed.stdout)
    assert envelope["schema_version"] == SCHEMA
    assert envelope["ok"] == (completed.returncode == 0), (envelope, completed.stderr)
    return envelope


def mcp(operator: dict, method: str, arguments: dict | None = None) -> dict:
    if method == "cops_start":
        enable_empty_shared_capacity(operator)
    if method == "tools/list":
        params = {}
    else:
        params = {"name": method, "arguments": arguments}
        method = "tools/call"
    completed = subprocess.run(
        [operator.get("python", sys.executable), "-m", "cops", "triad", "mcp"],
        input=json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}) + "\n",
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert len(completed.stdout.splitlines()) == 1, completed.stdout
    response = json.loads(completed.stdout)
    assert response["jsonrpc"] == "2.0" and response["id"] == 7
    assert "error" not in response, response
    result = response["result"]
    if method != "tools/list":
        assert result["structuredContent"]["schema_version"] == SCHEMA
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
        assert result["isError"] == (not result["structuredContent"]["ok"])
        return result["structuredContent"]
    return result


def enable_empty_shared_capacity(operator: dict) -> None:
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


def start_request(request_id: str, *, critical: bool = False, revision_limit: int | None = None) -> dict:
    request = {
        "schema_version": "cops.triad-start-request/v1",
        "request_id": request_id,
        "plan_sha256": PLAN,
        "critical": critical,
    }
    if revision_limit is not None:
        request["revision_limit"] = revision_limit
    return request


def status_request(run_id: str) -> dict:
    return {"schema_version": "cops.triad-status-request/v1", "run_id": run_id}


def evidence(
    state: dict, handoff: str, *, material: bool = False, expansion: bool = False, objections: tuple = ()
) -> str:
    payload = {
        "schema_version": "cops.triad-result/v1",
        "run_id": state["run_id"],
        "plan_sha256": state["plan_sha256"],
        "handoff_id": handoff,
        "predecessor_handoff_id": state["predecessor_handoff_id"],
        "role": state["expected_role"],
        "revision": state["revision"],
        "material_objection": material,
        "authorization_expansion": expansion,
        "objections": list(objections),
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def advance_request(state: dict, handoff: str, **changes) -> dict:
    return {
        "schema_version": "cops.triad-advance-request/v1",
        "run_id": state["run_id"],
        "expected_version": state["version"],
        "evidence_json": evidence(state, handoff, **changes),
    }


def good(envelope: dict) -> dict:
    assert envelope["ok"] is True, envelope
    result = envelope["result"]
    assert result["execution_authorized"] is False
    return result


def rejected(envelope: dict, *, code: str | None = None) -> dict:
    assert envelope["ok"] is False, envelope
    error = envelope["error"]
    assert isinstance(error["message"], str) and 0 < len(error["message"]) <= 200
    assert "Traceback" not in error["message"] and str(SOURCE) not in error["message"]
    if code:
        assert error["code"] == code
    return error


def test_discovery_is_equivalent_and_inert(operator):
    before = list(operator["state"].rglob("*"))
    discovery = cli(operator, "list")
    assert discovery["ok"] is True
    listed = discovery["result"]
    tools = mcp(operator, "tools/list")["tools"]
    assert {tool["name"] for tool in tools} == {"cops_start", "cops_advance", "cops_status"}
    for tool in tools:
        declaration = listed[tool["name"]]
        assert tool["inputSchema"] == declaration["input_schema"]
        assert declaration["owner"] == "host"
        assert declaration["effects"] and declaration["limits"] and declaration["retry"]
        assert declaration["feature_reference"]
    assert list(operator["state"].rglob("*")) == before


def test_normal_cli_review_completes(operator):
    state = good(cli(operator, "start", start_request("normal-review")))
    assert state["version"] == 1 and state["expected_role"] == "primary"
    state = good(cli(operator, "advance", advance_request(state, "primary-0")))
    assert state["status"] == "complete" and state["version"] == 2
    assert good(cli(operator, "status", status_request(state["run_id"]))) == state


def test_escalation_retains_reason_and_authority_boundary(operator):
    capped = good(cli(operator, "start", start_request("at-cap", critical=True, revision_limit=0)))
    capped = good(cli(operator, "advance", advance_request(capped, "primary-0")))
    capped = good(
        mcp(
            operator,
            "cops_advance",
            advance_request(
                capped, "skeptic-0", material=True, objections=({"code": "proof", "summary": "Proof is incomplete."},)
            ),
        )
    )
    capped = good(cli(operator, "advance", advance_request(capped, "auditor-0")))
    assert capped["status"] == "escalated" and capped["escalation_reason"] == "revision_limit"
    assert capped["objection_log"][0]["code"] == "proof"
    assert good(mcp(operator, "cops_status", status_request(capped["run_id"]))) == capped

    expanded = good(mcp(operator, "cops_start", start_request("authority", critical=False)))
    expanded = good(mcp(operator, "cops_advance", advance_request(expanded, "authority-request", expansion=True)))
    assert expanded["status"] == "escalated"
    assert expanded["escalation_reason"] == "authorization_expansion"
    assert expanded["execution_authorized"] is False
    assert good(cli(operator, "status", status_request(expanded["run_id"]))) == expanded


def test_bidirectional_restart_recovery(operator):
    from_cli = good(cli(operator, "start", start_request("cli-to-mcp", critical=True)))
    from_cli = good(cli(operator, "advance", advance_request(from_cli, "primary-cli")))
    recovered = good(mcp(operator, "cops_status", status_request(from_cli["run_id"])))
    assert recovered == from_cli
    assert recovered["expected_role"] == "skeptic"
    assert recovered["predecessor_handoff_id"] == "primary-cli"

    from_mcp = good(mcp(operator, "cops_start", start_request("mcp-to-cli", critical=True)))
    from_mcp = good(mcp(operator, "cops_advance", advance_request(from_mcp, "primary-mcp")))
    recovered = good(cli(operator, "status", status_request(from_mcp["run_id"])))
    assert recovered == from_mcp
    assert recovered["expected_role"] == "skeptic"
    assert recovered["predecessor_handoff_id"] == "primary-mcp"


def test_start_idempotency_and_interrupted_initialization(operator):
    request = start_request("retry-after-disconnected-response", critical=True)
    first = good(cli(operator, "start", request))
    assert good(mcp(operator, "cops_start", request)) == first
    assert good(cli(operator, "start", request)) == first
    changed = {**request, "plan_sha256": "b" * 64}
    rejected(cli(operator, "start", changed), code="conflict")
    assert len(list(operator["state"].rglob("run.sqlite3"))) == 1
    assert good(mcp(operator, "cops_status", status_request(first["run_id"]))) == first


def test_concurrent_advance_has_one_winner(operator):
    state = good(cli(operator, "start", start_request("two-writers")))
    requests = [advance_request(state, "winner-a"), advance_request(state, "winner-b")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(cli, operator, "advance", request) for request in requests]
        replies = [future.result(timeout=30) for future in futures]
    assert sorted(reply["ok"] for reply in replies) == [False, True]
    rejected(next(reply for reply in replies if not reply["ok"]), code="conflict")
    winner = good(next(reply for reply in replies if reply["ok"]))
    assert winner["version"] == state["version"] + 1
    assert winner["predecessor_handoff_id"] in {"winner-a", "winner-b"}
    assert good(mcp(operator, "cops_status", status_request(state["run_id"]))) == winner


def test_lost_response_reconciles_by_status(operator):
    state = good(mcp(operator, "cops_start", start_request("lost-advance")))
    request = advance_request(state, "primary-receipt")
    committed = good(cli(operator, "advance", request))
    rejected(mcp(operator, "cops_advance", request), code="conflict")
    replay = good(cli(operator, "status", status_request(state["run_id"])))
    assert replay == committed
    assert replay["version"] == state["version"] + 1
    assert replay["predecessor_handoff_id"] == "primary-receipt"
    assert replay["handoff_ids"].count("primary-receipt") == 1


def test_invalid_and_forbidden_evidence_fails_closed(operator):
    state = good(cli(operator, "start", start_request("reject-invalid")))
    valid = advance_request(state, "valid")
    parsed = json.loads(valid["evidence_json"])
    variants = []
    for field, value in (
        ("run_id", "0" * 32),
        ("plan_sha256", "b" * 64),
        ("predecessor_handoff_id", "wrong"),
        ("role", "auditor"),
        ("revision", 1),
    ):
        variants.append({**valid, "evidence_json": json.dumps({**parsed, field: value})})
    variants += [
        {**valid, "evidence_json": "{"},
        {**valid, "evidence_json": '{"schema_version":"cops.triad-result/v1","schema_version":"duplicate"}'},
        {**valid, "evidence_json": valid["evidence_json"].replace("false", "NaN", 1)},
        {**valid, "evidence_json": valid["evidence_json"] + " " * 65536},
        {**valid, "command": "echo forbidden"},
        {**valid, "destination": "https://example.invalid"},
        {**valid, "execution_authorized": True},
    ]
    for index, request in enumerate(variants):
        reply = cli(operator, "advance", request) if index % 2 == 0 else mcp(operator, "cops_advance", request)
        rejected(reply)
        assert good(cli(operator, "status", status_request(state["run_id"]))) == state


def test_objection_growth_rejected_before_append(operator):
    state = good(cli(operator, "start", start_request("bounded-history", critical=True, revision_limit=3)))
    objections = tuple({"code": f"o{index}", "summary": "界" * 600} for index in range(32))
    for index in range(12):
        reply = cli(operator, "advance", advance_request(state, f"large-{index}", material=True, objections=objections))
        if not reply["ok"]:
            rejected(reply, code="invalid_request")
            assert good(mcp(operator, "cops_status", status_request(state["run_id"]))) == state
            recovered = good(cli(operator, "advance", advance_request(state, f"small-{index}")))
            assert recovered["version"] == state["version"] + 1
            return
        state = good(reply)
        assert state["status"] == "waiting"
    pytest.fail("repeated bounded objections never reached the response limit")


def test_integrity_and_storage_fail_closed(operator):
    state = good(cli(operator, "start", start_request("integrity")))
    state = good(cli(operator, "advance", advance_request(state, "primary-0")))
    db_path = next(operator["state"].rglob("run.sqlite3"))
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE binding SET snapshot_sha256 = ?", ("b" * 64,))
    rejected(cli(operator, "status", status_request(state["run_id"])), code="integrity_error")
    rejected(mcp(operator, "cops_status", status_request(state["run_id"])), code="integrity_error")

    other_checkout = operator["checkout"].parent / "foreign-checkout"
    other_checkout.mkdir(mode=0o700)
    rejected(cli(operator, "status", status_request(state["run_id"]), cwd=other_checkout))

    db_path.chmod(0o644)
    rejected(cli(operator, "status", status_request(state["run_id"])), code="storage_unavailable")


def test_existing_host_and_copilot_compatibility(operator):
    registered = json.loads((SOURCE / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["cops"]["tools"]
    process = subprocess.run(
        [sys.executable, "-m", "cops", "mcp"],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n",
        text=True,
        capture_output=True,
        cwd=SOURCE,
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    assert [tool["name"] for tool in json.loads(process.stdout)["result"]["tools"]] == registered
    for path in (
        ".github/agents/cops.agent.md",
        ".claude/agents/cops-orchestrator.md",
        ".codex/agents/cops-orchestrator.toml",
        ".cursor/agents/cops-orchestrator.md",
    ):
        assert (SOURCE / path).is_file(), path
    command = subprocess.run(
        [sys.executable, "-m", "cops", "generate", "--check"],
        text=True,
        capture_output=True,
        cwd=SOURCE,
        env=operator["env"],
        timeout=30,
        check=False,
    )
    assert command.returncode == 0, command.stderr


def test_installed_wheel_cross_transport_workflow(operator, tmp_path):
    uv = shutil.which("uv")
    assert uv, "the installed-wheel acceptance requires uv"
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    build = subprocess.run(
        [uv, "build", "--wheel", "--offline", "--out-dir", str(wheelhouse), str(SOURCE)],
        text=True,
        capture_output=True,
        cwd=tmp_path,
        timeout=120,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    venv = tmp_path / "installed"
    create = subprocess.run(
        [sys.executable, "-m", "venv", str(venv)], capture_output=True, text=True, timeout=60, check=False
    )
    assert create.returncode == 0, create.stderr
    python = venv / "bin" / "python"
    wheels = list(wheelhouse.glob("cops-*.whl"))
    assert len(wheels) == 1, wheels
    install = subprocess.run(
        [uv, "pip", "install", "--python", str(python), "--no-deps", "--offline", str(wheels[0])],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert install.returncode == 0, install.stderr
    installed = {
        **operator,
        "python": str(python),
        "env": {key: value for key, value in operator["env"].items() if key != "PYTHONPATH"},
    }
    entry = str(venv / "bin" / "cops")
    cli_started = good(cli(installed, "start", start_request("installed-cli-to-mcp"), executable=entry))
    assert good(mcp(installed, "cops_status", status_request(cli_started["run_id"]))) == cli_started
    mcp_advanced = good(mcp(installed, "cops_advance", advance_request(cli_started, "installed-primary-mcp")))
    assert mcp_advanced["status"] == "complete"
    assert good(cli(installed, "status", status_request(cli_started["run_id"]), executable=entry)) == mcp_advanced

    mcp_started = good(mcp(installed, "cops_start", start_request("installed-mcp-to-cli")))
    assert good(cli(installed, "status", status_request(mcp_started["run_id"]), executable=entry)) == mcp_started
    cli_advanced = good(
        cli(installed, "advance", advance_request(mcp_started, "installed-primary-cli"), executable=entry)
    )
    assert cli_advanced["status"] == "complete"
    assert good(mcp(installed, "cops_status", status_request(mcp_started["run_id"]))) == cli_advanced
