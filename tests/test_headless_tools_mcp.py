"""Real-process stdio MCP acceptance for the bounded PR1 headless tools."""

from __future__ import annotations

import copy
import json
import os
import select
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = json.loads((ROOT / "tests/fixtures/artifact_assessment_cases_v1.json").read_text(encoding="utf-8"))
SOC_ROOT = ROOT / "plugins/detection-hunting/soc-investigation-workbench/examples"
SOC_CASE = json.loads((SOC_ROOT / "case.json").read_text(encoding="utf-8"))
SOC_OBSERVATION = json.loads((SOC_ROOT / "signin-result.json").read_text(encoding="utf-8"))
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
PR1_IDS = (*ASSESSMENT_IDS, *SOC_IDS, *WORK_IDS)
RUN_IDS = tuple("cops.run." + action for action in ("create", "status", "resume", "cancel", "recover"))
DELEGATION_IDS = ("cops.delegate.prepare", "cops.delegate.accept")
FEATURE_IDS = ("cops.features.list", "cops.features.info")
ALL_OPERATION_IDS = (*PR1_IDS, *RUN_IDS, *DELEGATION_IDS, *FEATURE_IDS)


@pytest.fixture
def operator(tmp_path: Path) -> dict:
    checkout = tmp_path / "caller-checkout"
    state = tmp_path / "state"
    checkout.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    sentinel = checkout / "caller-owned.txt"
    sentinel.write_text("unchanged\n", encoding="utf-8")
    env = {
        **os.environ,
        "XDG_STATE_HOME": str(state),
        "PYTHONPATH": str(ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return {"checkout": checkout, "state": state, "sentinel": sentinel, "env": env, "python": sys.executable}


def rpc(
    operator: dict,
    method: str,
    params: dict | None = None,
    *,
    identifier: int = 334,
    no_site_packages: bool = False,
) -> dict:
    request = {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params or {}}
    flags = ["-S", "-B"] if no_site_packages else ["-B"]
    process = subprocess.run(
        [operator["python"], *flags, "-m", "cops", "tools", "mcp"],
        input=json.dumps(request, separators=(",", ":")) + "\n",
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0, (process.stdout, process.stderr)
    assert len(process.stdout.splitlines()) == 1, (process.stdout, process.stderr)
    response = json.loads(process.stdout)
    assert response["jsonrpc"] == "2.0" and response["id"] == identifier
    assert "Traceback" not in process.stdout + process.stderr
    assert str(ROOT) not in process.stdout + process.stderr
    return response


def mcp_call(operator: dict, operation_id: str, arguments: dict) -> dict:
    response = rpc(
        operator,
        "tools/call",
        {"name": operation_id.replace(".", "_"), "arguments": arguments},
    )
    assert "error" not in response, response
    result = response["result"]
    envelope = result["structuredContent"]
    assert envelope["schema_version"] == "cops.operation-result/v1"
    assert envelope["operation_id"] == operation_id
    assert json.loads(result["content"][0]["text"]) == envelope
    assert result["isError"] == (envelope["status"] in {"needs_input", "blocked", "failed"})
    return envelope


def cli_call(operator: dict, operation_id: str, arguments: dict) -> dict:
    request = {
        "schema_version": "cops.operation-request/v1",
        "operation_id": operation_id,
        "request_id": "transport-parity",
        "arguments": arguments,
    }
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "invoke", "--request", "-"],
        input=json.dumps(request, separators=(",", ":")),
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert len(process.stdout.splitlines()) == 1, (process.stdout, process.stderr)
    envelope = json.loads(process.stdout)
    assert process.returncode == (0 if envelope["status"] == "succeeded" else 2)
    return envelope


def _valid_arguments(operation_id: str) -> dict:
    if operation_id.startswith("cops.assess."):
        case = next(case for case in FIXTURE["cases"] if operation_id.endswith(case["capability"]))
        return {"artifacts": case["artifacts"], "as_of": FIXTURE["as_of"]}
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


def test_stdio_mcp_discovery_is_inert_without_optional_sdk(operator: dict) -> None:
    before = (
        operator["sentinel"].read_text(encoding="utf-8"),
        list(operator["state"].rglob("*")),
    )
    initialized = rpc(
        operator,
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "cops-acceptance", "version": "1"},
        },
        no_site_packages=True,
    )
    assert initialized["result"]["serverInfo"]["name"] == "cops-operations"
    response = rpc(operator, "tools/list", no_site_packages=True)
    assert "error" not in response, response
    tools = {tool["name"]: tool for tool in response["result"]["tools"]}
    assert {operation_id.replace(".", "_") for operation_id in PR1_IDS} <= tools.keys()
    for operation_id in PR1_IDS:
        tool = tools[operation_id.replace(".", "_")]
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False
    after = (
        operator["sentinel"].read_text(encoding="utf-8"),
        list(operator["state"].rglob("*")),
    )
    assert after == before


def test_stdio_mcp_catalog_matches_exactly_all_28_cli_operations(
    operator: dict,
) -> None:
    before = (
        operator["sentinel"].read_text(encoding="utf-8"),
        list(operator["state"].rglob("*")),
    )
    response = rpc(operator, "tools/list")
    tools = {tool["name"]: tool for tool in response["result"]["tools"]}
    assert tuple(tools) == tuple(operation_id.replace(".", "_") for operation_id in ALL_OPERATION_IDS)
    assert len(tools) == 28

    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "list"],
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    declarations = {item["operation_id"]: item for item in json.loads(process.stdout)["operations"]}
    assert tuple(declarations) == ALL_OPERATION_IDS
    for operation_id in ALL_OPERATION_IDS:
        assert tools[operation_id.replace(".", "_")]["inputSchema"] == declarations[operation_id]["input_schema"]
    after = (
        operator["sentinel"].read_text(encoding="utf-8"),
        list(operator["state"].rglob("*")),
    )
    assert after == before


def test_feature_pagination_accepts_integral_json_decimals_across_transports(operator: dict) -> None:
    arguments = {"offset": 0.0, "limit": 1.0}
    cli = cli_call(operator, "cops.features.list", arguments)
    mcp = mcp_call(operator, "cops.features.list", arguments)
    assert cli["status"] == mcp["status"] == "succeeded"
    assert cli["result"] == mcp["result"]
    assert len(cli["result"]["features"]) == 1
    assert cli["result"]["next_offset"] == 1
    assert isinstance(cli["result"]["next_offset"], int)


def test_stdio_mcp_feature_inventory_matches_cli_without_execution_authority(
    operator: dict,
) -> None:
    arguments = {"plugin_id": "soc-investigation-workbench", "limit": 2}
    cli = cli_call(operator, "cops.features.list", arguments)
    mcp = mcp_call(operator, "cops.features.list", arguments)
    assert cli["status"] == mcp["status"] == "succeeded"
    assert cli["result"] == mcp["result"]
    listing = mcp["result"]
    assert listing["execution_authorized"] is False
    assert listing["package_feature_complete"] is False
    assert len(listing["features"]) == 2

    feature_id = listing["features"][0]["feature_id"]
    detail = mcp_call(operator, "cops.features.info", {"feature_id": feature_id})
    assert detail["status"] == "succeeded"
    assert detail["result"]["feature"]["feature_id"] == feature_id
    assert detail["result"]["execution_authorized"] is False


@pytest.mark.parametrize(
    "operation_id",
    ("cops.assess.application_security", "cops.soc.validate", "cops.work.request"),
)
def test_stdio_mcp_invokes_offline_tools_without_site_packages(operator: dict, operation_id: str) -> None:
    response = rpc(
        operator,
        "tools/call",
        {"name": operation_id.replace(".", "_"), "arguments": _valid_arguments(operation_id)},
        no_site_packages=True,
    )
    assert "error" not in response, response
    envelope = response["result"]["structuredContent"]
    assert envelope["operation_id"] == operation_id
    assert envelope["status"] == "succeeded", envelope
    assert response["result"]["isError"] is False
    assert list(operator["state"].rglob("*")) == []


@pytest.mark.parametrize("operation_id", PR1_IDS, ids=PR1_IDS)
def test_stdio_mcp_invokes_each_exact_pr1_operation(operator: dict, operation_id: str) -> None:
    envelope = mcp_call(operator, operation_id, _valid_arguments(operation_id))
    if operation_id == "cops.work.escalate":
        assert envelope["status"] == "blocked"
        assert envelope["result"]["execution_authorized"] is False
        assert envelope["result"]["proposal"]["authority"] == "none"
    else:
        assert envelope["status"] == "succeeded", envelope
        assert envelope["error"] is None


@pytest.mark.parametrize("operation_id", PR1_IDS, ids=PR1_IDS)
def test_cli_and_stdio_mcp_return_equivalent_operation_envelopes(operator: dict, operation_id: str) -> None:
    arguments = _valid_arguments(operation_id)
    cli_envelope = cli_call(operator, operation_id, arguments)
    mcp_envelope = mcp_call(operator, operation_id, arguments)
    assert cli_envelope["request_id"] == "transport-parity"
    assert mcp_envelope["request_id"] in {None, "transport-parity"}
    assert {key: value for key, value in cli_envelope.items() if key != "request_id"} == {
        key: value for key, value in mcp_envelope.items() if key != "request_id"
    }


def test_stdio_mcp_complete_soc_workflow_preserves_caller_inputs(operator: dict) -> None:
    case = copy.deepcopy(SOC_CASE)
    observation = copy.deepcopy(SOC_OBSERVATION)
    original_case = copy.deepcopy(case)
    original_observation = copy.deepcopy(observation)
    assert mcp_call(operator, "cops.soc.validate", {"case": case})["status"] == "succeeded"
    assert mcp_call(operator, "cops.soc.next", {"case": case})["status"] == "succeeded"
    handoff = mcp_call(operator, "cops.soc.handoff", {"case": case, "step_id": "signin"})
    assert handoff["result"]["canonical_skills"]
    imported = mcp_call(operator, "cops.soc.import", {"case": case, "observation": observation})
    snapshot = imported["result"]["case"]
    revised = mcp_call(operator, "cops.soc.revise", {"case": case, "steps": case["steps"]})
    assert revised["result"]["case"] == case
    report = mcp_call(operator, "cops.soc.report", {"case": snapshot})
    assert report["result"]["completed_steps"] == ["signin"]
    assert case == original_case and observation == original_observation


def test_stdio_mcp_rejects_unknown_and_sanitizes_private_arguments(operator: dict) -> None:
    unknown = rpc(operator, "tools/call", {"name": "cops_unknown_operation", "arguments": {}})
    assert unknown["error"] == {"code": -32602, "message": "Unknown tool or invalid arguments"}

    marker = "private_evidence_marker"
    invalid = rpc(
        operator,
        "tools/call",
        {"name": "cops_work_request", "arguments": {"task": "inspect", "command": marker}},
    )
    rendered = json.dumps(invalid, separators=(",", ":"))
    assert marker not in rendered
    assert len(rendered.encode("utf-8")) <= 4096
    if "result" in invalid:
        envelope = invalid["result"]["structuredContent"]
        assert envelope["status"] in {"needs_input", "blocked", "failed"}
        assert invalid["result"]["isError"] is True
    else:
        assert invalid["error"]["message"] == "Unknown tool or invalid arguments"


@pytest.mark.parametrize(
    "payload",
    [
        '{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}\n',
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"private_evidence_marker"}}\n',
    ],
    ids=("duplicate-key", "private-invalid-frame"),
)
def test_stdio_mcp_errors_are_bounded_protocol_only_json(operator: dict, payload: str) -> None:
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        input=payload,
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0
    assert len(process.stdout.splitlines()) == 1
    response = json.loads(process.stdout)
    assert response["jsonrpc"] == "2.0" and "error" in response
    assert "private_evidence_marker" not in process.stdout + process.stderr
    assert "Traceback" not in process.stdout + process.stderr
    assert len((process.stdout + process.stderr).encode("utf-8")) <= 4096


def test_stdio_mcp_oversized_integer_is_sanitized_and_session_continues(operator: dict) -> None:
    invalid = '{"jsonrpc":"2.0","id":' + "9" * 5000 + ',"method":"ping"}\n'
    valid = '{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}\n'
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        input=invalid + valid,
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )

    assert process.returncode == 0
    responses = [json.loads(line) for line in process.stdout.splitlines()]
    assert responses == [
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
        {"jsonrpc": "2.0", "id": 2, "result": {}},
    ]
    assert process.stderr == ""
    assert "Traceback" not in process.stdout
    assert len(process.stdout.encode("utf-8")) <= 4096


def test_stdio_mcp_preserves_valid_escape_heavy_result_below_operation_limit(operator: dict) -> None:
    case = copy.deepcopy(SOC_CASE)
    case["budget"] = {"max_steps": 10_000, "max_cost": 10_000, "max_no_progress": 10_000}
    escaped_prose = "\\" * 2000
    template = case["steps"][0]
    steps = []
    for index in range(280):
        step = copy.deepcopy(template)
        step["id"] = f"s{index:03d}"
        step["question"] = escaped_prose
        step["basis"] = []
        step["depends_on"] = []
        step["when"] = []
        step["query"]["start"] = f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}Z"
        step["expected"] = {outcome: escaped_prose for outcome in step["expected"]}
        step["value"] = {"information_gain": 1, "urgency": 1, "impact": 1, "cost": 1}
        steps.append(step)
    case["steps"] = steps
    observation = {
        "id": "r0",
        "step_id": "s000",
        "outcome": "empty",
        "coverage": "complete",
        "cost": 1,
        "evidence": [],
    }
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "cops_soc_import",
            "arguments": {"case": case, "observation": observation},
        },
    }
    payload = json.dumps(request, ensure_ascii=True, separators=(",", ":")) + "\n"
    assert len(payload.encode("ascii")) < 8 * 1024 * 1024

    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        input=payload,
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=30,
        check=False,
    )

    assert process.returncode == 0, process.stderr
    assert process.stderr == ""
    assert len(process.stdout.encode("utf-8")) > 17 * 1024 * 1024
    response = json.loads(process.stdout)
    assert "error" not in response, response
    envelope = response["result"]["structuredContent"]
    assert len(json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode("ascii")) < 8 * 1024 * 1024
    assert envelope["status"] == "succeeded"
    assert envelope["result"]["case"]["results"][0]["step_id"] == "s000"


def test_stdio_mcp_clean_eof_exits_without_output_or_state(operator: dict) -> None:
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        input="",
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0
    assert process.stdout == "" and process.stderr == ""
    assert operator["sentinel"].read_text(encoding="utf-8") == "unchanged\n"
    assert list(operator["state"].rglob("*")) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe readiness and termination signal")
def test_stdio_mcp_client_cancellation_leaves_no_state(operator: dict) -> None:
    process = subprocess.Popen(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=operator["checkout"],
        env=operator["env"],
    )
    try:
        assert process.stdin is not None and process.stdout is not None
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        process.stdin.write(json.dumps(request) + "\n")
        process.stdin.flush()
        ready, _, _ = select.select([process.stdout], [], [], 10)
        assert ready, "MCP server did not answer discovery before cancellation"
        response = json.loads(process.stdout.readline())
        assert "tools" in response["result"]
        assert process.poll() is None
        process.terminate()
        stdout, stderr = process.communicate(timeout=10)
        assert stdout == "" and stderr == ""
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)
    assert operator["sentinel"].read_text(encoding="utf-8") == "unchanged\n"
    assert list(operator["state"].rglob("*")) == []
