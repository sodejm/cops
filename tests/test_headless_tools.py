"""Public CLI acceptance for the bounded, stateless PR1 headless tools."""

from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ASSESSMENT_FIXTURE = ROOT / "tests/fixtures/artifact_assessment_cases_v1.json"
SOC_ROOT = ROOT / "plugins/detection-hunting/soc-investigation-workbench"
SOC_CASE = SOC_ROOT / "examples/case.json"
SOC_OBSERVATION = SOC_ROOT / "examples/signin-result.json"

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
PR2_IDS = (*RUN_IDS, *DELEGATION_IDS)
FEATURE_IDS = ("cops.features.list", "cops.features.info")
ALL_OPERATION_IDS = (*PR1_IDS, *PR2_IDS, *FEATURE_IDS)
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
FIXTURE = json.loads(ASSESSMENT_FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture
def operator(tmp_path: Path) -> dict:
    checkout = tmp_path / "caller-checkout"
    state = tmp_path / "state"
    checkout.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    sentinel = checkout / "caller-owned.txt"
    sentinel.write_text("caller-owned evidence\n", encoding="utf-8")
    env = {
        **os.environ,
        "XDG_STATE_HOME": str(state),
        "PYTHONPATH": str(ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return {"checkout": checkout, "state": state, "sentinel": sentinel, "env": env, "python": sys.executable}


def _run(
    operator: dict,
    action: str,
    *,
    request: dict | None = None,
    raw: str | None = None,
) -> subprocess.CompletedProcess:
    payload = raw if raw is not None else json.dumps(request, separators=(",", ":")) if request is not None else None
    return subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", action, *(["--request", "-"] if action == "invoke" else [])],
        input=payload,
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )


def _json_line(process: subprocess.CompletedProcess) -> dict:
    assert len(process.stdout.splitlines()) == 1, (process.returncode, process.stdout, process.stderr)
    return json.loads(process.stdout)


def _request(operation_id: str, arguments: dict, request_id: str = "acceptance-01") -> dict:
    return {
        "schema_version": "cops.operation-request/v1",
        "operation_id": operation_id,
        "request_id": request_id,
        "arguments": arguments,
    }


def invoke(operator: dict, operation_id: str, arguments: dict, request_id: str = "acceptance-01") -> dict:
    process = _run(operator, "invoke", request=_request(operation_id, arguments, request_id))
    result = _json_line(process)
    assert set(result) == RESULT_FIELDS
    assert result["schema_version"] == "cops.operation-result/v1"
    assert result["operation_id"] in {operation_id, None}
    assert result["request_id"] in {request_id, None}
    assert process.returncode == (0 if result["status"] not in REJECTED else 2), (result, process.stderr)
    assert isinstance(result["limitations"], list) and result["limitations"]
    return result


def succeeded(result: dict) -> dict:
    assert result["status"] == "succeeded", result
    assert result["error"] is None
    assert isinstance(result["result"], dict)
    return result["result"]


def rejected(result: dict) -> dict:
    assert result["status"] in REJECTED, result
    error = result["error"]
    assert isinstance(error, dict) and set(error) == {"code"}
    assert re.fullmatch(r"[a-z_]{1,96}", error["code"])
    assert len(json.dumps(result, separators=(",", ":"))) <= 4096
    return error


def _caller_snapshot(operator: dict) -> tuple[str, list[Path], list[Path]]:
    return (
        operator["sentinel"].read_text(encoding="utf-8"),
        sorted(path.relative_to(operator["checkout"]) for path in operator["checkout"].rglob("*")),
        sorted(path.relative_to(operator["state"]) for path in operator["state"].rglob("*")),
    )


def test_cli_discovery_is_inert_and_declares_all_pr1_operations(operator: dict) -> None:
    before = _caller_snapshot(operator)
    process = _run(operator, "list")
    assert process.returncode == 0, process.stderr
    catalog = _json_line(process)
    assert catalog["schema_version"] == "cops.operation-catalog/v1"
    declarations = {item["operation_id"]: item for item in catalog["operations"]}
    assert set(PR1_IDS) <= declarations.keys()
    for operation_id in PR1_IDS:
        declaration = declarations[operation_id]
        assert declaration["schema_version"] == "cops.operation/v1"
        assert declaration["input_schema"]["type"] == "object"
        assert declaration["input_schema"]["additionalProperties"] is False
        assert declaration["effects"] == {"network": False, "durable_writes": False, "executes_samples": False}
        assert declaration["authorization"] and declaration["limits"] and declaration["retry"]
    assert _caller_snapshot(operator) == before


@pytest.mark.parametrize("operation_id", PR1_IDS, ids=PR1_IDS)
def test_cli_describe_round_trips_each_exact_pr1_id(operator: dict, operation_id: str) -> None:
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "describe", operation_id],
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    declaration = _json_line(process)
    assert declaration["operation_id"] == operation_id
    assert declaration["input_schema"]["additionalProperties"] is False


def test_cli_discovery_is_inert_and_declares_all_pr2_operations(operator: dict) -> None:
    before = _caller_snapshot(operator)
    process = _run(operator, "list")
    assert process.returncode == 0, process.stderr
    catalog = _json_line(process)
    declarations = {item["operation_id"]: item for item in catalog["operations"]}
    assert set(PR2_IDS) <= declarations.keys()
    for operation_id in PR2_IDS:
        declaration = declarations[operation_id]
        assert declaration["schema_version"] == "cops.operation/v1"
        assert declaration["input_schema"]["type"] == "object"
        assert declaration["input_schema"]["additionalProperties"] is False
        assert declaration["effects"] == {"network": False, "durable_writes": True, "executes_samples": False}
        assert declaration["authorization"] and declaration["limits"] and declaration["retry"]
    assert _caller_snapshot(operator) == before


def test_cli_catalog_declares_exactly_all_28_operations(operator: dict) -> None:
    before = _caller_snapshot(operator)
    process = _run(operator, "list")
    assert process.returncode == 0, process.stderr
    catalog = _json_line(process)
    declarations = {item["operation_id"]: item for item in catalog["operations"]}
    assert tuple(declarations) == ALL_OPERATION_IDS
    assert len(declarations) == 28
    for operation_id in FEATURE_IDS:
        declaration = declarations[operation_id]
        assert declaration["effects"] == {
            "network": False,
            "durable_writes": False,
            "executes_samples": False,
        }
        assert declaration["input_schema"]["additionalProperties"] is False
        assert declaration["authorization"]
        assert declaration["limits"]
        assert declaration["retry"]
    assert _caller_snapshot(operator) == before


def test_real_stdio_mcp_discovery_matches_the_exact_pr2_cli_catalog(operator: dict) -> None:
    before = _caller_snapshot(operator)
    cli = _json_line(_run(operator, "list"))
    request = {"jsonrpc": "2.0", "id": 901, "method": "tools/list", "params": {}}
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "mcp"],
        input=json.dumps(request, separators=(",", ":")) + "\n",
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    response = _json_line(process)
    assert response["jsonrpc"] == "2.0" and response["id"] == 901
    mcp = {tool["name"]: tool for tool in response["result"]["tools"]}
    declarations = {item["operation_id"]: item for item in cli["operations"]}
    assert {operation_id.replace(".", "_") for operation_id in PR2_IDS} <= mcp.keys()
    for operation_id in PR2_IDS:
        assert mcp[operation_id.replace(".", "_")]["inputSchema"] == declarations[operation_id]["input_schema"]
    assert _caller_snapshot(operator) == before


@pytest.mark.parametrize("operation_id", PR2_IDS, ids=PR2_IDS)
def test_cli_describe_round_trips_each_exact_pr2_id(operator: dict, operation_id: str) -> None:
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "describe", operation_id],
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    declaration = _json_line(process)
    assert declaration["operation_id"] == operation_id
    assert declaration["input_schema"]["additionalProperties"] is False


@pytest.mark.parametrize("operation_id", FEATURE_IDS, ids=FEATURE_IDS)
def test_cli_describe_round_trips_each_exact_inventory_id(
    operator: dict, operation_id: str
) -> None:
    process = subprocess.run(
        [
            operator["python"],
            "-B",
            "-m",
            "cops",
            "tools",
            "describe",
            operation_id,
        ],
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=20,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    declaration = _json_line(process)
    assert declaration["operation_id"] == operation_id
    assert declaration["input_schema"]["additionalProperties"] is False


def test_cli_validate_checks_the_public_catalog(operator: dict) -> None:
    process = _run(operator, "validate")
    assert process.returncode == 0, process.stderr
    result = _json_line(process)
    assert result["status"] == "valid"
    assert result["operations"] == len(ALL_OPERATION_IDS)


def test_cli_feature_inventory_is_inert_bounded_and_truthful(operator: dict) -> None:
    before = _caller_snapshot(operator)
    listing = succeeded(
        invoke(
            operator,
            "cops.features.list",
            {"plugin_id": "security-logging-advisor", "limit": 1},
            "inventory-list",
        )
    )
    assert listing["execution_authorized"] is False
    assert listing["package_feature_complete"] is False
    assert len(listing["features"]) == 1
    feature = listing["features"][0]
    assert feature["plugin_id"] == "security-logging-advisor"
    assert feature["headless_status"] in {
        "implemented",
        "externally_delegated",
        "blocked_by_prerequisite",
        "unsupported",
    }
    detail = succeeded(
        invoke(
            operator,
            "cops.features.info",
            {"feature_id": feature["feature_id"]},
            "inventory-info",
        )
    )
    assert detail == {
        "feature": feature,
        "execution_authorized": False,
        "package_feature_complete": False,
    }
    assert _caller_snapshot(operator) == before


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[case["id"] for case in FIXTURE["cases"]])
def test_cli_assessment_fixture_oracles(operator: dict, case: dict) -> None:
    original = copy.deepcopy(case["artifacts"])
    result = succeeded(
        invoke(
            operator,
            "cops.assess." + case["capability"],
            {"artifacts": case["artifacts"], "as_of": FIXTURE["as_of"]},
            "assessment-" + case["id"],
        )
    )
    assert result["schema_version"] == "cops.artifact-assessment/v1"
    assert result["assessment_mode"] == "offline"
    assert sorted(result["finding_codes"].values()) == sorted(case["expected_codes"])
    assert case["artifacts"] == original


def test_cli_soc_complete_workflow_is_pure(operator: dict) -> None:
    original_case_text = SOC_CASE.read_text(encoding="utf-8")
    original_observation_text = SOC_OBSERVATION.read_text(encoding="utf-8")
    case = json.loads(SOC_CASE.read_text(encoding="utf-8"))
    observation = json.loads(SOC_OBSERVATION.read_text(encoding="utf-8"))
    original_case = copy.deepcopy(case)
    original_observation = copy.deepcopy(observation)
    before = _caller_snapshot(operator)

    validated = succeeded(invoke(operator, "cops.soc.validate", {"case": case}, "soc-validate"))
    assert validated["status"] == "valid"
    assert succeeded(invoke(operator, "cops.soc.next", {"case": case}, "soc-next"))
    handoff = succeeded(invoke(operator, "cops.soc.handoff", {"case": case, "step_id": "signin"}, "soc-handoff"))
    assert handoff["step_id"] == "signin" and handoff["canonical_skills"]
    imported = succeeded(invoke(operator, "cops.soc.import", {"case": case, "observation": observation}, "soc-import"))
    snapshot = imported["case"]
    assert snapshot["results"][0]["step_id"] == "signin"
    revised = succeeded(invoke(operator, "cops.soc.revise", {"case": case, "steps": case["steps"]}, "soc-revise"))
    assert revised["case"] == case
    report = succeeded(invoke(operator, "cops.soc.report", {"case": snapshot}, "soc-report"))
    assert report["completed_steps"] == ["signin"]

    assert case == original_case and observation == original_observation
    assert SOC_CASE.read_text(encoding="utf-8") == original_case_text
    assert SOC_OBSERVATION.read_text(encoding="utf-8") == original_observation_text
    assert _caller_snapshot(operator) == before


def test_cli_task_only_exploration_optional_evidence_and_human_review(operator: dict) -> None:
    before = _caller_snapshot(operator)
    task_only = succeeded(invoke(operator, "cops.work.request", {"task": "Inspect this supplied sample"}, "work-task"))
    assert task_only["execution_authorized"] is False
    assert task_only["request"]["task"] == "Inspect this supplied sample"

    explored = succeeded(
        invoke(
            operator,
            "cops.work.request",
            {
                "task": "Review supplied evidence without executing it",
                "context": "Offline triage only",
                "artifacts": ["evidence:case-17"],
                "notes": ["Caller classifies the evidence as synthetic"],
            },
            "work-evidence",
        )
    )
    noted = succeeded(
        invoke(
            operator,
            "cops.work.note",
            {"request": explored["request"], "note": "Potentially benign; request another parser."},
            "work-note",
        )
    )
    escalation = invoke(
        operator,
        "cops.work.escalate",
        {"request": noted["request"], "action": "Execute the sample in an isolated lab"},
        "work-escalate",
    )
    assert escalation["status"] == "blocked"
    assert escalation["error"] is None
    assert escalation["result"]["execution_authorized"] is False
    assert escalation["result"]["proposal"]["authority"] == "none"
    assert escalation["result"]["proposal"]["requires"] == ["human review"]
    assert "human" in escalation["next_action"].lower()
    assert _caller_snapshot(operator) == before


def test_cli_work_note_stops_at_32_without_emitting_33rd_note(operator: dict) -> None:
    original_notes = [f"Observation {index:02d}" for index in range(31)]
    request = {
        "schema_version": "cops.work-request/v1",
        "task": "Inspect supplied evidence",
        "notes": original_notes,
    }

    boundary = succeeded(
        invoke(
            operator,
            "cops.work.note",
            {"request": request, "note": "Observation 31"},
            "work-note-32",
        )
    )
    assert boundary["request"]["notes"] == [*original_notes, "Observation 31"]
    assert request["notes"] == original_notes

    overflow = invoke(
        operator,
        "cops.work.note",
        {"request": boundary["request"], "note": "Observation 32"},
        "work-note-33",
    )
    assert rejected(overflow) == {"code": "invalid_arguments"}
    assert overflow["result"] is None
    assert boundary["request"]["notes"] == [*original_notes, "Observation 31"]


def test_cli_rejects_unknown_authority_host_paths_and_destinations(operator: dict) -> None:
    rejected(invoke(operator, "cops.unknown.operation", {}, "unknown"))
    rejected(invoke(operator, "cops.work.request", {"task": "inspect", "approved": True}, "authority"))
    rejected(invoke(operator, "cops.work.request", {}, "missing-task"))
    rejected(invoke(operator, "cops.soc.validate", {"case": "/etc/passwd"}, "host-path"))
    destination = operator["checkout"] / "result.json"
    rejected(invoke(operator, "cops.soc.report", {"case": {}, "output": str(destination)}, "destination"))
    assert not destination.exists()


def test_cli_malformed_input_is_bounded_sanitized_protocol_json(operator: dict) -> None:
    marker = "private_evidence_marker"
    process = _run(operator, "invoke", raw='{"task":"' + marker + '",')
    assert process.returncode == 2
    result = _json_line(process)
    rejected(result)
    combined = process.stdout + process.stderr
    assert marker not in combined
    assert "Traceback" not in combined
    assert str(ROOT) not in combined
    assert len(combined.encode("utf-8")) <= 4096


def test_cli_oversized_integer_is_sanitized_invalid_json(operator: dict) -> None:
    payload = (
        '{"schema_version":"cops.operation-request/v1","operation_id":"cops.work.request",'
        '"request_id":"oversized-integer","arguments":{"task":"inspect","sequence":' + "9" * 5000 + "}}"
    )
    process = _run(operator, "invoke", raw=payload)

    assert process.returncode == 2
    result = _json_line(process)
    assert rejected(result) == {"code": "invalid_json"}
    assert result["operation_id"] is None and result["request_id"] is None
    assert process.stderr == ""
    assert "Traceback" not in process.stdout
    assert str(ROOT) not in process.stdout
    assert len(process.stdout.encode("utf-8")) <= 4096
