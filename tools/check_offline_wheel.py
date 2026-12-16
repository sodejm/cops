#!/usr/bin/env python3
"""Verify the installed COPS CLI, run store, and offline Phase 1 skill demos.

This is intentionally a local acceptance check.  It installs a freshly built
wheel into a temporary virtual environment, exercises the real console script,
then has that installed CLI copy the fixed pack into Codex and OpenCode layout
roots.  Every copied launcher receives only ``--help`` and its bundled
``demo`` command.  The helper never invokes a host service, a provider, a
retired execution command (other than its rejection check), or a network API.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_OUTPUT = 1_000_000
COMMAND_TIMEOUT_SECONDS = 60
EXPECTED_HEADLESS_OPERATION_IDS = {
    *(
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
    ),
    *(
        "cops.soc." + action
        for action in (
            "validate",
            "next",
            "handoff",
            "import",
            "revise",
            "report",
        )
    ),
    *("cops.work." + action for action in ("request", "note", "escalate")),
    *("cops.run." + action for action in ("create", "status", "resume", "cancel", "recover")),
    "cops.delegate.prepare",
    "cops.delegate.accept",
    "cops.features.list",
    "cops.features.info",
}


class AcceptanceError(RuntimeError):
    """The packaged CLI or copied offline pack did not meet its contract."""


def _bounded_text(value: str) -> str:
    return value[-MAX_OUTPUT:]


def _run(
    command: list[str], *, cwd: Path, state_home: Path | None = None, input_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Run an explicitly owned local command with bounded diagnostic output."""

    environment = {
        key: value for key, value in os.environ.items() if key not in {"PYTHONHOME", "PYTHONPATH", "PYTHONSAFEPATH"}
    } | {"PYTHONUTF8": "1"}
    if state_home is not None:
        if not state_home.is_absolute():
            raise AcceptanceError("acceptance state directory must be absolute")
        environment["XDG_STATE_HOME"] = str(state_home)
    result = subprocess.run(
        command,
        cwd=cwd,
        input=input_text,
        # SystemRoot is necessary for child-process startup on Windows.  Do
        # not let a contributor's checkout imports leak into this wheel test.
        env=environment,
        capture_output=True,
        encoding="utf-8",
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
    )
    if len(result.stdout) > MAX_OUTPUT or len(result.stderr) > MAX_OUTPUT:
        raise AcceptanceError(f"command produced excessive output: {' '.join(command[:3])}")
    return result


def _require_success(
    command: list[str], *, cwd: Path, state_home: Path | None = None, input_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    result = _run(command, cwd=cwd, state_home=state_home, input_text=input_text)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise AcceptanceError(f"command failed ({result.returncode}): {' '.join(command)}\n{_bounded_text(detail)}")
    return result


def _wheel_from(directory: Path) -> Path:
    wheels = sorted(directory.glob("cops-*.whl"), key=lambda path: path.stat().st_mtime_ns, reverse=True)
    if not wheels:
        raise AcceptanceError(f"no COPS wheel found in {directory}")
    return wheels[0]


def _venv_executable(venv: Path, name: str) -> Path:
    directory = venv / ("Scripts" if os.name == "nt" else "bin")
    suffix = ".exe" if os.name == "nt" else ""
    path = directory / f"{name}{suffix}"
    if not path.is_file():
        raise AcceptanceError(f"venv executable is missing: {path}")
    return path


def _assert_diagnostic(cops: Path, cwd: Path) -> None:
    result = _require_success(
        [str(cops), "diagnostics", "--package", "sentinel-hunt-workbench", "--json"],
        cwd=cwd,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("offline diagnostics did not return JSON") from error
    if not isinstance(report, dict) or not {"system", "tools", "summary"}.issubset(report):
        raise AcceptanceError("offline diagnostics JSON lacks system/tool/summary fields")
    packages = report.get("packages")
    if not isinstance(packages, list) or len(packages) != 1 or packages[0].get("status") != "ready":
        raise AcceptanceError("offline diagnostic did not report the bundled Sentinel package ready")


def assert_checkout_command_diagnostics(cops: Path, cwd: Path) -> None:
    package = "soc-investigation-workbench"
    for args in (
        ("list",),
        ("info", package),
        ("doctor",),
        ("doctor", "--contributor"),
        ("validate", package),
        ("demo", package),
        ("check", package),
        ("generate", "--check"),
    ):
        command = args[0]
        result = _run([str(cops), *args], cwd=cwd)
        expected_status = 1 if command == "doctor" else 2
        if (
            result.returncode != expected_status
            or f"'cops {command}' requires a COPS source checkout" not in result.stderr
            or "'cops diagnostics'" not in result.stderr
        ):
            raise AcceptanceError(f"installed checkout command did not explain its requirements: {command}")

    result = _require_success([str(cops), "list", "--skills", "--json"], cwd=cwd)
    try:
        inventory = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed skill inventory did not return JSON") from error
    if not isinstance(inventory, dict) or inventory.get("status") != "ready" or not inventory.get("skills"):
        raise AcceptanceError("installed skill inventory did not report runnable skills")


def assert_specialist_route(cops: Path, cwd: Path) -> None:
    result = _require_success(
        [str(cops), "route", "Analyze this suspicious PowerShell script", "--json"],
        cwd=cwd,
    )
    try:
        decision = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed specialist route did not return JSON") from error
    primary = decision.get("primary_profile") if isinstance(decision, dict) else None
    if (
        not isinstance(primary, dict)
        or decision.get("status") != "routed"
        or primary.get("id") != "cops-malware-analyst"
        or "python3 -m cops assess malware_static" not in primary.get("tools", [])
    ):
        raise AcceptanceError("installed route did not select the malware analyst and its offline assessment")


def _assert_retired_rejection(cops: Path, cwd: Path) -> None:
    result = _run([str(cops), "lab"], cwd=cwd)
    if result.returncode != 2 or "has been retired" not in result.stderr:
        raise AcceptanceError("retired execution command did not reject safely")


def _assert_detection_quality_review(cops: Path, cwd: Path, state: Path) -> None:
    """Run and resume the retained fixed review using only installed assets."""

    state.mkdir(mode=0o700)
    completed = _require_success(
        [str(cops), "run", "detection-quality-review", "--json"],
        cwd=cwd,
        state_home=state,
    )
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed detection-quality review did not return JSON") from error
    run_id = report.get("run_id") if isinstance(report, dict) else None
    if (
        not isinstance(run_id, str)
        or len(run_id) != 32
        or report.get("status") != "verified"
        or report.get("totals", {}).get("total_cases") != 18
        or report.get("evidence_scope") != "bundled synthetic fixtures, offline reference evaluator"
    ):
        raise AcceptanceError("installed detection-quality review did not verify its two fixed fixture suites")
    resumed = _require_success([str(cops), "resume", run_id, "--json"], cwd=cwd, state_home=state)
    try:
        replay = json.loads(resumed.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed detection-quality resume did not return JSON") from error
    if (
        not isinstance(replay, dict)
        or replay.get("run_id") != run_id
        or [suite.get("disposition") for suite in replay.get("suites", [])] != ["reused", "reused"]
        or json.dumps(str(state))[1:-1] in json.dumps(replay)
    ):
        raise AcceptanceError("installed detection-quality review did not safely resume saved fixture receipts")


def _initialize_empty_capacity(command: list[str], cwd: Path, state_home: Path) -> None:
    """Attest and initialize the private, empty acceptance state through the installed CLI."""

    state_home.mkdir(mode=0o700)
    inventory_file = state_home / "empty-capacity-inventory.json"
    descriptor = os.open(
        inventory_file,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        if os.write(descriptor, b"[]") != 2:
            raise AcceptanceError("could not write the empty capacity inventory")
    finally:
        os.close(descriptor)

    arguments = [*command, "state", "migrate-capacity", "--inventory-file", str(inventory_file)]
    preview = _require_success(arguments, cwd=cwd, state_home=state_home)
    try:
        preview_envelope = json.loads(preview.stdout)
        result = preview_envelope["result"]
        digest = result["inventory_digest"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise AcceptanceError("installed capacity preview returned invalid JSON") from error
    if (
        preview_envelope.get("ok") is not True
        or result.get("state") != "absent"
        or result.get("inventory") != []
        or result.get("missing_inventory")
        or not isinstance(digest, str)
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        raise AcceptanceError("acceptance state is not an empty, unmigrated capacity pool")

    applied = _require_success(
        [*arguments, "--apply", digest, "--confirm-quiesced", "--inventory-complete"],
        cwd=cwd,
        state_home=state_home,
    )
    try:
        receipt = json.loads(applied.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed capacity migration returned invalid JSON") from error
    if (
        not isinstance(receipt, dict)
        or receipt.get("ok") is not True
        or not isinstance(receipt.get("result"), dict)
        or receipt["result"].get("state") != "ready"
        or receipt["result"].get("inventory_digest") != digest
        or receipt["result"].get("applied") is not True
    ):
        raise AcceptanceError("installed capacity migration did not initialize the empty pool")


def _assert_headless_triad(command: list[str], cwd: Path, state_home: Path) -> None:
    """Resume installed Triad reviews across both transports and fresh processes."""

    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        return
    _initialize_empty_capacity(command, cwd, state_home)

    def cli(action: str, request: dict[str, object]) -> dict[str, object]:
        completed = _require_success(
            [*command, "triad", action],
            cwd=cwd,
            state_home=state_home,
            input_text=json.dumps(request, separators=(",", ":")),
        )
        try:
            envelope = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise AcceptanceError(f"installed Triad CLI {action} returned invalid JSON") from error
        if not isinstance(envelope, dict) or envelope.get("ok") is not True:
            raise AcceptanceError(f"installed Triad CLI {action} failed")
        state = envelope.get("result")
        if not isinstance(state, dict) or state.get("execution_authorized") is not False:
            raise AcceptanceError(f"installed Triad CLI {action} returned unsafe state")
        return state

    def mcp(name: str, request: dict[str, object]) -> dict[str, object]:
        message = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": request},
        }
        completed = _require_success(
            [*command, "triad", "mcp"],
            cwd=cwd,
            state_home=state_home,
            input_text=json.dumps(message, separators=(",", ":")) + "\n",
        )
        try:
            response = json.loads(completed.stdout)
            envelope = response["result"]["structuredContent"]
        except (json.JSONDecodeError, KeyError, TypeError) as error:
            raise AcceptanceError(f"installed Triad MCP {name} returned invalid JSON-RPC") from error
        if not isinstance(envelope, dict) or envelope.get("ok") is not True:
            raise AcceptanceError(f"installed Triad MCP {name} failed")
        state = envelope.get("result")
        if not isinstance(state, dict) or state.get("execution_authorized") is not False:
            raise AcceptanceError(f"installed Triad MCP {name} returned unsafe state")
        return state

    def start(request_id: str) -> dict[str, object]:
        return {
            "schema_version": "cops.triad-start-request/v1",
            "request_id": request_id,
            "plan_sha256": "a" * 64,
            "critical": False,
        }

    def status(state: dict[str, object]) -> dict[str, object]:
        return {"schema_version": "cops.triad-status-request/v1", "run_id": state["run_id"]}

    def advance(state: dict[str, object], handoff_id: str) -> dict[str, object]:
        evidence = {
            "schema_version": "cops.triad-result/v1",
            "run_id": state["run_id"],
            "plan_sha256": state["plan_sha256"],
            "handoff_id": handoff_id,
            "predecessor_handoff_id": state["predecessor_handoff_id"],
            "role": state["expected_role"],
            "revision": state["revision"],
            "material_objection": False,
            "authorization_expansion": False,
            "objections": [],
        }
        return {
            "schema_version": "cops.triad-advance-request/v1",
            "run_id": state["run_id"],
            "expected_version": state["version"],
            "evidence_json": json.dumps(evidence, separators=(",", ":")),
        }

    first = cli("start", start("wheel-cli-to-mcp"))
    if mcp("cops_status", status(first)) != first:
        raise AcceptanceError("installed MCP did not recover the CLI-started review")
    first = mcp("cops_advance", advance(first, "wheel-cli-primary"))
    if first.get("status") != "complete" or cli("status", status(first)) != first:
        raise AcceptanceError("installed CLI did not recover the MCP-advanced review")

    second = mcp("cops_start", start("wheel-mcp-to-cli"))
    if cli("status", status(second)) != second:
        raise AcceptanceError("installed CLI did not recover the MCP-started review")
    second = cli("advance", advance(second, "wheel-mcp-primary"))
    if second.get("status") != "complete" or mcp("cops_status", status(second)) != second:
        raise AcceptanceError("installed MCP did not recover the CLI-advanced review")


def _assert_headless_operations(command: list[str], cwd: Path, state_home: Path) -> None:
    """Verify the fixed Detection Quality lifecycle across installed transports."""

    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        return
    _initialize_empty_capacity(command, cwd, state_home)

    def verified(response: object, context: str) -> dict[str, object]:
        if not isinstance(response, dict) or response.get("ok") is not True:
            raise AcceptanceError(f"installed operations {context} did not succeed")
        state = response.get("result")
        if (
            not isinstance(state, dict)
            or state.get("schema_version") != "cops.operation-state/v1"
            or state.get("execution_authorized") is not False
        ):
            raise AcceptanceError(f"installed operations {context} returned unsafe state")
        return state

    def cli(action: str, request: dict[str, object]) -> dict[str, object]:
        completed = _require_success(
            [*command, "operations", action],
            cwd=cwd,
            state_home=state_home,
            input_text=json.dumps(request, separators=(",", ":")),
        )
        try:
            response = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise AcceptanceError(f"installed operations CLI {action} returned invalid JSON") from error
        return verified(response, f"CLI {action}")

    def mcp(action: str, request: dict[str, object]) -> dict[str, object]:
        message = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": f"cops_{action}", "arguments": request},
        }
        completed = _require_success(
            [*command, "operations", "mcp"],
            cwd=cwd,
            state_home=state_home,
            input_text=json.dumps(message, separators=(",", ":")) + "\n",
        )
        try:
            response = json.loads(completed.stdout)["result"]["structuredContent"]
        except (json.JSONDecodeError, KeyError, TypeError) as error:
            raise AcceptanceError(f"installed operations MCP {action} returned invalid JSON-RPC") from error
        return verified(response, f"MCP {action}")

    def start(request_id: str) -> dict[str, object]:
        return {
            "schema_version": "cops.operations-start-request/v1",
            "operation": "detection-quality-review",
            "request_id": request_id,
            "request_text": "Run both Detection Quality fixture sets and report the gaps.",
        }

    def request(action: str, state: dict[str, object]) -> dict[str, object]:
        value: dict[str, object] = {
            "schema_version": f"cops.operations-{action}-request/v1",
            "run_id": state["run_id"],
        }
        if action != "status":
            value["expected_version"] = state["version"]
        return value

    oracle = {
        "total_cases": 18,
        "evaluated_cases": 15,
        "schema_error_cases": 3,
        "false_positives": 0,
        "false_negatives": 0,
    }

    def bound_receipts(state: dict[str, object], count: int) -> None:
        receipts = state.get("receipts")
        if not isinstance(receipts, list) or len(receipts) != count:
            raise AcceptanceError("installed operations returned an incomplete specialist receipt set")
        ids: set[str] = set()
        for receipt in receipts:
            if not isinstance(receipt, dict):
                raise AcceptanceError("installed operations returned an invalid specialist receipt")
            assignment_id, report_sha256 = receipt.get("assignment_id"), receipt.get("report_sha256")
            if (
                not isinstance(assignment_id, str)
                or len(assignment_id) != 64
                or not isinstance(report_sha256, str)
                or len(report_sha256) != 64
                or assignment_id in ids
            ):
                raise AcceptanceError("installed operations returned unbound specialist evidence")
            ids.add(assignment_id)

    first = cli("start", start("wheel-operations-cli-to-mcp"))
    if mcp("status", request("status", first)) != first:
        raise AcceptanceError("installed operations MCP did not recover CLI admission")
    first = mcp("advance", request("advance", first))
    bound_receipts(first, 1)
    first = cli("resume", request("resume", first))
    bound_receipts(first, 2)
    if first.get("status") != "completed" or first.get("totals") != oracle:
        raise AcceptanceError("installed operations CLI did not complete the fixed fixture oracle")
    if mcp("status", request("status", first)) != first:
        raise AcceptanceError("installed operations MCP did not replay CLI terminal state")

    second = mcp("start", start("wheel-operations-mcp-to-cli"))
    if cli("status", request("status", second)) != second:
        raise AcceptanceError("installed operations CLI did not recover MCP admission")
    second = cli("resume", request("resume", second))
    bound_receipts(second, 2)
    if second.get("status") != "completed" or second.get("totals") != oracle:
        raise AcceptanceError("installed operations CLI did not complete MCP admission")
    if mcp("status", request("status", second)) != second:
        raise AcceptanceError("installed operations MCP did not replay CLI terminal state")


def _assert_headless_tools(command: list[str], cwd: Path, state_home: Path) -> None:
    """Exercise installed stateless assessment and SOC tools over both transports."""

    source = Path(__file__).resolve().parents[1]
    fixture = json.loads((source / "tests/fixtures/artifact_assessment_cases_v1.json").read_text(encoding="utf-8"))
    case = json.loads(
        (source / "plugins/detection-hunting/soc-investigation-workbench/examples/case.json").read_text(
            encoding="utf-8"
        )
    )
    observation = json.loads(
        (source / "plugins/detection-hunting/soc-investigation-workbench/examples/signin-result.json").read_text(
            encoding="utf-8"
        )
    )

    def envelope(value: object, context: str) -> dict[str, object]:
        if (
            not isinstance(value, dict)
            or value.get("schema_version") != "cops.operation-result/v1"
            or value.get("status") != "succeeded"
            or value.get("error") is not None
            or not isinstance(value.get("result"), dict)
        ):
            raise AcceptanceError(f"installed tools {context} returned an invalid operation result")
        return value

    def cli(operation_id: str, arguments: dict[str, object]) -> dict[str, object]:
        request = {
            "schema_version": "cops.operation-request/v1",
            "operation_id": operation_id,
            "request_id": "installed-wheel-acceptance",
            "arguments": arguments,
        }
        completed = _require_success(
            [*command, "tools", "invoke", "--request", "-"],
            cwd=cwd,
            state_home=state_home,
            input_text=json.dumps(request, separators=(",", ":")),
        )
        try:
            if len(completed.stdout.splitlines()) != 1:
                raise ValueError("unexpected stdout lines")
            response = json.loads(completed.stdout)
        except (json.JSONDecodeError, ValueError) as error:
            raise AcceptanceError(f"installed tools CLI {operation_id} returned invalid JSON") from error
        return envelope(response, f"CLI {operation_id}")

    def mcp(operation_id: str, arguments: dict[str, object]) -> dict[str, object]:
        message = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": operation_id.replace(".", "_"), "arguments": arguments},
        }
        completed = _require_success(
            [*command, "tools", "mcp"],
            cwd=cwd,
            state_home=state_home,
            input_text=json.dumps(message, separators=(",", ":")) + "\n",
        )
        try:
            if len(completed.stdout.splitlines()) != 1:
                raise ValueError("unexpected stdout lines")
            response = json.loads(completed.stdout)
            result = response["result"]
            value = result["structuredContent"]
            if result["isError"] is not False or json.loads(result["content"][0]["text"]) != value:
                raise ValueError("inconsistent MCP content")
        except (json.JSONDecodeError, KeyError, TypeError, ValueError, IndexError) as error:
            raise AcceptanceError(f"installed tools MCP {operation_id} returned invalid JSON-RPC") from error
        return envelope(value, f"MCP {operation_id}")

    listed = _require_success([*command, "tools", "list"], cwd=cwd, state_home=state_home)
    validated = _require_success([*command, "tools", "validate"], cwd=cwd, state_home=state_home)
    try:
        catalog = json.loads(listed.stdout)
        validation = json.loads(validated.stdout)
        declarations = catalog["operations"]
        operation_ids = {item["operation_id"] for item in declarations}
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise AcceptanceError("installed tools catalog is invalid") from error
    if catalog.get("schema_version") != "cops.operation-catalog/v1" or validation.get("status") != "valid":
        raise AcceptanceError("installed tools catalog did not validate")
    if len(declarations) != 28 or operation_ids != EXPECTED_HEADLESS_OPERATION_IDS:
        raise AcceptanceError("installed tools catalog does not declare exactly the 28 supported operations")
    listed_mcp = _require_success(
        [*command, "tools", "mcp"],
        cwd=cwd,
        state_home=state_home,
        input_text=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n",
    )
    try:
        mcp_names = {item["name"] for item in json.loads(listed_mcp.stdout)["result"]["tools"]}
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise AcceptanceError("installed MCP discovery is invalid") from error
    if mcp_names != {operation_id.replace(".", "_") for operation_id in operation_ids}:
        raise AcceptanceError("installed CLI and MCP operation inventories differ")

    soc_id = "cops.soc.validate"
    if soc_id not in operation_ids:
        raise AcceptanceError("installed tools catalog omitted assessment or SOC validation")
    cases = fixture.get("cases")
    if not isinstance(cases, list) or len(cases) != 40:
        raise AcceptanceError("installed assessment fixture does not contain all 40 cases")
    for assessment_case in cases:
        assessment_id = "cops.assess." + assessment_case["capability"]
        if assessment_id not in operation_ids:
            raise AcceptanceError(f"installed tools catalog omitted {assessment_id}")
        arguments = {"artifacts": assessment_case["artifacts"], "as_of": fixture["as_of"]}
        cli_result = cli(assessment_id, arguments)
        mcp_result = mcp(assessment_id, arguments)
        if {key: value for key, value in cli_result.items() if key != "request_id"} != {
            key: value for key, value in mcp_result.items() if key != "request_id"
        }:
            raise AcceptanceError(f"installed tools CLI/MCP mismatch for {assessment_id}")
        result = cli_result["result"]
        if (
            result.get("schema_version") != "cops.artifact-assessment/v1"
            or result.get("assessment_mode") != "offline"
            or sorted(result.get("finding_codes", {}).values()) != sorted(assessment_case["expected_codes"])
        ):
            raise AcceptanceError(f"installed {assessment_id} diverged from its fixture oracle")

    soc_arguments = {"case": case}
    cli_result = cli(soc_id, soc_arguments)
    mcp_result = mcp(soc_id, soc_arguments)
    if {key: value for key, value in cli_result.items() if key != "request_id"} != {
        key: value for key, value in mcp_result.items() if key != "request_id"
    }:
        raise AcceptanceError(f"installed tools CLI/MCP mismatch for {soc_id}")
    if cli_result["result"].get("status") != "valid":
        raise AcceptanceError("installed SOC tool did not validate the supplied case")

    soc_steps = (
        ("cops.soc.next", {"case": case}),
        ("cops.soc.handoff", {"case": case, "step_id": "signin"}),
        ("cops.soc.import", {"case": case, "observation": observation}),
        ("cops.soc.revise", {"case": case, "steps": case["steps"]}),
    )
    for operation_id, arguments in soc_steps:
        cli_result = cli(operation_id, arguments)
        mcp_result = mcp(operation_id, arguments)
        if {key: value for key, value in cli_result.items() if key != "request_id"} != {
            key: value for key, value in mcp_result.items() if key != "request_id"
        }:
            raise AcceptanceError(f"installed tools CLI/MCP mismatch for {operation_id}")
        if operation_id == "cops.soc.import":
            snapshot = cli_result["result"].get("case")
            results = snapshot.get("results") if isinstance(snapshot, dict) else None
            if not isinstance(results, list) or not results or results[0].get("step_id") != "signin":
                raise AcceptanceError("installed SOC import did not preserve the supplied observation")
        if operation_id == "cops.soc.revise" and cli_result["result"].get("case") != case:
            raise AcceptanceError("installed SOC revise changed an identical supplied plan")
    if not isinstance(snapshot, dict):
        raise AcceptanceError("installed SOC import did not produce a case snapshot")
    cli_result = cli("cops.soc.report", {"case": snapshot})
    mcp_result = mcp("cops.soc.report", {"case": snapshot})
    if {key: value for key, value in cli_result.items() if key != "request_id"} != {
        key: value for key, value in mcp_result.items() if key != "request_id"
    } or cli_result["result"].get("completed_steps") != ["signin"]:
        raise AcceptanceError("installed SOC report diverged across transports or omitted the completed step")

    features: list[dict[str, object]] = []
    offset = 0
    while True:
        arguments = {"offset": offset, "limit": 100}
        cli_result = cli("cops.features.list", arguments)["result"]
        mcp_result = mcp("cops.features.list", arguments)["result"]
        if cli_result != mcp_result:
            raise AcceptanceError("installed feature list differs across CLI and MCP")
        page = cli_result.get("features")
        summary = cli_result.get("summary")
        if (
            not isinstance(page, list)
            or not isinstance(summary, dict)
            or summary.get("total") != 278
            or summary.get("unresolved_declarations") != 1
            or not isinstance(cli_result.get("unresolved_declarations"), list)
            or len(cli_result["unresolved_declarations"]) != 1
            or cli_result.get("execution_authorized") is not False
            or cli_result.get("package_feature_complete") is not False
        ):
            raise AcceptanceError("installed feature list is incomplete or unsafe")
        features.extend(page)
        next_offset = cli_result.get("next_offset")
        if next_offset is None:
            break
        if not isinstance(next_offset, int) or next_offset <= offset or next_offset > 278:
            raise AcceptanceError("installed feature pagination did not advance")
        offset = next_offset
    feature_ids = [row.get("feature_id") for row in features if isinstance(row, dict)]
    if len(features) != 278 or len(feature_ids) != 278 or len(set(feature_ids)) != 278:
        raise AcceptanceError("installed feature pagination omitted or duplicated a feature")
    plugin_ids = {
        record["id"] for record in json.loads((source / "catalog/plugins.json").read_text(encoding="utf-8"))["plugins"]
    }
    if len(plugin_ids) != 23 or {row["plugin_id"] for row in features} != plugin_ids | {"cops-core"}:
        raise AcceptanceError("installed feature inventory omitted a plugin package")
    representatives: dict[str, dict[str, object]] = {}
    for row in features:
        representatives.setdefault(row["headless_status"], row)
    for row in representatives.values():
        arguments = {"feature_id": row["feature_id"]}
        cli_result = cli("cops.features.info", arguments)["result"]
        mcp_result = mcp("cops.features.info", arguments)["result"]
        if cli_result != mcp_result or cli_result.get("feature") != row:
            raise AcceptanceError("installed feature info differs across CLI and MCP")
        if (
            cli_result.get("execution_authorized") is not False
            or cli_result.get("package_feature_complete") is not False
        ):
            raise AcceptanceError("installed feature info asserted runtime authority or package completeness")

    if state_home.exists() and any(state_home.rglob("*")):
        raise AcceptanceError("installed stateless tools created durable state")


def _assert_skill_tree(root: Path, client: str, expected: set[str]) -> list[Path]:
    paths = root / (".claude/skills" if client == "claude" else ".agents/skills")
    discovered = {path.name for path in paths.iterdir() if path.is_dir() and not path.is_symlink()}
    if discovered != expected:
        raise AcceptanceError(f"{client} discovery mismatch: expected {len(expected)}, found {len(discovered)}")
    launchers: list[Path] = []
    for name in sorted(expected):
        skill = paths / name
        manifest = skill / "SKILL.md"
        launcher = skill / "scripts" / "run.py"
        if not manifest.is_file() or not launcher.is_file() or manifest.is_symlink() or launcher.is_symlink():
            raise AcceptanceError(f"{client} copied an unsafe or incomplete skill: {name}")
        launchers.append(launcher)
    return launchers


def _install_and_playback(cops: Path, python: Path, cwd: Path, client: str, target: Path, expected: set[str]) -> int:
    result = _require_success(
        [str(cops), "install-skills", "--client", client, "--root", str(target), "--json"], cwd=cwd
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError(f"{client} installer did not return JSON") from error
    if set(report.get("skills", [])) != expected:
        raise AcceptanceError(f"{client} installer reported an incomplete skill set")
    actions = 0
    for launcher in _assert_skill_tree(target, client, expected):
        _require_success([str(python), "-I", str(launcher), "--help"], cwd=target)
        _require_success([str(python), "-I", str(launcher), "demo"], cwd=target)
        actions += 2
    return actions


def _installed_asset_root(python: Path, cwd: Path) -> Path:
    """Return the wheel's private asset root without importing the checkout."""

    script = "from pathlib import Path; import cops; print(Path(cops.__file__).resolve().parent / '_bundle')"
    result = _require_success([str(python), "-I", "-c", script], cwd=cwd)
    root = Path(result.stdout.strip())
    if not root.is_dir():
        raise AcceptanceError("installed wheel has no private offline asset root")
    return root


def _assert_report_exports(cops: Path, assets: Path, cwd: Path) -> None:
    """Exercise the retained local detection review and report export flows."""

    outputs = cwd / "reports"
    outputs.mkdir()
    cases = (
        (
            "detection-validate",
            assets / "cops/contracts/fixtures/valid_detection_validation_outcomes.json",
            outputs / "detection.json",
            outputs / "detection.md",
        ),
        (
            "report",
            assets / "cops/contracts/fixtures/valid_assessment_input.json",
            outputs / "assessment.json",
            outputs / "assessment.md",
        ),
    )
    for command, fixture, json_output, markdown_output in cases:
        if not fixture.is_file() or fixture.is_symlink():
            raise AcceptanceError(f"installed wheel is missing retained fixture: {fixture.name}")
        _require_success(
            [
                str(cops),
                "engagement",
                command,
                "--input",
                str(fixture),
                "--json-output",
                str(json_output),
                "--markdown-output",
                str(markdown_output),
            ],
            cwd=cwd,
        )
        for output in (json_output, markdown_output):
            if not output.is_file() or output.is_symlink() or output.stat().st_size == 0:
                raise AcceptanceError(f"{command} did not create a nonempty private report")


def _installed_skill_names(python: Path, cwd: Path) -> set[str]:
    script = "import json; from cops.skill_install import SKILLS; print(json.dumps(sorted(s.name for s in SKILLS)))"
    result = _require_success([str(python), "-I", "-c", script], cwd=cwd)
    try:
        names = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed skill manifest is not valid JSON") from error
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise AcceptanceError("installed skill manifest has an invalid shape")
    return set(names)


def _assert_standalone_bundle(installed_python: Path, cwd: Path, work: Path) -> None:
    """Export from the wheel, then exercise a verified bundle without COPS installed."""

    bundle = work / "standalone-bundle"
    repeat = work / "standalone-repeat"
    for output in (bundle, repeat):
        _require_success(
            [str(installed_python), "-I", "-m", "cops.headless_export", "--output", str(output)],
            cwd=cwd,
        )
    if (bundle / "bundle-manifest.json").read_bytes() != (repeat / "bundle-manifest.json").read_bytes():
        raise AcceptanceError("standalone export manifest is not deterministic")
    if (bundle / "cops_headless.py").read_bytes() != (repeat / "cops_headless.py").read_bytes():
        raise AcceptanceError("standalone launcher is not deterministic")

    empty_venv = work / "standalone-venv"
    _require_success([sys.executable, "-m", "venv", str(empty_venv)], cwd=cwd)
    python = _venv_executable(empty_venv, "python")
    absent = _require_success(
        [str(python), "-I", "-c", "import importlib.util; print(importlib.util.find_spec('cops'))"],
        cwd=cwd,
    )
    if absent.stdout.strip() != "None":
        raise AcceptanceError("standalone environment unexpectedly resolves an installed COPS package")
    command = [str(python), "-I", str(bundle / "cops_headless.py")]
    _require_success([*command, "--verify"], cwd=cwd)
    _assert_headless_triad(command, cwd, work / "standalone-triad-state")
    _assert_headless_operations(command, cwd, work / "standalone-operations-state")
    _assert_headless_tools(command, cwd, work / "standalone-tools-state")

    metadata = bundle / "cops" / "_bundle" / "catalog" / "features.json"
    if not metadata.is_file():
        raise AcceptanceError("standalone bundle lacks feature metadata")
    metadata.write_bytes(metadata.read_bytes() + b"\n")
    if _run([*command, "--verify"], cwd=cwd).returncode == 0:
        raise AcceptanceError("standalone verification accepted tampered feature metadata")
    if _run([*command, "tools", "list"], cwd=cwd).returncode == 0:
        raise AcceptanceError("standalone launcher accepted tampered feature metadata")


def check(wheel_directory: Path) -> dict[str, object]:
    """Run a portable, entirely local wheel-plus-copied-pack acceptance check."""

    wheel = _wheel_from(wheel_directory)
    with tempfile.TemporaryDirectory(prefix="cops-wheel-acceptance-") as temporary:
        # macOS may return /var here, which is a symlink to /private/var.
        # The run store deliberately rejects symlinked path components.
        work = Path(temporary).resolve()
        run_root = work / "outside-checkout"
        run_root.mkdir()
        venv = work / "venv"
        _require_success([sys.executable, "-m", "venv", str(venv)], cwd=run_root)
        python = _venv_executable(venv, "python")
        _require_success([str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)], cwd=run_root)
        cops = _venv_executable(venv, "cops")
        help_result = _require_success([str(cops), "--help"], cwd=run_root)
        if "install-skills" not in help_result.stdout:
            raise AcceptanceError("installed wheel console script lacks install-skills")
        _assert_diagnostic(cops, run_root)
        assert_checkout_command_diagnostics(cops, run_root)
        assert_specialist_route(cops, run_root)
        _assert_retired_rejection(cops, run_root)
        _assert_detection_quality_review(cops, run_root, work / "state")
        run_store_result = "not exercised: POSIX no-follow directory access unavailable"
        if os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
            _require_success(
                [
                    str(python),
                    "-I",
                    str(Path(__file__).with_name("installed_orchestration_store_smoke.py")),
                    str(work / "run-store"),
                ],
                cwd=run_root,
            )
            run_store_result = "installed create, append, Triad replay, reopen and schemas verified"
        _assert_headless_triad([str(cops)], run_root, work / "triad-state")
        _assert_headless_operations([str(cops)], run_root, work / "operations-state")
        _assert_headless_tools([str(cops)], run_root, work / "tools-state")
        _assert_standalone_bundle(python, run_root, work)
        assets = _installed_asset_root(python, run_root)
        _assert_report_exports(cops, assets, run_root)
        expected = _installed_skill_names(python, run_root)
        if len(expected) != 38:
            raise AcceptanceError(f"expected exactly 38 retained Phase 1 skills, found {len(expected)}")
        clients = ["copilot", "cursor", "antigravity", "opencode", "devin", "claude"]
        for operation, count in (("sync", 38), ("sync", 0), ("check", 0)):
            result = _require_success(
                [str(cops), "harness", operation, "--all", "--root", str(work / "mixed"), "--json"], cwd=run_root
            )
            report = json.loads(result.stdout)
            if report["drift"] or [len(row["installed"]) for row in report["layouts"]] != [count, count]:
                raise AcceptanceError(f"mixed project {operation} failed")
        actions = sum(
            _install_and_playback(cops, python, run_root, client, work / client, expected) for client in clients
        )
    return {
        "wheel": wheel.name,
        "installed_console_help": True,
        "offline_diagnostics": "sentinel-hunt-workbench ready",
        "checkout_command_diagnostics": True,
        "specialist_routing": "installed CLI selected the bundled malware specialist outside the checkout",
        "detection_quality_review": "installed run and resume verified",
        "orchestration_run_store": run_store_result,
        "headless_triad": "installed CLI and MCP bidirectional restart verified"
        if run_store_result.startswith("installed")
        else "not exercised: POSIX no-follow directory access unavailable",
        "headless_operations": "installed CLI and MCP bidirectional fixed fixture oracle verified"
        if run_store_result.startswith("installed")
        else "not exercised: POSIX no-follow directory access unavailable",
        "headless_tools": "installed CLI and MCP 40 assessment cases, SOC, and 278 feature inventory verified",
        "standalone_bundle": (
            "deterministic export, clean-environment CLI/MCP replay, and tamper rejection verified"
            if run_store_result.startswith("installed")
            else "deterministic export, clean-environment stateless CLI/MCP tools, and tamper rejection verified; "
            "durable replay not exercised: POSIX no-follow directory access unavailable"
        ),
        "local_detection_review": True,
        "local_report_export": True,
        "retired_execution_rejected": True,
        "clients": clients,
        "skill_count_per_client": len(expected),
        "launcher_actions": actions,
        "network_or_host_service": "not invoked",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel-dir", type=Path, default=Path("dist"))
    args = parser.parse_args(argv)
    try:
        report = check(args.wheel_dir.resolve())
    except (AcceptanceError, OSError, subprocess.TimeoutExpired) as error:
        print(f"offline wheel acceptance failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
