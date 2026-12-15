"""Executable reconciliation for the twelve draft headless scenarios."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
SCENARIO_SELECTORS = {
    1: (
        "tests/test_headless_tools.py::test_cli_malformed_input_is_bounded_sanitized_protocol_json",
        "tests/test_headless_tools_mcp.py::test_cli_and_stdio_mcp_return_equivalent_operation_envelopes",
        "tests/test_headless_tools_mcp.py::test_stdio_mcp_rejects_unknown_and_sanitizes_private_arguments",
    ),
    2: "tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration",
    3: "tests/test_headless_lifecycle.py::test_legacy_worker_run_cannot_be_read_or_advanced",
    4: "tests/test_headless_lifecycle.py::test_configuration_rejects_legacy_dispatch_settings_before_creating_state",
    5: (
        "tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers",
        "tests/test_headless_lifecycle.py::test_delegation_rejects_substituted_binding_before_acceptance",
    ),
    6: (
        "tests/test_headless_distribution.py::test_metadata_covers_all_catalog_packages_without_completion_claims",
        "tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported",
    ),
    7: "tests/test_headless_distribution.py::test_bundle_runs_real_soc_and_assessment_outside_repository",
    8: "tests/test_headless_tools_mcp.py::test_stdio_mcp_discovery_is_inert_without_optional_sdk",
    9: "tests/step_defs/test_headless_agent_interface.py::test_worker_operations_are_unavailable",
    10: "tests/test_copilot_entry.py::CopilotTests::test_one_chat_request",
    11: "tests/test_copilot_entry.py::CopilotTests::test_interrupted_chat_resumes",
    12: "tests/test_local_push_gate.py::PolicyTests::test_draft_review_workflow_requires_the_offline_pack_and_sbom",
}

scenarios("../../specs/features/headless_agent_interface.feature")


@pytest.fixture
def reconciliation() -> dict:
    return {}


@given(parsers.parse("reconciliation scenario {number:d} from draft 370"))
def draft_scenario(reconciliation: dict, number: int) -> None:
    reconciliation["number"] = number


@when("its replacement tests are resolved")
def resolve_selector(reconciliation: dict) -> None:
    selectors = SCENARIO_SELECTORS[reconciliation["number"]]
    reconciliation["selectors"] = selectors if isinstance(selectors, tuple) else (selectors,)


@then("the matrix identifies the merged implementation and its acceptance tests")
def selector_is_executable(reconciliation: dict) -> None:
    matrix = (ROOT / "docs/issue334-reconciliation.md").read_text(encoding="utf-8")
    rows = [line for line in matrix.splitlines() if line.startswith(f"| {reconciliation['number']} |")]
    assert len(rows) == 1
    command, revision = (cell.strip(" `") for cell in rows[0].split("|")[-3:-1])
    assert re.fullmatch(r"[0-9a-f]{7,40}", revision)
    selectors = reconciliation["selectors"]
    assert command.split() == [".venv/bin/python", "-m", "pytest", "-q", *selectors]
    for selector in selectors:
        path_text, *names = selector.split("::")
        body = ast.parse((ROOT / path_text).read_text(encoding="utf-8")).body
        for name in names:
            matches = [node for node in body if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name == name]
            assert len(matches) == 1, selector
            body = matches[0].body


@pytest.fixture
def worker_probe(tmp_path: Path) -> dict:
    checkout = tmp_path / "foreign-caller"
    checkout.mkdir()
    marker = checkout / "caller-owned.txt"
    marker.write_text("unchanged\n", encoding="utf-8")
    return {
        "cwd": checkout,
        "marker": marker,
        "env": {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"},
    }


@given("the current source checkout")
def source_checkout(worker_probe: dict) -> None:
    assert ROOT.is_dir()


@when("a caller checks the retired worker command, catalog and controlled submission")
def probe_worker(worker_probe: dict) -> None:
    def invoke(*args: str, payload: dict | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", "-m", "cops", *args],
            input=json.dumps(payload) if payload else None,
            text=True,
            capture_output=True,
            cwd=worker_probe["cwd"],
            env=worker_probe["env"],
            timeout=30,
            check=False,
        )

    worker_probe["command"] = invoke("worker")
    worker_probe["catalog"] = invoke("tools", "list")
    worker_probe["submission"] = invoke(
        "tools",
        "invoke",
        "--request",
        "-",
        payload={
            "schema_version": "cops.operation-request/v1",
            "operation_id": "cops.controlled.submit",
            "request_id": "retired-command",
            "arguments": {},
        },
    )


@then("worker execution is unavailable without mutating caller files")
def worker_is_unavailable(worker_probe: dict) -> None:
    command = worker_probe["command"]
    catalog = worker_probe["catalog"]
    assert command.returncode != 0
    assert catalog.returncode == 0, (catalog.stdout, catalog.stderr)
    operations = json.loads(catalog.stdout)["operations"]
    assert not any(row["operation_id"].startswith(("cops.worker.", "cops.controlled.")) for row in operations)
    submission = worker_probe["submission"]
    assert submission.returncode == 2, (submission.stdout, submission.stderr)
    result = json.loads(submission.stdout)
    assert result["operation_id"] == "cops.controlled.submit"
    assert result["status"] == "failed" and result["result"] is None
    assert result["error"] == {"code": "unknown_operation"}
    assert worker_probe["marker"].read_text(encoding="utf-8") == "unchanged\n"
    assert list(worker_probe["cwd"].iterdir()) == [worker_probe["marker"]]


def test_worker_operations_are_unavailable(worker_probe: dict) -> None:
    source_checkout(worker_probe)
    probe_worker(worker_probe)
    worker_is_unavailable(worker_probe)
