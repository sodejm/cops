"""Executable reconciliation for the twelve draft headless scenarios."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
SCENARIO_SELECTORS = {
    1: (
        "tests/test_headless_tools_mcp.py::test_cli_and_stdio_mcp_return_equivalent_operation_envelopes",
        "tests/test_headless_tools_mcp.py::test_stdio_mcp_rejects_unknown_and_sanitizes_private_arguments",
    ),
    2: "tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration",
    3: "tests/test_headless_lifecycle.py::test_legacy_worker_run_cannot_be_read_or_advanced",
    4: "tests/test_headless_lifecycle.py::test_configuration_rejects_legacy_dispatch_settings_before_creating_state",
    5: "tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers",
    6: "tests/test_headless_distribution.py::test_metadata_covers_all_catalog_packages_without_completion_claims",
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


@when("its PR3 acceptance selector is resolved")
def resolve_selector(reconciliation: dict) -> None:
    selectors = SCENARIO_SELECTORS[reconciliation["number"]]
    reconciliation["selectors"] = selectors if isinstance(selectors, tuple) else (selectors,)


@then("the selector names an executable public acceptance test")
def selector_is_executable(reconciliation: dict) -> None:
    for selector in reconciliation["selectors"]:
        path_text, test_name = selector.split("::", 1)
        path = ROOT / path_text
        assert path.is_file(), selector
        source = path.read_text(encoding="utf-8")
        assert test_name.split("::")[-1] in source, selector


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


@when("a caller probes the retired worker command and public tool catalog")
def probe_worker(worker_probe: dict) -> None:
    worker_probe["command"] = subprocess.run(
        [sys.executable, "-B", "-m", "cops", "worker"],
        text=True,
        capture_output=True,
        cwd=worker_probe["cwd"],
        env=worker_probe["env"],
        timeout=30,
        check=False,
    )
    worker_probe["catalog"] = subprocess.run(
        [sys.executable, "-B", "-m", "cops", "tools", "list"],
        text=True,
        capture_output=True,
        cwd=worker_probe["cwd"],
        env=worker_probe["env"],
        timeout=30,
        check=False,
    )


@then("worker execution is unavailable without mutating caller files")
def worker_is_unavailable(worker_probe: dict) -> None:
    command = worker_probe["command"]
    catalog = worker_probe["catalog"]
    assert command.returncode != 0
    assert catalog.returncode == 0, (catalog.stdout, catalog.stderr)
    operations = json.loads(catalog.stdout)["operations"]
    assert not any(row["operation_id"].startswith("cops.worker.") for row in operations)
    assert worker_probe["marker"].read_text(encoding="utf-8") == "unchanged\n"
    assert list(worker_probe["cwd"].iterdir()) == [worker_probe["marker"]]


def test_worker_operations_are_unavailable(worker_probe: dict) -> None:
    source_checkout(worker_probe)
    probe_worker(worker_probe)
    worker_is_unavailable(worker_probe)
