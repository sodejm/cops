"""Behavior checks for the local Exposure Triage Workbench boundary."""

import json
import os
import subprocess
import sys
from pathlib import Path

from pytest_bdd import given, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "plugins/vulnerability-management/exposure-triage-workbench"
FIXTURE = PLUGIN / "fixtures/bundles/synthetic-enterprise/bundle.json"

scenarios("../../specs/features/exposure_triage_local_evidence.feature")


@given("a local synthetic exposure bundle with an unsupported affected range", target_fixture="case")
def unsupported_range(tmp_path):
    bundle = json.loads(FIXTURE.read_text(encoding="utf-8"))
    bundle["advisories"][0]["vulnerable_version_spec"] = ">=1.0, unsupported"
    source = tmp_path / "bundle.json"
    source.write_text(json.dumps(bundle), encoding="utf-8")
    return {"source": source, "output": tmp_path / "report.json"}


@given("a local synthetic exposure bundle with a string internet exposure value", target_fixture="case")
def string_boolean(tmp_path):
    bundle = json.loads(FIXTURE.read_text(encoding="utf-8"))
    bundle["assets"][0]["is_internet_exposed"] = "false"
    source = tmp_path / "bundle.json"
    source.write_text(json.dumps(bundle), encoding="utf-8")
    return {"source": source}


@when("I evaluate the bundle without remote access")
def evaluate(case):
    case["result"] = subprocess.run(
        [
            sys.executable,
            "-m",
            "exposuretriage.cli",
            "triage",
            "--input",
            str(case["source"]),
            "--json",
            "--output",
            str(case["output"]),
        ],
        capture_output=True,
        text=True,
        timeout=10,
        env={**os.environ, "PYTHONPATH": str(PLUGIN)},
    )


@when("I validate the bundle without remote access")
def validate(case):
    case["result"] = subprocess.run(
        [sys.executable, "-m", "exposuretriage.cli", "validate", "--input", str(case["source"])],
        capture_output=True,
        text=True,
        timeout=10,
        env={**os.environ, "PYTHONPATH": str(PLUGIN)},
    )


@then("the matching review item requires investigation")
def unresolved(case):
    assert case["result"].returncode == 0, case["result"].stderr
    report = json.loads(case["output"].read_text(encoding="utf-8"))
    assert any(
        item["version_match_status"] == "unknown_version" and item["priority_tier"] == "UNKNOWN_INVESTIGATION_REQUIRED"
        for item in report["queue"]
    )


@then("intake rejects the ambiguous boolean")
def rejected(case):
    assert case["result"].returncode == 2
    assert "boolean" in case["result"].stderr
