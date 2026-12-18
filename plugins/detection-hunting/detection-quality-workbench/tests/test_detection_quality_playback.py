"""End-to-end checks for the packaged detection-quality playback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
RUNNER = PLUGIN_ROOT / "scripts" / "run_demo.py"


def _run_playback(
    rules_dir: Path,
    fixtures_dir: Path,
    out_dir: Path,
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(RUNNER),
            "--rules-dir",
            str(rules_dir),
            "--fixtures-dir",
            str(fixtures_dir),
            "--out-dir",
            str(out_dir),
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def test_playback_writes_rule_reports_and_schema_failures(tmp_path: Path) -> None:
    out_dir = tmp_path / "quality-output"
    completed = subprocess.run(
        [sys.executable, str(RUNNER), "--out-dir", str(out_dir)],
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    summary = json.loads((out_dir / "playback-summary.json").read_text(encoding="utf-8"))
    assert summary["schema_version"] == "cops.detection-quality-playback/v1"
    assert summary["status"] == "passed"
    assert summary["rerun_equivalent"] is True
    assert {item["platform"] for item in summary["rules"]} == {"sentinel_kql", "splunk_spl"}

    for item in summary["rules"]:
        metrics = item["metrics"]
        assert metrics["true_positives"] > 0
        assert metrics["true_negatives"] > 0
        assert metrics["schema_error_cases"] > 0
        assert metrics["false_positives"] == 0
        assert metrics["false_negatives"] == 0
        report = json.loads((out_dir / item["json_report"]).read_text(encoding="utf-8"))
        assert report["schema_version"] == "cops.detection-quality-report/v2"
        assert any(case["outcome_classification"] == "missing_field_error" for case in report["case_results"])
        assert (out_dir / item["markdown_report"]).is_file()


@pytest.mark.parametrize(
    ("rule", "case_id", "field", "null_value"),
    [
        ("RULE-KQL-ENTRA-ANOMALOUS-SIGNIN", "CASE-POS-01", "IPAddress", False),
        ("RULE-SPL-DEFENDER-POWERSHELL-EXEC", "CASE-SPL-POS-02", "Computer", True),
        ("RULE-SPL-DEFENDER-POWERSHELL-EXEC", "CASE-SPL-BND-NO-SUPPRESSION", "User", False),
    ],
)
def test_expected_match_needs_complete_telemetry(
    tmp_path: Path, rule: str, case_id: str, field: str, null_value: bool
) -> None:
    """One unscored expected match overrides other matches and an earlier pass."""
    rules = PLUGIN_ROOT / "rules"
    fixtures = shutil.copytree(PLUGIN_ROOT / "fixtures", tmp_path / "fixtures")
    output = tmp_path / "playback"
    summary = output / "playback-summary.json"
    baseline = _run_playback(rules, fixtures, output)
    assert baseline.returncode == 0, baseline.stderr
    original = summary.read_bytes()

    source = fixtures / f"{rule}.json"
    raw = source.read_bytes()
    suite = json.loads(raw)
    case = next(item for item in suite["cases"] if item["case_id"] == case_id)
    assert case["expected_match"] is True
    event = case["events"][0]
    assert event.pop(field) is not None
    if null_value:
        event[field] = None
    source.write_text(json.dumps(suite), encoding="utf-8")

    direct = subprocess.run(
        [
            sys.executable,
            str(PLUGIN_ROOT / "detectionquality" / "cli.py"),
            "test-suite",
            "--rules-dir",
            str(rules),
            "--fixtures-dir",
            str(fixtures),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert direct.returncode == 1, direct.stderr
    assert any(line.startswith(rule) and line.endswith("REVIEW") for line in direct.stdout.splitlines())
    for target in (output, tmp_path / "fresh"):
        rejected = _run_playback(rules, fixtures, target)
        assert rejected.returncode == 2, rejected.stdout
        assert f"{rule}: missing required fields for an expected match" in rejected.stderr
        assert not (target / summary.name).exists()

    source.write_bytes(raw)
    restored = _run_playback(rules, fixtures, output)
    assert restored.returncode == 0, restored.stderr
    assert summary.read_bytes() == original


def test_playbook_summary_matches_packaged_outputs(tmp_path: Path) -> None:
    """Keep the operator example and its relative report paths usable on disk."""
    completed = _run_playback(PLUGIN_ROOT / "rules", PLUGIN_ROOT / "fixtures", tmp_path)
    assert completed.returncode == 0, completed.stderr
    summary = json.loads((tmp_path / "playback-summary.json").read_text(encoding="utf-8"))
    guide = (PLUGIN_ROOT / "docs" / "PLAYBOOK.md").read_text(encoding="utf-8")
    contract = guide.split("### Artifact contract", 1)[1].split("\n### ", 1)[0]
    example = json.loads(contract.split("```json\n", 1)[1].split("```", 1)[0])

    (rule,) = example.pop("rules")
    for key, value in example.items():
        assert summary[key] == value
    actual = next(item for item in summary["rules"] if item["rule_id"] == rule["rule_id"])
    assert rule == actual
    report = json.loads((tmp_path / rule["json_report"]).read_text(encoding="utf-8"))
    for field in ("rule", "metrics", "static_checks", "case_results"):
        assert field in report
        assert f"`{field}`" in contract
    assert (tmp_path / rule["markdown_report"]).is_file()


def test_playback_fails_when_fixtures_are_missing_or_empty(tmp_path: Path) -> None:
    out_dir = tmp_path / "quality-output"
    missing = subprocess.run(
        [
            sys.executable,
            str(RUNNER),
            "--fixtures-dir",
            str(tmp_path / "missing"),
            "--out-dir",
            str(out_dir),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert missing.returncode == 2
    assert "Fixtures directory not found" in missing.stderr

    empty = tmp_path / "empty"
    empty.mkdir()
    empty_run = subprocess.run(
        [
            sys.executable,
            str(RUNNER),
            "--rules-dir",
            str(empty),
            "--fixtures-dir",
            str(empty),
            "--out-dir",
            str(out_dir),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert empty_run.returncode == 2
    assert "No rule definitions found" in empty_run.stderr
    assert not (out_dir / "playback-summary.json").exists()


def test_supplied_local_artifacts_run_offline_and_reject_stale_telemetry(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    fixtures_dir = tmp_path / "fixtures"
    shutil.copytree(PLUGIN_ROOT / "rules", rules_dir)
    shutil.copytree(PLUGIN_ROOT / "fixtures", fixtures_dir)

    network_guard = tmp_path / "network-guard"
    network_guard.mkdir()
    (network_guard / "sitecustomize.py").write_text(
        """import socket

def _blocked(*args, **kwargs):
    raise RuntimeError("network access attempted during offline playback")

socket.create_connection = _blocked
socket.socket.connect = _blocked
socket.socket.connect_ex = _blocked
""",
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(path for path in (str(network_guard), env.get("PYTHONPATH", "")) if path)
    out_dir = tmp_path / "quality-output"

    completed = _run_playback(rules_dir, fixtures_dir, out_dir, env=env)

    assert completed.returncode == 0, completed.stderr
    summary = json.loads((out_dir / "playback-summary.json").read_text(encoding="utf-8"))
    expected_counts = {"sentinel_kql": (9, 11, 4, 5, 2), "splunk_spl": (6, 7, 3, 3, 1)}
    assert {item["platform"] for item in summary["rules"]} == set(expected_counts)
    for item in summary["rules"]:
        metrics = item["metrics"]
        assert (
            metrics["evaluated_cases"],
            metrics["total_cases"],
            metrics["true_positives"],
            metrics["true_negatives"],
            metrics["schema_error_cases"],
        ) == expected_counts[item["platform"]]
        assert metrics["false_positives"] == metrics["false_negatives"] == 0
        report = json.loads((out_dir / item["json_report"]).read_text(encoding="utf-8"))
        cases = {case["case_id"]: case for case in report["case_results"]}
        assert len(cases) == len(report["case_results"]) == metrics["total_cases"]
        missing = {key for key, case in cases.items() if case["outcome_classification"] == "missing_field_error"}
        if item["platform"] == "sentinel_kql":
            assert missing == {"CASE-BND-MISSING-FIELD", "CASE-BND-NULL-IP"}
            assert cases["CASE-WINDOW-LOWER-BOUND"]["actual_match"] is True
            assert cases["CASE-DUPLICATE-EVENT"]["outcome_classification"] == "true_positive"
            assert cases["CASE-WINDOW-OUTSIDE"]["actual_match"] is False
            assert cases["CASE-WINDOW-OUTSIDE"]["outcome_classification"] == "true_negative"
        else:
            assert missing == {"CASE-SPL-BND-MISSING"}


def test_playback_rejects_malformed_and_misbinding_supplied_artifacts(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    fixtures_dir = tmp_path / "fixtures"
    shutil.copytree(PLUGIN_ROOT / "rules", rules_dir)
    shutil.copytree(PLUGIN_ROOT / "fixtures", fixtures_dir)
    target = fixtures_dir / "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"
    out_dir = tmp_path / "malformed-output"

    passed = _run_playback(rules_dir, fixtures_dir, out_dir)
    assert passed.returncode == 0, passed.stderr
    assert (out_dir / "playback-summary.json").is_file()

    def artifacts() -> dict[Path, bytes]:
        return {path.relative_to(out_dir): path.read_bytes() for path in out_dir.rglob("*") if path.is_file()}

    expected = artifacts()
    original = target.read_bytes()
    duplicate = json.loads(original)
    duplicate["cases"][1]["case_id"] = duplicate["cases"][0]["case_id"]
    misbound = json.loads(original)
    misbound["target_rule_id"] = "RULE-OTHER"
    flipped = json.loads(original)
    positive = next(case for case in flipped["cases"] if case["case_id"] == "CASE-POS-01")
    assert positive["expected_match"] is True
    positive["expected_match"] = False

    for payload, diagnostic in (
        (original.rstrip()[:-1], f"Malformed JSON in fixture suite {target}"),
        (b"[]", "Fixture suite must be a JSON object"),
        (b"\xff", "[ERROR]"),
        (json.dumps(duplicate).encode(), "duplicate case IDs"),
        (json.dumps(misbound).encode(), "Fixture suite targets 'RULE-OTHER'"),
        (json.dumps(flipped).encode(), "unexpected fixture regression"),
    ):
        target.write_bytes(payload)
        rejected = _run_playback(rules_dir, fixtures_dir, out_dir)
        assert rejected.returncode == 2, rejected.stderr
        assert diagnostic in rejected.stderr
        assert "Traceback" not in rejected.stderr
        assert not (out_dir / "playback-summary.json").exists()

        target.write_bytes(original)
        recovered = _run_playback(rules_dir, fixtures_dir, out_dir)
        assert recovered.returncode == 0, recovered.stderr
        assert artifacts() == expected
