"""End-to-end checks for the packaged detection-quality playback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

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
    env["PYTHONPATH"] = os.pathsep.join(
        path for path in (str(network_guard), env.get("PYTHONPATH", "")) if path
    )
    out_dir = tmp_path / "quality-output"

    completed = _run_playback(rules_dir, fixtures_dir, out_dir, env=env)

    assert completed.returncode == 0, completed.stderr
    report = json.loads(
        (out_dir / "rules" / "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN" / "report.json").read_text(
            encoding="utf-8"
        )
    )
    stale = next(case for case in report["case_results"] if case["case_id"] == "CASE-WINDOW-OUTSIDE")
    assert stale["actual_match"] is False
    assert stale["outcome_classification"] == "true_negative"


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

    target.write_text('{"fixture_suite_id":', encoding="utf-8")
    malformed = _run_playback(rules_dir, fixtures_dir, out_dir)

    assert malformed.returncode == 2
    assert f"Malformed JSON in fixture suite {target}" in malformed.stderr
    assert "Traceback" not in malformed.stderr
    assert not (out_dir / "playback-summary.json").exists()

    for invalid in (b"[]", b"\xff"):
        target.write_bytes(invalid)
        rejected = _run_playback(rules_dir, fixtures_dir, out_dir)
        assert rejected.returncode == 2
        assert "Traceback" not in rejected.stderr
        assert not (out_dir / "playback-summary.json").exists()

    shutil.copy2(PLUGIN_ROOT / "fixtures" / target.name, target)
    payload = json.loads(target.read_text(encoding="utf-8"))
    payload["target_rule_id"] = "RULE-OTHER"
    target.write_text(json.dumps(payload), encoding="utf-8")
    misbound = _run_playback(rules_dir, fixtures_dir, tmp_path / "misbound-output")

    assert misbound.returncode == 2
    assert "Fixture suite targets 'RULE-OTHER'" in misbound.stderr
