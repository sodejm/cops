"""Offline operator commands, with all generated files confined to temporary roots."""

import json
import shutil
from pathlib import Path

import pytest

from cops import cli

ROOT = Path(__file__).resolve().parents[1]


def test_inventory_matches_plugin_details_and_validation_scope(capsys):
    plugin = "security-logging-advisor"
    assert cli.main(["list"]) == 0
    rows = [line.split() for line in capsys.readouterr().out.splitlines() if line.startswith(plugin)]
    assert cli.main(["info", plugin]) == 0
    details = json.loads(capsys.readouterr().out)
    support = details["support"]
    assert details["id"] == plugin
    expected = [
        plugin,
        details["category"],
        details["maturity"],
        support["offline_workflow"],
        support["host_installation"],
        support["live_integration"],
    ]
    assert rows == [expected]
    assert cli.main(["validate", plugin]) == 0
    output = capsys.readouterr().out
    assert output.splitlines()[0] == f"Validated package contracts: {plugin}"
    assert "does not prove host installation or live integrations" in output


def test_unknown_plugin_has_no_partial_json(capsys):
    assert cli.main(["info", "missing-plugin"]) == 2
    output = capsys.readouterr()
    assert not output.out
    assert "unknown plugin 'missing-plugin'" in output.err


@pytest.mark.parametrize("missing", [None, "git", "pytest", "pytest_bdd"])
def test_contributor_readiness_requires_git_and_test_dependencies(monkeypatch, capsys, missing):
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/bin/git" if name == "git" and name != missing else None)
    monkeypatch.setattr(cli.importlib.util, "find_spec", lambda name: None if name == missing else object())
    status = cli.main(["doctor", "--contributor"])
    output = capsys.readouterr()
    assert "make: not installed (optional)" in output.out
    assert "gh: not installed (optional)" in output.out
    if missing:
        assert status == 1
        assert output.err.strip() == f"Not ready: {missing}"
        assert "Environment is ready" not in output.out
    else:
        assert status == 0
        assert not output.err
        assert "ready for contributor checks" in output.out


def test_doctor_rejects_missing_catalog(tmp_path, capsys):
    assert cli.main(["doctor"], root=tmp_path) == 1
    output = capsys.readouterr()
    assert "Not ready: repository contract" in output.err
    assert "Environment is ready" not in output.out


@pytest.fixture
def coverage_root(tmp_path: Path) -> Path:
    catalog = tmp_path / "catalog"
    catalog.mkdir()
    for name in ("attack_reference.json", "attack_coverage.json"):
        shutil.copyfile(ROOT / "catalog" / name, catalog / name)
    mappings = json.loads((catalog / "attack_coverage.json").read_text(encoding="utf-8"))["mappings"]
    for fixture in {m["validation_fixture"] for m in mappings if m.get("validation_fixture")}:
        destination = (tmp_path / fixture).resolve()
        assert destination.is_relative_to(tmp_path.resolve())
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / fixture, destination)
    return tmp_path


def test_matrix_check_detects_drift_without_overwriting(coverage_root, capsys):
    check = ["coverage", "--check"]
    matrix = Path("docs/COVERAGE_MATRIX.md")
    output = coverage_root / matrix
    assert cli.main(check, root=coverage_root) == 1
    assert "matrix file missing" in capsys.readouterr().err
    assert not output.exists()

    assert cli.main(["coverage", "--matrix", "--output", str(matrix)], root=coverage_root) == 0
    assert output.read_text(encoding="utf-8").strip() == (ROOT / matrix).read_text(encoding="utf-8").strip()
    assert cli.main(check, root=coverage_root) == 0
    assert "valid and synchronized" in capsys.readouterr().out

    output.write_text("stale", encoding="utf-8")
    assert cli.main(check, root=coverage_root) == 1
    assert "out of date" in capsys.readouterr().err
    assert output.read_text(encoding="utf-8") == "stale"


def test_gap_report_uses_requested_profile(coverage_root, capsys):
    args = ["coverage", "--gaps", "--profile", "profile.json", "--json"]
    assert cli.main(args, root=coverage_root) == 1
    output = capsys.readouterr()
    assert "profile file not found" in output.err
    assert not output.out
    profile = {"available_products": ["Sentinel"], "onboarded_sources": {"Sentinel:SigninLogs": ["TimeGenerated"]}}
    (coverage_root / "profile.json").write_text(json.dumps(profile), encoding="utf-8")
    assert cli.main(args, root=coverage_root) == 0
    gaps = json.loads(capsys.readouterr().out)["telemetry_gaps"]
    assert any(g["category"] == "required_fields_missing" and g["technique_id"] == "T1110.003" for g in gaps)


@pytest.mark.parametrize(
    "content,status,message",
    [(None, 2, "file not found"), ("{", 2, "JSON decode failed"), ("{}", 1, "engagement validation failed")],
)
def test_engagement_validation_errors(tmp_path, capsys, content, status, message):
    path = tmp_path / "engagement.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    assert cli.main(["engagement", "validate", str(path), "--json"]) == status
    output = capsys.readouterr()
    assert not output.out
    assert message in output.err


def test_invalid_window_preserves_existing_engagement(tmp_path, capsys):
    path = tmp_path / "engagement.json"
    path.write_text("original", encoding="utf-8")
    start = "2026-01-01T00:00:00Z"
    args = [
        "engagement",
        "create",
        "--name",
        "Example",
        "--owner",
        "demo",
        "--targets",
        "app.example.test",
        "--start",
        start,
        "--until",
        start,
        "--output",
        str(path),
    ]
    assert cli.main(args) == 2
    assert "strictly after start time" in capsys.readouterr().err
    assert path.read_text(encoding="utf-8") == "original"


def test_engagement_stdout_round_trip(tmp_path, capsys):
    args = [
        "engagement",
        "create",
        "--name",
        "Review",
        "--owner",
        "demo",
        "--targets",
        "one.example.test, two.example.test",
        "--exclusions",
        "old.example.test",
        "--start",
        "2026-01-01T00:00:00Z",
        "--until",
        "2026-01-02T00:00:00Z",
    ]
    assert cli.main(args) == 0
    document = capsys.readouterr().out
    created = json.loads(document)
    assert created["scope"] == {
        "included_targets": ["one.example.test", "two.example.test"],
        "excluded_targets": ["old.example.test"],
    }
    path = tmp_path / "engagement.json"
    path.write_text(document, encoding="utf-8")
    for command, counts in [("validate", "2 included, 1 excluded"), ("info", "2 in scope, 1 excluded")]:
        assert cli.main(["engagement", command, str(path)]) == 0
        summary = capsys.readouterr().out
        assert created["engagement_id"] in summary
        assert counts in summary
        assert "Operator: demo" in summary
