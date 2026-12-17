"""Run the documented single-rule example in disposable installed projects."""

import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cops.skill_install import install_layouts

CLIENTS = ("codex", "opencode", "claude", "kiro")
LAYOUTS = (".agents/skills", ".claude/skills", ".kiro/skills")
SKILL = "cops-detection-quality-review"
SUITE = "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """Install all layouts together and stage just one authorized synthetic pair."""
    root = tmp_path.resolve()
    reports = install_layouts(CLIENTS, root)
    assert {Path(item["skills_root"]) for item in reports} == {root / path for path in LAYOUTS}
    assets = root / LAYOUTS[0] / SKILL / "assets"
    shutil.copyfile(assets / "rules" / SUITE, root / "detection.json")
    shutil.copyfile(assets / "fixtures" / SUITE, root / "cases.json")
    return root


def example(root: Path, layout: str) -> list[str]:
    """Require a complete project-relative command before running the installed example."""
    directory = f"{layout}/{SKILL}"
    instructions = (root / directory / "SKILL.md").read_text(encoding="utf-8")
    commands = [
        shlex.split(line) for line in instructions.splitlines() if line.startswith("python3 ") and " evaluate " in line
    ]
    assert commands == [
        [
            "python3",
            f"{directory}/scripts/run.py",
            "evaluate",
            "--rule",
            "detection.json",
            "--fixtures",
            "cases.json",
            "--json",
            "--output",
            "quality.json",
        ]
    ]
    return [sys.executable, "-I", "-B", *commands[0][1:]]


def launch(root: Path, command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=root, text=True, capture_output=True, timeout=30, check=False)


@pytest.mark.parametrize("layout", LAYOUTS)
def test_installed_example_matches_stdout(project: Path, layout: str) -> None:
    command = example(project, layout)
    direct = launch(project, command[:-2])
    assert direct.returncode == 0, direct.stderr
    assert not (project / "quality.json").exists()
    saved = launch(project, command)
    assert saved.returncode == 0, saved.stderr
    assert saved.stdout.splitlines()[1:] == [
        "Labeled fixtures: 9/11 evaluated, 2 schema errors. TP 4, FP 0, TN 5, FN 0.",
        "Precision: N/A, recall: N/A.",
    ]
    report = (project / "quality.json").read_text(encoding="utf-8")
    assert report == direct.stdout
    assert json.loads(report)["metrics"] == {
        "total_cases": 11,
        "evaluated_cases": 9,
        "schema_error_cases": 2,
        "true_positives": 4,
        "false_positives": 0,
        "true_negatives": 5,
        "false_negatives": 0,
        "precision_on_labeled_fixtures": None,
        "recall_on_labeled_fixtures": None,
    }
    for item in install_layouts(CLIENTS, project):
        assert SKILL in item["unchanged"]
        assert not item["installed"]


@pytest.mark.parametrize("layout", LAYOUTS)
def test_installed_example_preserves_reports_and_inputs(project: Path, layout: str) -> None:
    command = example(project, layout)
    prior = project / "prior.json"
    prior.write_bytes(b"previous result\n")
    files = [project / name for name in ("detection.json", "cases.json", "prior.json")]
    originals = {path: path.read_bytes() for path in files}
    saved = launch(project, command)
    assert saved.returncode == 0, saved.stderr
    report = project / "quality.json"
    originals[report] = report.read_bytes()
    for destination in originals:
        rejected = launch(project, [*command[:-1], destination.name])
        assert rejected.returncode == 2, rejected.stderr
        assert not rejected.stdout
        assert "exist" in rejected.stderr.lower()
        assert {path: path.read_bytes() for path in originals} == originals
