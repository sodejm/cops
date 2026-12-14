"""Issue #363 acceptance for the offline Security Logging Advisor lifecycle."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cops import operations_security_logging as logging_review
from cops.operations import discovery, execute
from cops.operations_lifecycle import OperationsLifecycle
from cops.orchestration_store import RunConflict, RunIntegrityError

REQUEST = "Review security logging for this supplied local repository."
SOURCE = Path(__file__).resolve().parents[1]


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    root = tmp_path.resolve() / "repository"
    root.mkdir(mode=0o700)
    (root / "service.py").write_text(
        "import logging\nfrom flask import Flask\napp = Flask(__name__)\nlogging.info('started')\n",
        encoding="utf-8",
    )
    (root / "main.tf").write_text(
        'resource "aws_cloudwatch_log_group" "service" { name = "service" }\n', encoding="utf-8"
    )
    (root / "requirements.txt").write_text("Flask==3.1.2\n", encoding="utf-8")
    return root


@pytest.fixture
def state_dir(tmp_path: Path) -> Path:
    state = tmp_path.resolve() / "state"
    state.mkdir(mode=0o700)
    return state


def admitted(repository: Path, state_dir: Path, request_id: str = "logging-review") -> tuple[OperationsLifecycle, dict]:
    lifecycle = OperationsLifecycle(repository, state_dir)
    state = lifecycle.start(logging_review.OPERATION, request_id, REQUEST)
    assert state["status"] == "ready"
    assert state["next_suite"] == logging_review.STAGES[0]
    assert state["execution_authorized"] is False
    return lifecycle, state


def test_public_path_completes_two_deterministic_offline_stages(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repository)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    start = execute(
        "cops_start",
        {
            "schema_version": "cops.operations-start-request/v1",
            "operation": logging_review.OPERATION,
            "request_id": "ordinary-local-input",
            "request_text": REQUEST,
        },
    )
    assert start["ok"] is True
    admitted_state = start["result"]
    completed = execute(
        "cops_resume",
        {
            "schema_version": "cops.operations-resume-request/v1",
            "run_id": admitted_state["run_id"],
            "expected_version": admitted_state["version"],
        },
    )
    assert completed["ok"] is True
    result = completed["result"]
    assert result["status"] == "completed"
    assert result["receipt_count"] == 2
    assert [receipt["rule_id"] for receipt in result["receipts"]] == list(logging_review.STAGES)
    assert result["receipts"][1]["recommendation_status"] == "not_generated"
    assert result["evidence_scope"].endswith("network denied")


def test_restart_before_acceptance_recovers_without_repeating_a_receipt(repository: Path, state_dir: Path) -> None:
    lifecycle, state = admitted(repository, state_dir, "restart-before")
    lifecycle.claim(state["run_id"], state["version"])

    restarted = OperationsLifecycle(repository, state_dir)
    evaluating = restarted.status(state["run_id"])
    assert evaluating["status"] == "evaluating"
    recovered = restarted.recover(state["run_id"], evaluating["version"])
    assert recovered["status"] == "ready"
    completed = restarted.resume(state["run_id"], recovered["version"])
    assert completed["status"] == "completed"
    assert completed["receipt_count"] == 2


def test_restart_after_acceptance_resumes_only_the_outstanding_stage(repository: Path, state_dir: Path) -> None:
    lifecycle, state = admitted(repository, state_dir, "restart-after")
    assignment = lifecycle.claim(state["run_id"], state["version"])
    producer_return = logging_review.execute_assignment(assignment, repository)
    lifecycle.accept_return(state["run_id"], producer_return)

    restarted = OperationsLifecycle(repository, state_dir)
    accepted = restarted.status(state["run_id"])
    assert accepted["receipt_count"] == 1
    assert accepted["next_suite"] == logging_review.STAGES[1]
    completed = restarted.resume(state["run_id"], accepted["version"])
    assert completed["status"] == "completed"
    assert completed["receipt_count"] == 2
    assert len({receipt["assignment_id"] for receipt in completed["receipts"]}) == 2


def test_concurrent_resume_has_one_durable_result(repository: Path, state_dir: Path) -> None:
    _, state = admitted(repository, state_dir, "concurrent-resume")

    def resume() -> dict | RunConflict:
        try:
            return OperationsLifecycle(repository, state_dir).resume(state["run_id"], state["version"])
        except RunConflict as error:
            return error

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _item: resume(), range(2)))

    final = OperationsLifecycle(repository, state_dir).status(state["run_id"])
    assert final["status"] == "completed"
    assert final["receipt_count"] == 2
    assert any(isinstance(result, RunConflict) for result in results)


def test_cancellation_fences_a_late_specialist_return(repository: Path, state_dir: Path) -> None:
    lifecycle, state = admitted(repository, state_dir, "cancel-late-return")
    assignment = lifecycle.claim(state["run_id"], state["version"])
    producer_return = logging_review.execute_assignment(assignment, repository)
    evaluating = lifecycle.status(state["run_id"])
    cancelled = lifecycle.cancel(state["run_id"], evaluating["version"])
    assert cancelled["status"] == "cancelled"
    with pytest.raises(RunConflict, match="not active"):
        lifecycle.accept_return(state["run_id"], producer_return)
    assert lifecycle.status(state["run_id"])["receipt_count"] == 0


def test_budget_exhaustion_is_explicit_and_terminal(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logging_review, "_MAX_FILES", 1)
    lifecycle, state = admitted(repository, state_dir, "bounded-scan")
    completed = lifecycle.resume(state["run_id"], state["version"])
    assert completed["status"] == "completed"
    assert completed["receipt_count"] == 2
    assert all(receipt["coverage"] == "partial" for receipt in completed["receipts"])


def test_receipt_count_and_digest_are_stable_across_run_ids(repository: Path, tmp_path: Path) -> None:
    completed = []
    for number in range(2):
        state_dir = tmp_path.resolve() / f"deterministic-state-{number}"
        state_dir.mkdir(mode=0o700)
        lifecycle, state = admitted(repository, state_dir, f"deterministic-{number}")
        completed.append(lifecycle.resume(state["run_id"], state["version"]))
    assert [state["receipt_count"] for state in completed] == [2, 2]
    assert completed[0]["receipt_set_sha256"] == completed[1]["receipt_set_sha256"]


def test_malformed_collector_data_and_stale_repository_fail_closed(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logging_review, "_run_offline_script", lambda *_args, **_kwargs: b"{}")
    with pytest.raises(RunIntegrityError):
        OperationsLifecycle(repository, state_dir).start(logging_review.OPERATION, "malformed", REQUEST)

    monkeypatch.undo()
    lifecycle, state = admitted(repository, state_dir, "stale-repository")
    (repository / "changed.py").write_text("import logging\n", encoding="utf-8")
    with pytest.raises(RunIntegrityError, match="supported operation snapshot"):
        lifecycle.status(state["run_id"])


def test_offline_runner_denies_socket_creation(repository: Path) -> None:
    script = repository / "network.py"
    script.write_text("import socket\nsocket.socket()\n", encoding="utf-8")
    with pytest.raises(logging_review.EvaluationFailed):
        logging_review._run_offline_script(script, [], repository)


def test_discovery_declares_both_closed_operations() -> None:
    operation_schema = discovery()["cops_start"]["input_schema"]["properties"]["operation"]
    assert operation_schema == {
        "type": "string",
        "enum": ["detection-quality-review", "security-logging-review"],
    }


def test_installed_wheel_completes_security_logging_lifecycle(
    repository: Path, state_dir: Path, tmp_path: Path
) -> None:
    uv = shutil.which("uv")
    assert uv, "installed-wheel acceptance requires uv"
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    built = subprocess.run(
        [uv, "build", "--wheel", "--offline", "--out-dir", str(wheelhouse), str(SOURCE)],
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    venv = tmp_path / "installed"
    created = subprocess.run(
        [sys.executable, "-m", "venv", str(venv)],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert created.returncode == 0, created.stderr
    python = venv / "bin" / "python"
    entry = venv / "bin" / "cops"
    (wheel,) = wheelhouse.glob("cops-*.whl")
    installed = subprocess.run(
        [uv, "pip", "install", "--python", str(python), "--no-deps", "--offline", str(wheel)],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert installed.returncode == 0, installed.stderr
    environment = {key: value for key, value in os.environ.items() if key not in {"PYTHONPATH", "PYTHONHOME"}}
    environment.update({"XDG_STATE_HOME": str(state_dir), "PYTHONDONTWRITEBYTECODE": "1"})

    def call(action: str, request: dict) -> dict:
        result = subprocess.run(
            [str(entry), "operations", action],
            input=json.dumps(request),
            text=True,
            capture_output=True,
            cwd=repository,
            env=environment,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        envelope = json.loads(result.stdout)
        assert envelope["ok"] is True, envelope
        return envelope["result"]

    started = call(
        "start",
        {
            "schema_version": "cops.operations-start-request/v1",
            "operation": logging_review.OPERATION,
            "request_id": "installed-logging",
            "request_text": REQUEST,
        },
    )
    completed = call(
        "resume",
        {
            "schema_version": "cops.operations-resume-request/v1",
            "run_id": started["run_id"],
            "expected_version": started["version"],
        },
    )
    assert completed["status"] == "completed"
    assert completed["receipt_count"] == 2
    assert [receipt["rule_id"] for receipt in completed["receipts"]] == list(logging_review.STAGES)
