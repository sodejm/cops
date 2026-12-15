"""Issue #363 acceptance for the offline Security Logging Advisor lifecycle."""

from __future__ import annotations

import copy
import json
import os
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cops import operations_security_logging as logging_review
from cops.operations import discovery, execute
from cops.operations_lifecycle import OperationsLifecycle, OperationsLifecycleError
from cops.orchestration_capacity_migration import migrate_capacity
from cops.orchestration_store import RunConflict, RunIdempotencyExpired, RunIntegrityError

REQUEST = "Review both bundled logging examples and recommend what to log in production."
SOURCE = Path(__file__).resolve().parents[1]
ORACLE = json.loads((SOURCE / "tests/fixtures/security-logging-expected-reports.json").read_text(encoding="utf-8"))


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    root = tmp_path.resolve() / "repository"
    root.mkdir(mode=0o700)
    return root


@pytest.fixture
def state_dir(tmp_path: Path) -> Path:
    state = tmp_path.resolve() / "state"
    state.mkdir(mode=0o700)
    return state


def _empty_capacity_inventory(state_dir: Path) -> Path:
    inventory_file = state_dir / "empty-capacity-inventory.json"
    inventory_file.write_text("[]", encoding="utf-8")
    inventory_file.chmod(0o600)
    return inventory_file


def admitted(
    repository: Path, state_dir: Path, request_id: str = "logging-recommendations"
) -> tuple[OperationsLifecycle, dict]:
    lifecycle = OperationsLifecycle(repository, state_dir)
    state = lifecycle.start(logging_review.OPERATION, request_id, REQUEST)
    assert state["status"] == "ready"
    assert state["next_suite"] == logging_review.STAGES[0]
    assert state["execution_authorized"] is False
    return lifecycle, state


def assert_logging_oracle(
    state: dict,
    *,
    claims_used: int = 2,
    stage_claim_counts: dict[str, int] | None = None,
) -> None:
    expected_counts = stage_claim_counts or {stage: 1 for stage in logging_review.STAGES}
    assert state["status"] == "completed"
    assert state["receipt_count"] == 2
    assert state["receipt_set_sha256"] == ORACLE["receipt_set_sha256"]
    assert state["claims_used"] == claims_used
    assert state["stage_claim_counts"] == expected_counts
    assert state["outstanding_reason"] is None
    assert state["outstanding_stages"] == []
    assert state["execution_authorized"] is False
    assert state["evidence_scope"].endswith("network denied")

    coverage_findings = []
    for receipt, stage in zip(state["receipts"], logging_review.STAGES, strict=True):
        expected = ORACLE["stages"][stage]
        report = receipt["report"]
        recommendations = report["recommendation_report"]["prioritized_logging_recommendations"]
        assert receipt["rule_id"] == stage
        assert receipt["report_sha256"] == expected["report_sha256"]
        assert receipt["receipt_digest"] == expected["receipt_digest"]
        assert report["context_sha256"] == expected["context_sha256"]
        assert report["coverage"] == expected["coverage"]
        assert [item["detail"] for item in report["coverage_findings"]] == expected["coverage_gaps"]
        assert [item["id"] for item in recommendations] == expected["recommendation_ids"]
        assert report["recommendation_report"]["status"] == "draft_requires_analyst_review"
        assert report["production_debugging_enabled"] is False
        assert report["analyst_review_required"] is True
        assert report["network_access"] == "denied"
        assert all(item["example_config"]["debug_enabled_by_default"] is False for item in recommendations)
        coverage_findings.extend(report["coverage_findings"])
    assert [finding["finding_id"] for finding in coverage_findings] == ["LOG-COVERAGE-PARTIAL"]


def test_public_path_completes_two_deterministic_offline_stages(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repository)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))
    inventory_file = _empty_capacity_inventory(state_dir)
    preview = migrate_capacity(inventory_file, None, confirm_quiesced=False, inventory_complete=False)
    assert preview["state"] == "absent"
    assert preview["inventory"] == []
    assert preview["missing_inventory"] == []
    applied = migrate_capacity(
        inventory_file,
        preview["inventory_digest"],
        confirm_quiesced=True,
        inventory_complete=True,
    )
    assert applied["state"] == "ready"
    assert applied["applied"] is True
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
    assert_logging_oracle(completed["result"])


def test_public_start_preserves_sanitized_idempotency_expired(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repository)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))

    def expired(*_args: object, **_kwargs: object) -> dict:
        raise RunIdempotencyExpired("private retired-run tombstone detail")

    monkeypatch.setattr(OperationsLifecycle, "start", expired)
    response = execute(
        "cops_start",
        {
            "schema_version": "cops.operations-start-request/v1",
            "operation": logging_review.OPERATION,
            "request_id": "retired-request",
            "request_text": REQUEST,
        },
    )

    assert response == {
        "schema_version": "cops.operations-response/v1",
        "ok": False,
        "error": {
            "code": "idempotency_expired",
            "message": "The idempotency key belongs to a retired run.",
        },
    }
    assert "private retired-run tombstone detail" not in json.dumps(response)


@pytest.mark.parametrize(
    "request_text",
    [
        "Do not review the bundled logging examples.",
        "Review our production security logs, not the bundled examples.",
        "Review our production security logs.",
    ],
)
def test_logging_start_requires_positive_packaged_example_intent(
    repository: Path, state_dir: Path, request_text: str
) -> None:
    lifecycle = OperationsLifecycle(repository, state_dir)
    with pytest.raises(OperationsLifecycleError, match="unsupported_request"):
        lifecycle.start(logging_review.OPERATION, "ambiguous-request", request_text)


def test_request_id_bound_to_other_operation_is_a_conflict(repository: Path, state_dir: Path) -> None:
    from test_operations_headless import QUERY

    lifecycle = OperationsLifecycle(repository, state_dir)
    quality = lifecycle.start("detection-quality-review", "shared-request", QUERY)
    with pytest.raises(RunConflict, match="already binds another policy"):
        lifecycle.start(logging_review.OPERATION, "shared-request", REQUEST)
    assert lifecycle.status(quality["run_id"])["operation"] == "detection-quality-review"


def test_evaluator_runs_only_once_per_charged_claim(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    original = logging_review.draft

    def counted(context: dict, environment: str) -> dict:
        calls.append(context["repository_path"])
        return original(context, environment)

    monkeypatch.setattr(logging_review, "draft", counted)
    lifecycle, state = admitted(repository, state_dir, "evaluator-invocations")
    assert calls == []
    first = lifecycle.claim(state["run_id"], state["version"])
    assert calls == []
    assert lifecycle.status(state["run_id"])["status"] == "evaluating"
    assert calls == []
    first_return = logging_review.execute_assignment(first, repository)
    assert calls == ["synthetic://complete-context"]
    lifecycle.accept_return(state["run_id"], first_return)
    restarted = OperationsLifecycle(repository, state_dir)
    accepted = restarted.status(state["run_id"])
    assert accepted["receipt_count"] == 1
    assert calls == ["synthetic://complete-context"]
    completed = restarted.resume(state["run_id"], accepted["version"])
    assert_logging_oracle(completed)
    assert calls == ["synthetic://complete-context", "synthetic://partial-context"]
    restarted.status(state["run_id"])
    restarted.recover(state["run_id"], completed["version"])
    assert calls == ["synthetic://complete-context", "synthetic://partial-context"]


def test_changed_logging_report_rejected_against_frozen_oracle(repository: Path, state_dir: Path) -> None:
    lifecycle, state = admitted(repository, state_dir, "changed-report")
    assignment = lifecycle.claim(state["run_id"], state["version"])
    produced = logging_review.execute_assignment(assignment, repository)
    altered = copy.deepcopy(produced)
    altered["report"]["recommendation_report"]["limitations"].append("Forged result")
    from cops.evidence.canonical import digest

    altered["report_sha256"] = digest(altered["report"])
    with pytest.raises(RunIntegrityError, match="frozen oracle"):
        lifecycle.accept_return(state["run_id"], altered)
    assert lifecycle.status(state["run_id"])["status"] == "evaluating"


def test_restart_before_acceptance_charges_retry_without_repeating_receipt(repository: Path, state_dir: Path) -> None:
    lifecycle, state = admitted(repository, state_dir, "restart-before")
    lifecycle.claim(state["run_id"], state["version"])

    restarted = OperationsLifecycle(repository, state_dir)
    evaluating = restarted.status(state["run_id"])
    assert evaluating["status"] == "evaluating"
    assert evaluating["stage_claim_counts"] == {"complete-context": 1, "partial-context": 0}
    recovered = restarted.recover(state["run_id"], evaluating["version"])
    assert recovered["status"] == "ready"
    assert recovered["outstanding_reason"] == "stage_pending"
    assert recovered["outstanding_stages"] == [
        {"stage": "complete-context", "reason": "stage_pending"},
        {"stage": "partial-context", "reason": "waiting_for_prior_stage"},
    ]
    completed = restarted.resume(state["run_id"], recovered["version"])
    assert_logging_oracle(
        completed,
        claims_used=3,
        stage_claim_counts={"complete-context": 2, "partial-context": 1},
    )


def test_restart_after_acceptance_resumes_only_outstanding_stage(repository: Path, state_dir: Path) -> None:
    lifecycle, state = admitted(repository, state_dir, "restart-after")
    assignment = lifecycle.claim(state["run_id"], state["version"])
    producer_return = logging_review.execute_assignment(assignment, repository)
    lifecycle.accept_return(state["run_id"], producer_return)

    restarted = OperationsLifecycle(repository, state_dir)
    accepted = restarted.status(state["run_id"])
    assert accepted["receipt_count"] == 1
    assert accepted["next_suite"] == logging_review.STAGES[1]
    assert accepted["stage_claim_counts"] == {"complete-context": 1, "partial-context": 0}
    completed = restarted.resume(state["run_id"], accepted["version"])
    assert_logging_oracle(completed)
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
    assert_logging_oracle(final)
    assert any(isinstance(result, RunConflict) for result in results)


def test_cancellation_fences_late_specialist_return(repository: Path, state_dir: Path) -> None:
    lifecycle, state = admitted(repository, state_dir, "cancel-late-return")
    assignment = lifecycle.claim(state["run_id"], state["version"])
    producer_return = logging_review.execute_assignment(assignment, repository)
    evaluating = lifecycle.status(state["run_id"])
    cancelled = lifecycle.cancel(state["run_id"], evaluating["version"])
    assert cancelled["status"] == "cancelled"
    assert cancelled["claims_used"] == 1
    assert cancelled["outstanding_reason"] is None
    assert cancelled["outstanding_stages"] == [
        {"stage": "complete-context", "reason": "cancelled_during_evaluation"},
        {"stage": "partial-context", "reason": "not_started_due_to_cancellation"},
    ]
    with pytest.raises(RunConflict, match="not active"):
        lifecycle.accept_return(state["run_id"], producer_return)
    assert lifecycle.status(state["run_id"])["receipt_count"] == 0


def test_budget_exhaustion_is_explicit_terminal_and_prevents_fourth_evaluation(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lifecycle, state = admitted(repository, state_dir, "bounded-retries")
    for expected_claims in range(1, logging_review.CLAIM_LIMIT + 1):
        lifecycle.claim(state["run_id"], state["version"])
        state = lifecycle.status(state["run_id"])
        assert state["claims_used"] == expected_claims
        state = lifecycle.recover(state["run_id"], state["version"])

    monkeypatch.setattr(
        logging_review,
        "execute_assignment",
        lambda *_args, **_kwargs: pytest.fail("budget exhaustion must not evaluate"),
    )
    exhausted = lifecycle.resume(state["run_id"], state["version"])
    assert exhausted["status"] == "budget_exhausted"
    assert exhausted["claims_used"] == logging_review.CLAIM_LIMIT
    assert exhausted["stage_claim_counts"] == {"complete-context": 3, "partial-context": 0}
    assert exhausted["receipt_count"] == 0
    assert exhausted["outstanding_reason"] == "claim_budget_exhausted"
    assert exhausted["outstanding_stages"] == [
        {"stage": stage, "reason": "claim_budget_exhausted"} for stage in logging_review.STAGES
    ]
    with pytest.raises(RunConflict, match="not ready"):
        lifecycle.claim(state["run_id"], exhausted["version"])
    assert lifecycle.status(state["run_id"])["version"] == exhausted["version"]


def test_receipt_count_and_digest_are_stable_across_run_ids(repository: Path, tmp_path: Path) -> None:
    completed = []
    for number in range(2):
        state_dir = tmp_path.resolve() / f"deterministic-state-{number}"
        state_dir.mkdir(mode=0o700)
        lifecycle, state = admitted(repository, state_dir, f"deterministic-{number}")
        completed.append(lifecycle.resume(state["run_id"], state["version"]))
    for state in completed:
        assert_logging_oracle(state)
    assert completed[0]["receipt_set_sha256"] == completed[1]["receipt_set_sha256"]


def test_malformed_or_altered_packaged_context_fails_closed(
    repository: Path, state_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{}\n", encoding="utf-8")
    original_contexts = dict(logging_review._CONTEXTS)
    monkeypatch.setattr(
        logging_review,
        "_CONTEXTS",
        {**original_contexts, "complete-context": malformed},
    )
    with pytest.raises(
        RunIntegrityError,
        match="packaged logging context|operation runtime snapshot|workbench",
    ):
        OperationsLifecycle(repository, state_dir).start(logging_review.OPERATION, "malformed", REQUEST)

    monkeypatch.setattr(logging_review, "_CONTEXTS", original_contexts)
    lifecycle, state = admitted(repository, state_dir, "altered-fixture")
    altered = tmp_path / "altered.json"
    altered.write_text(
        original_contexts["complete-context"]
        .read_text(encoding="utf-8")
        .replace("synthetic://complete-context", "synthetic://changed-context"),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        logging_review,
        "_CONTEXTS",
        {**original_contexts, "complete-context": altered},
    )
    with pytest.raises(RunIntegrityError, match="packaged logging context|supported operation snapshot"):
        lifecycle.status(state["run_id"])


def test_local_operation_never_creates_network_socket(
    repository: Path, state_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(*_args: object, **_kwargs: object) -> socket.socket:
        raise AssertionError("network socket creation is outside the operation boundary")

    monkeypatch.setattr(socket, "socket", denied)
    lifecycle, state = admitted(repository, state_dir, "network-denied")
    assert_logging_oracle(lifecycle.resume(state["run_id"], state["version"]))


def test_discovery_declares_both_closed_operations() -> None:
    operation_schema = discovery()["cops_start"]["input_schema"]["properties"]["operation"]
    assert operation_schema == {
        "type": "string",
        "enum": ["detection-quality-review", "logging-recommendations"],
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

    inventory_file = _empty_capacity_inventory(state_dir)
    migration_command = [str(entry), "state", "migrate-capacity", "--inventory-file", str(inventory_file)]
    preview_process = subprocess.run(
        migration_command,
        text=True,
        capture_output=True,
        cwd=repository,
        env=environment,
        timeout=30,
        check=False,
    )
    assert preview_process.returncode == 0, (preview_process.stdout, preview_process.stderr)
    preview = json.loads(preview_process.stdout)["result"]
    assert preview["state"] == "absent"
    assert preview["inventory"] == []
    assert preview["missing_inventory"] == []
    apply_process = subprocess.run(
        [*migration_command, "--apply", preview["inventory_digest"], "--confirm-quiesced", "--inventory-complete"],
        text=True,
        capture_output=True,
        cwd=repository,
        env=environment,
        timeout=30,
        check=False,
    )
    assert apply_process.returncode == 0, (apply_process.stdout, apply_process.stderr)
    receipt = json.loads(apply_process.stdout)["result"]
    assert receipt["state"] == "ready"
    assert receipt["applied"] is True
    assert receipt["inventory_digest"] == preview["inventory_digest"]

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
    assert_logging_oracle(completed)
