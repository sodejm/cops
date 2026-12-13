"""Acceptance of bound Detection Quality assignments and specialist returns."""

from __future__ import annotations

import copy
import json
import os
import shutil
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest
from test_operations_headless import (
    ORACLE,
    QUERY,
    SENTINEL,
    SPLUNK,
    assert_oracle,
    change,
    cli,
    mcp,
    run,
    start,
)

from cops import operations_detection_quality as quality
from cops.evidence.canonical import canonical, digest
from cops.operations_lifecycle import OperationsLifecycle
from cops.orchestration_store import RunConflict, RunIntegrityError


@pytest.fixture
def lifecycle(tmp_path):
    checkout = tmp_path / "checkout"
    state = tmp_path / "state"
    checkout.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    return OperationsLifecycle(checkout, state)


@pytest.fixture
def headless_operator(tmp_path):
    checkout = tmp_path / "checkout"
    state = tmp_path / "state"
    for directory in (checkout, state):
        directory.mkdir(mode=0o700)
    env = {**os.environ, "XDG_STATE_HOME": str(state), "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    return {"checkout": checkout, "state": state, "env": env, "python": sys.executable}


def admitted(lifecycle, request_id="assignment-test"):
    return lifecycle.start(quality.OPERATION, request_id, QUERY)


def assigned(lifecycle, state):
    assignment = lifecycle.claim(state["run_id"], state["version"])
    assert lifecycle.assignment(state["run_id"]) == assignment
    assert lifecycle.status(state["run_id"])["status"] == "evaluating"
    return assignment


def produced(assignment):
    result = quality.execute_assignment(assignment)
    assert result["schema_version"].startswith("cops.detection-quality-return/")
    assert result["assignment_id"] == assignment["assignment_id"]
    assert result["binding"] == assignment["target"]
    assert result["report_sha256"] == digest(result["report"])
    for key in ("run_id", "stage", "claim_version", "policy_sha256"):
        assert result[key] == assignment[key]
    return result


def accepted(lifecycle, assignment, result=None):
    result = produced(assignment) if result is None else result
    receipt = lifecycle.accept_return(assignment["run_id"], result)
    assert receipt["assignment_id"] == assignment["assignment_id"]
    assert receipt["report_sha256"] == result["report_sha256"]
    assert len(receipt["receipt_digest"]) == 64
    return result, receipt, lifecycle.status(assignment["run_id"])


def test_stage_assignments_and_receipts(lifecycle):
    initial = admitted(lifecycle)
    first = assigned(lifecycle, initial)
    assert first["schema_version"].startswith("cops.detection-quality-assignment/")
    assert first["operation"] == quality.OPERATION
    assert first["run_id"] == initial["run_id"]
    assert first["stage"] == SENTINEL
    assert first["claim_version"] == initial["version"] + 1
    for key in ("assignment_id", "policy_sha256", "input_sha256", "snapshot_sha256"):
        assert len(first[key]) == 64
    assert first["input_sha256"] == initial["input_sha256"]
    assert first["snapshot_sha256"] == initial["snapshot_sha256"]
    assert first["target"] == {
        "specialist_id": "cops-detection-engineer",
        "plugin_id": "detection-quality-workbench",
        "skill_id": "detection-quality-review",
        "category": "detection-hunting",
        "implementation": "plugins/detection-hunting/detection-quality-workbench/skills/detection-quality-review/SKILL.md",
        "implementation_digest": first["target"]["implementation_digest"],
    }
    assert first["target"]["implementation_digest"].startswith("sha256:")
    assert first["expected_case_ids"] == [
        item["case_id"]
        for item in json.loads((quality._PACKAGE / "fixtures" / f"{SENTINEL}.json").read_text())["cases"]
    ]
    assert first["completion"]
    _, first_receipt, after_first = accepted(lifecycle, first)
    assert after_first["version"] == first["claim_version"] + 1
    assert after_first["receipts"] == [first_receipt]
    assert lifecycle.assignment(initial["run_id"]) is None

    second = assigned(lifecycle, after_first)
    assert second["stage"] == SPLUNK
    assert second["assignment_id"] != first["assignment_id"]
    assert second["expected_case_ids"] == [
        item["case_id"] for item in json.loads((quality._PACKAGE / "fixtures" / f"{SPLUNK}.json").read_text())["cases"]
    ]
    _, second_receipt, finished = accepted(lifecycle, second)
    assert finished["receipts"] == [first_receipt, second_receipt]
    assert_oracle(finished)


@pytest.mark.parametrize(
    "field,value",
    [
        ("run_id", "0" * 32),
        ("stage", SPLUNK),
        ("claim_version", 999),
        ("policy_sha256", "f" * 64),
        ("assignment_id", "f" * 64),
    ],
)
def test_substituted_return_binding_rejected(lifecycle, field, value):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    before = lifecycle.status(state["run_id"])
    changed = copy.deepcopy(result)
    changed[field] = value
    with pytest.raises((RunIntegrityError, RunConflict)):
        lifecycle.accept_return(state["run_id"], changed)
    assert lifecycle.status(state["run_id"]) == before


def test_numeric_type_substitution_rejected_on_first_return(lifecycle):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    changed = copy.deepcopy(result)
    changed["claim_version"] = float(result["claim_version"])
    before = lifecycle.status(state["run_id"])
    with pytest.raises((RunIntegrityError, RunConflict)):
        lifecycle.accept_return(state["run_id"], changed)
    assert lifecycle.status(state["run_id"]) == before


def test_caller_mutation_after_verification_cannot_poison_history(lifecycle, monkeypatch):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    original = copy.deepcopy(result)
    verify = quality.verified_receipt

    def mutate_caller(valid_assignment, captured_return):
        receipt = verify(valid_assignment, captured_return)
        result["claim_version"] = float(result["claim_version"])
        return receipt

    monkeypatch.setattr(quality, "verified_receipt", mutate_caller)
    receipt = lifecycle.accept_return(state["run_id"], result)
    assert receipt["assignment_id"] == assignment["assignment_id"]
    restarted = OperationsLifecycle(lifecycle._checkout_root, lifecycle._state_dir)
    assert restarted.status(state["run_id"])["receipts"] == [receipt]
    assert restarted.accept_return(state["run_id"], original) == receipt
    with pytest.raises(RunConflict):
        restarted.accept_return(state["run_id"], result)


@pytest.mark.parametrize(
    "field", ["specialist_id", "plugin_id", "skill_id", "category", "implementation", "implementation_digest"]
)
def test_substituted_return_target_rejected(lifecycle, field):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    before = lifecycle.status(state["run_id"])
    changed = copy.deepcopy(result)
    changed["binding"][field] = "substituted"
    with pytest.raises((RunIntegrityError, RunConflict)):
        lifecycle.accept_return(state["run_id"], changed)
    assert lifecycle.status(state["run_id"]) == before


@pytest.mark.parametrize("input_kind", ["fixture", "skill", "registry"])
def test_changed_installed_inputs_fail_closed(lifecycle, monkeypatch, tmp_path, input_kind):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    private_root = tmp_path / "installed-copy"
    package = private_root / "plugins/detection-hunting/detection-quality-workbench"
    package.parent.mkdir(parents=True)
    shutil.copytree(quality._PACKAGE, package)
    for name in (
        "agents/registry.json",
        "catalog/plugins.json",
        "catalog/capabilities.json",
        "catalog/schemas/specialist-handoff.schema.json",
    ):
        source = quality.ROOT / name
        target = private_root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    monkeypatch.setattr(quality, "ROOT", private_root)
    monkeypatch.setattr(quality, "_PACKAGE", package)
    # Copies are byte-identical, so the run still replays before damage.
    assert lifecycle.status(state["run_id"])["status"] == "evaluating"
    changed_path = {
        "fixture": package / "fixtures" / f"{SENTINEL}.json",
        "skill": package / "skills/detection-quality-review/SKILL.md",
        "registry": private_root / "catalog/capabilities.json",
    }[input_kind]
    changed_path.write_bytes(changed_path.read_bytes() + b"\n")
    with pytest.raises(RunIntegrityError):
        lifecycle.accept_return(state["run_id"], result)
    with pytest.raises(RunIntegrityError):
        lifecycle.status(state["run_id"])


@pytest.mark.parametrize(
    "damage", ["missing", "duplicate", "substituted", "label", "outcome", "gap", "totals", "details"]
)
def test_semantic_report_substitution_rejected(lifecycle, damage):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    altered = copy.deepcopy(result)
    report = altered["report"]
    cases = report["case_results"]
    if damage == "missing":
        cases.pop()
    elif damage == "duplicate":
        cases[1] = copy.deepcopy(cases[0])
    elif damage == "substituted":
        cases[0]["case_id"] = "CASE-SUBSTITUTED"
    elif damage == "label":
        cases[0]["label"] = "negative" if cases[0]["label"] == "positive" else "positive"
    elif damage == "outcome":
        cases[0]["outcome_classification"] = "false_positive"
    elif damage == "gap":
        report["static_checks"]["missing_fields"] = ["InventedField"]
    elif damage == "totals":
        report["metrics"]["total_cases"] += 1
    elif damage == "details":
        cases[0]["details"] = "Hostile replacement of a case explanation."
    # A hostile producer can recompute a hash. Semantic verification must still reject it.
    altered["report_sha256"] = digest(report)
    before = lifecycle.status(state["run_id"])
    with pytest.raises(RunIntegrityError):
        lifecycle.accept_return(state["run_id"], altered)
    assert lifecycle.status(state["run_id"]) == before


def test_digest_tampering_fails_closed(lifecycle):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    altered = copy.deepcopy(result)
    altered["report_sha256"] = "f" * 64
    with pytest.raises(RunIntegrityError):
        lifecycle.accept_return(state["run_id"], altered)
    _, receipt, accepted_state = accepted(lifecycle, assignment, result)
    assert accepted_state["receipts"] == [receipt]

    # Recompute the evidence row hash and preserve SQLite references. Replay must
    # check the receipt's meaning, not merely the database's row checksum.
    (db_path,) = (lifecycle._state_dir).rglob("run.sqlite3")
    with closing(sqlite3.connect(db_path)) as db, db:
        old_hash, raw = db.execute(
            "SELECT evidence.sha256, evidence.json_bytes FROM evidence "
            "JOIN history ON history.evidence_sha256=evidence.sha256 "
            "ORDER BY history.version DESC LIMIT 1"
        ).fetchone()
        event = json.loads(raw)
        assert event["event"] == "accepted"
        event["receipt_digest"] = "f" * 64
        updated = canonical(event)
        new_hash = digest(event)
        db.execute("INSERT INTO evidence (sha256, json_bytes) VALUES (?, ?)", (new_hash, updated))
        db.execute("UPDATE history SET evidence_sha256=? WHERE evidence_sha256=?", (new_hash, old_hash))
        db.execute("DELETE FROM evidence WHERE sha256=?", (old_hash,))
    restarted = OperationsLifecycle(lifecycle._checkout_root, lifecycle._state_dir)
    with pytest.raises(RunIntegrityError):
        restarted.status(state["run_id"])


def test_exact_redelivery_idempotent_after_restart(lifecycle, monkeypatch):
    state = admitted(lifecycle)
    first = assigned(lifecycle, state)
    calls = []
    evaluator = quality.evaluate

    def counted(stage):
        calls.append(stage)
        return evaluator(stage)

    monkeypatch.setattr(quality, "evaluate", counted)
    result, receipt, after_first = accepted(lifecycle, first)
    assert calls == [SENTINEL]
    assert lifecycle.accept_return(state["run_id"], result) == receipt
    assert lifecycle.status(state["run_id"]) == after_first
    assert calls == [SENTINEL]
    restarted = OperationsLifecycle(lifecycle._checkout_root, lifecycle._state_dir)
    assert restarted.accept_return(state["run_id"], result) == receipt
    assert restarted.status(state["run_id"]) == after_first
    second = assigned(restarted, after_first)
    _, _, finished = accepted(restarted, second)
    assert calls == [SENTINEL, SPLUNK]
    assert restarted.accept_return(state["run_id"], result) == receipt
    assert restarted.status(state["run_id"]) == finished
    assert calls == [SENTINEL, SPLUNK]


def test_conflicting_redelivery_rejected(lifecycle):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result, receipt, after_first = accepted(lifecycle, assignment)
    changed = copy.deepcopy(result)
    changed["report"]["metrics"]["total_cases"] += 1
    changed["report_sha256"] = digest(changed["report"])
    with pytest.raises((RunIntegrityError, RunConflict)):
        lifecycle.accept_return(state["run_id"], changed)
    assert lifecycle.status(state["run_id"]) == after_first
    # Python considers 2 and 2.0 equal, but the typed JSON return is different.
    wrong_type = copy.deepcopy(result)
    wrong_type["claim_version"] = float(result["claim_version"])
    with pytest.raises((RunIntegrityError, RunConflict)):
        lifecycle.accept_return(state["run_id"], wrong_type)
    assert lifecycle.status(state["run_id"]) == after_first
    assert lifecycle.accept_return(state["run_id"], result) == receipt


def test_concurrent_return_one_acceptance(lifecycle):
    state = admitted(lifecycle)
    assignment = assigned(lifecycle, state)
    result = produced(assignment)
    claimed = lifecycle.status(state["run_id"])
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(lifecycle.accept_return, state["run_id"], result) for _ in range(2)]
        receipts = [future.result() for future in futures]
    assert receipts[0] == receipts[1]
    after = lifecycle.status(state["run_id"])
    assert after["version"] == claimed["version"] + 1
    assert after["receipts"] == [receipts[0]]
    assert after["totals"] == {key: receipts[0]["metrics"][key] for key in ORACLE}


def test_cancelled_and_superseded_returns_rejected(lifecycle):
    state = admitted(lifecycle)
    first = assigned(lifecycle, state)
    late = produced(first)
    evaluating = lifecycle.status(state["run_id"])
    cancelled = lifecycle.cancel(state["run_id"], evaluating["version"])
    with pytest.raises((RunConflict, RunIntegrityError)):
        lifecycle.accept_return(state["run_id"], late)
    assert lifecycle.status(state["run_id"]) == cancelled

    separate = admitted(lifecycle, "superseded-assignment")
    old = assigned(lifecycle, separate)
    stale = produced(old)
    evaluating = lifecycle.status(separate["run_id"])
    recovered = lifecycle.recover(separate["run_id"], evaluating["version"])
    new = assigned(lifecycle, recovered)
    assert new["assignment_id"] != old["assignment_id"]
    with pytest.raises((RunConflict, RunIntegrityError)):
        lifecycle.accept_return(separate["run_id"], stale)
    assert lifecycle.assignment(separate["run_id"]) == new


@pytest.mark.parametrize("first,second", [(cli, mcp), (mcp, cli)])
def test_cross_transport_restart_receipts(headless_operator, first, second):
    initial = start(headless_operator, request_id=f"restart-{first.__name__}", via=first)
    sentinel = change(headless_operator, "advance", initial, via=first)
    assert [receipt["rule_id"] for receipt in sentinel["receipts"]] == [SENTINEL]
    receipt = sentinel["receipts"][0]
    assert len(receipt["assignment_id"]) == 64
    assert len(receipt["report_sha256"]) == 64
    resumed = change(headless_operator, "resume", sentinel, via=second)
    assert resumed["receipts"][0] == receipt
    assert resumed["receipts"][1]["assignment_id"] != receipt["assignment_id"]
    assert_oracle(resumed)
    assert change(headless_operator, "status", resumed, via=first) == resumed
    assert change(headless_operator, "status", resumed, via=second) == resumed


def test_installed_wheel_assignments(headless_operator, tmp_path):
    uv = shutil.which("uv")
    assert uv, "installed-wheel acceptance requires uv"
    source = Path(__file__).resolve().parents[1]
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    built = run(
        headless_operator, [uv, "build", "--wheel", "--offline", "--out-dir", str(wheelhouse), str(source)], timeout=120
    )
    assert built.returncode == 0, built.stderr
    venv = tmp_path / "installed"
    created = run(headless_operator, [headless_operator["python"], "-m", "venv", str(venv)], timeout=60)
    assert created.returncode == 0, created.stderr
    python = venv / "bin/python"
    (wheel,) = wheelhouse.glob("cops-*.whl")
    installed = run(
        headless_operator,
        [uv, "pip", "install", "--python", str(python), "--no-deps", "--offline", str(wheel)],
        timeout=60,
    )
    assert installed.returncode == 0, installed.stderr
    wheel_operator = {
        **headless_operator,
        "entry": [str(venv / "bin/cops")],
        "python": str(python),
        "env": {
            key: value for key, value in headless_operator["env"].items() if key not in {"PYTHONPATH", "PYTHONHOME"}
        },
    }
    package_path = run(wheel_operator, [str(python), "-c", "import cops; print(cops.__file__)"])
    assert package_path.returncode == 0, package_path.stderr
    assert Path(package_path.stdout.strip()).is_relative_to(venv)
    initial = start(wheel_operator, "installed-assignment", via=cli)
    sentinel = change(wheel_operator, "advance", initial, via=cli)
    assert sentinel["receipts"][0]["assignment_id"]
    finished = change(wheel_operator, "resume", sentinel, via=mcp)
    assert_oracle(finished)
    assert all(receipt["assignment_id"] and receipt["report_sha256"] for receipt in finished["receipts"])
    assert change(wheel_operator, "status", finished, via=cli) == finished
