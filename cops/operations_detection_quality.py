"""Packaged inputs and receipt verification for the headless Detection Quality review."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

from cops.catalog import ROOT
from cops.evidence.canonical import canonical, digest
from cops.evidence.filesystem import open_directory_no_symlinks
from cops.orchestration_store import RunIntegrityError
from cops.routing.handoff import MissingCapabilityError, _resolve_workflow_target
from cops.workflows import detection_quality as pilot

OPERATION = "detection-quality-review"
SELECTION = pilot.SELECTION
STAGES = pilot.STAGES
COUNTS = pilot.COUNTS

_PACKAGE = ROOT / "plugins" / "detection-hunting" / SELECTION["workbench"]
_STAGE_ORACLE = {
    STAGES[0]: ("sentinel_kql", (11, 9, 2, 0, 0), "IPAddress"),
    STAGES[1]: ("splunk_spl", (7, 6, 1, 0, 0), "ScriptBlockText"),
}
# Canonical reports from the fixed, shipped evaluator and synthetic fixtures.
# Replay checks these digests without executing evaluator code or trusting a
# producer-supplied digest. A fixture or evaluator change requires review here.
_REPORT_ORACLE = {
    STAGES[0]: "d31c047e80771d373888a6d4acdbaf1b9b212bf0240d56f721ae78dcbfacaf58",
    STAGES[1]: "06c19ff53717942736f5beb643e5b300cd103edd466fe92d8f209ae7284c165a",
}
_EVALUATOR_FILES = ("__init__.py", "cli.py", "evaluator.py", "models.py", "reporting.py", "static_analysis.py")
_CONTRACT_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, MissingCapabilityError)
_RUNTIME_FILES = (
    "_schema_validation.py",
    "catalog.py",
    "cli.py",
    "evidence/canonical.py",
    "evidence/filesystem.py",
    "operations.py",
    "operations_cli.py",
    "operations_detection_quality.py",
    "operations_lifecycle.py",
    "operations_mcp.py",
    "orchestration_store.py",
    "routing/catalog.py",
    "routing/classifier.py",
    "routing/detection_quality.py",
    "routing/handoff.py",
    "routing/models.py",
    "workflows/detection_quality.py",
)


class EvaluationFailed(Exception):
    """The packaged evaluator failed before delivering a report."""

    code = "evaluation_failed"


def _regular_file(path: Path) -> Path:
    descriptor = open_directory_no_symlinks(path.parent)
    try:
        if not stat.S_ISREG(os.stat(path.name, dir_fd=descriptor, follow_symlinks=False).st_mode):
            raise RunIntegrityError("packaged input must be a regular file")
    finally:
        os.close(descriptor)
    return path


def snapshot_sha256() -> str:
    """Bind current durable state to its runtime and packaged registration."""
    source = Path(__file__).resolve().parent
    try:
        paths = {
            **{f"runtime/{name}": source / name for name in _RUNTIME_FILES},
            "registration/agents": ROOT / "agents/registry.json",
            "registration/plugins": ROOT / "catalog/plugins.json",
            "registration/capabilities": ROOT / "catalog/capabilities.json",
            "registration/handoff-schema": ROOT / "catalog/schemas/specialist-handoff.schema.json",
            "registration/package": _PACKAGE / "package.json",
        }
        return digest(
            {name: hashlib.sha256(_regular_file(path).read_bytes()).hexdigest() for name, path in paths.items()}
        )
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("operation runtime snapshot is unavailable") from error


def admit_package(request_text: str) -> None:
    """Confirm the registry resolves this intent to the fixed shipped workbench."""
    try:
        if pilot.review_package(ROOT, request_text) != _PACKAGE:
            raise RunIntegrityError("registered workbench does not match the fixed operation")
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("registered workbench could not be verified") from error


def input_fingerprint() -> str:
    """Check the actual files consumed by the bundled evaluator and its verifier."""
    try:
        evaluator = _PACKAGE / "detectionquality"
        for path in (
            _PACKAGE / "skills" / SELECTION["skill"] / "SKILL.md",
            _PACKAGE / "schemas/report.schema.json",
            *(evaluator / name for name in _EVALUATOR_FILES),
            *evaluator.glob("*.py"),
            *(_PACKAGE / "rules").glob("*.json"),
            *(_PACKAGE / "fixtures").glob("*.json"),
        ):
            _regular_file(path)
        return pilot.fingerprint(_PACKAGE)
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("packaged input fingerprint is unavailable") from error


def evaluate(stage: str) -> dict[str, Any]:
    """Invoke the existing offline evaluator with the fixed suite identity."""
    if stage not in STAGES:
        raise RunIntegrityError("unexpected evaluation stage")
    try:
        return pilot.evaluate(_PACKAGE, stage)
    except ValueError as error:
        raise RunIntegrityError("evaluator did not produce a valid JSON report") from error
    except (OSError, subprocess.SubprocessError) as error:
        raise EvaluationFailed("packaged evaluator failed") from error


def assignment_for(
    run_id: str, policy_sha256: str, claim_version: int, stage: str, input_sha256: str, snapshot: str
) -> dict[str, Any]:
    """Derive the sole permitted local specialist assignment from installed inputs."""
    try:
        if stage not in STAGES or type(claim_version) is not int or claim_version < 2:
            raise ValueError("invalid assignment stage or version")
        resolved = _resolve_workflow_target(
            {"skill_id": SELECTION["skill"], "capability_id": SELECTION["specialist"]},
            SELECTION["specialist"],
            registry_path=ROOT / "agents/registry.json",
        )
        if resolved["implementation"] != (
            "plugins/detection-hunting/detection-quality-workbench/skills/detection-quality-review/SKILL.md"
        ):
            raise ValueError("unexpected specialist implementation")
        fixture = json.loads(_regular_file(_PACKAGE / "fixtures" / f"{stage}.json").read_bytes())
        cases = fixture["cases"]
        case_ids = [case["case_id"] for case in cases]
        if fixture["target_rule_id"] != stage or not case_ids or len(set(case_ids)) != len(case_ids):
            raise ValueError("invalid assignment cases")
        target = {
            "specialist_id": SELECTION["specialist"],
            "plugin_id": SELECTION["workbench"],
            "skill_id": SELECTION["skill"],
            "category": "detection-hunting",
            "implementation": resolved["implementation"],
            "implementation_digest": resolved["implementation_digest"],
        }
        body = {
            "schema_version": "cops.detection-quality-assignment/v1",
            "operation": OPERATION,
            "run_id": run_id,
            "stage": stage,
            "claim_version": claim_version,
            "policy_sha256": policy_sha256,
            "input_sha256": input_sha256,
            "snapshot_sha256": snapshot,
            "target": target,
            "expected_case_ids": case_ids,
            "completion": "Return the offline report for this exact assignment and fixture order.",
        }
        return {**body, "assignment_id": digest(["cops.detection-quality-assignment/v1", body])}
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("specialist assignment could not be verified") from error


def execute_assignment(assignment: dict[str, Any]) -> dict[str, Any]:
    """Run only the fixed offline evaluator for a verified assignment."""
    try:
        expected = assignment_for(
            assignment["run_id"],
            assignment["policy_sha256"],
            assignment["claim_version"],
            assignment["stage"],
            assignment["input_sha256"],
            assignment["snapshot_sha256"],
        )
        if canonical(assignment) != canonical(expected) or input_fingerprint() != assignment["input_sha256"]:
            raise RunIntegrityError("assignment binding changed")
        if snapshot_sha256() != assignment["snapshot_sha256"]:
            raise RunIntegrityError("assignment snapshot changed")
        report = evaluate(assignment["stage"])
        return {
            "schema_version": "cops.detection-quality-return/v1",
            "assignment_id": assignment["assignment_id"],
            "run_id": assignment["run_id"],
            "stage": assignment["stage"],
            "claim_version": assignment["claim_version"],
            "policy_sha256": assignment["policy_sha256"],
            "binding": dict(assignment["target"]),
            "report": report,
            "report_sha256": digest(report),
        }
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("assignment execution failed verification") from error


def verified_receipt(assignment: dict[str, Any], producer_return: dict[str, Any]) -> dict[str, Any]:
    """Verify a typed return against its persisted assignment and fixed oracle."""
    try:
        expected = {
            "schema_version": "cops.detection-quality-return/v1",
            "assignment_id": assignment["assignment_id"],
            "run_id": assignment["run_id"],
            "stage": assignment["stage"],
            "claim_version": assignment["claim_version"],
            "policy_sha256": assignment["policy_sha256"],
            "binding": assignment["target"],
            "report": producer_return["report"],
            "report_sha256": digest(producer_return["report"]),
        }
        if canonical(producer_return, max_bytes=65536, max_depth=16) != canonical(
            expected, max_bytes=65536, max_depth=16
        ):
            raise RunIntegrityError("specialist return binding changed")
        stage = assignment["stage"]
        if producer_return["report_sha256"] != _REPORT_ORACLE[stage]:
            raise RunIntegrityError("report differs from the fixed synthetic oracle")
        report = producer_return["report"]
        pilot.verify(_PACKAGE, stage, report)
        platform, counts, missing = _STAGE_ORACLE[stage]
        metrics = report["metrics"]
        missing_fields = report["static_checks"]["missing_fields"]
        gaps = [case for case in report["case_results"] if case["outcome_classification"] in pilot.GAPS]
        if (
            report["rule"]["platform"] != platform
            or tuple(metrics[k] for k in COUNTS) != counts
            or metrics["precision_on_labeled_fixtures"] is not None
            or metrics["recall_on_labeled_fixtures"] is not None
            or missing_fields != [missing]
            or any(
                case["actual_match"] is not False
                or case["details"] != f"Required field(s) missing from telemetry events: {[missing]}"
                for case in gaps
            )
        ):
            raise RunIntegrityError("report does not match the fixed synthetic oracle")
        receipt_digest = digest(
            [
                "cops.detection-quality-receipt/v2",
                assignment["assignment_id"],
                producer_return["report_sha256"],
                report,
            ],
            max_bytes=65536,
        )
        return {
            "rule_id": stage,
            "platform": platform,
            "assignment_id": assignment["assignment_id"],
            "report_sha256": producer_return["report_sha256"],
            "receipt_digest": receipt_digest,
            "metrics": metrics,
            "missing_fields": missing_fields,
            "gaps": gaps,
        }
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("saved evaluation report could not be verified") from error
