"""Packaged inputs and receipt verification for the headless Detection Quality review."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

from cops.catalog import ROOT
from cops.evidence.canonical import digest
from cops.evidence.filesystem import open_directory_no_symlinks
from cops.orchestration_store import RunIntegrityError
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
_EVALUATOR_FILES = ("__init__.py", "cli.py", "evaluator.py", "models.py", "reporting.py", "static_analysis.py")
_CONTRACT_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError)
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


def verified_receipt(
    run_id: str,
    policy_sha256: str,
    claim_version: int,
    stage: str,
    report: dict[str, Any],
) -> dict[str, Any]:
    """Recheck the report and bind it to the exact run, policy, stage, and claim."""
    try:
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
            ["cops.detection-quality-receipt/v1", run_id, policy_sha256, claim_version, stage, report],
            max_bytes=65536,
        )
        return {
            "rule_id": stage,
            "platform": platform,
            "receipt_digest": receipt_digest,
            "metrics": metrics,
            "missing_fields": missing_fields,
            "gaps": gaps,
        }
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("saved evaluation report could not be verified") from error
