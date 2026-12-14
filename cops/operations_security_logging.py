"""Closed adapter for the offline Security Logging Advisor workbench."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from cops.catalog import ROOT
from cops.evidence.canonical import canonical, digest
from cops.evidence.filesystem import open_directory_no_symlinks
from cops.orchestration_store import RunIntegrityError
from cops.pack_assets.logging.recommend import draft
from cops.routing.handoff import MissingCapabilityError, _resolve_workflow_target

OPERATION = "logging-recommendations"
SELECTION = {"specialist": "cops-logging-architect", "workbench": "security-logging-advisor"}
STAGES = ("complete-context", "partial-context")
CLAIM_LIMIT = 3
ACTOR = "security-logging"
EVIDENCE_SCOPE = "two packaged synthetic contexts; deterministic draft; analyst review required; network denied"

_PACKAGE = ROOT / "plugins" / "logging-telemetry" / SELECTION["workbench"]
_CONTEXT_DIRECTORY = _PACKAGE / "scripts/playback/contexts"
_CONTEXTS = {stage: _CONTEXT_DIRECTORY / f"{stage}.json" for stage in STAGES}
_EXPECTED_RECOMMENDATIONS = ("LOG-BASELINE", "LOG-DIAGNOSTICS", "LOG-WEB", "LOG-CLOUD")
_MAX_CONTEXT_BYTES = 64 * 1024
_MAX_RUNTIME_FILE_BYTES = 1024 * 1024
_CONTRACT_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, MissingCapabilityError)
_RUNTIME_FILES = (
    "catalog.py",
    "evidence/canonical.py",
    "evidence/filesystem.py",
    "operations.py",
    "operations_detection_quality.py",
    "operations_lifecycle.py",
    "operations_security_logging.py",
    "orchestration_store.py",
    "pack_assets/logging/recommend.py",
    "routing/catalog.py",
    "routing/classifier.py",
    "routing/handoff.py",
    "routing/models.py",
)
_CONTEXT_FIELDS = {
    "repository_path",
    "languages",
    "frameworks_and_libraries",
    "databases",
    "identity_and_auth",
    "iac_and_cloud",
    "cicd",
    "secrets_findings",
    "scanned_files_count",
    "scanned_directories_count",
    "coverage",
    "incomplete_coverage",
    "partial_scan_notice",
    "skipped_files",
}


class EvaluationFailed(Exception):
    """The bounded local evaluator failed before returning valid evidence."""

    code = "evaluation_failed"


def supports_request(request_text: str) -> bool:
    """Match ordinary requests to review bundled logging examples."""
    lowered = request_text.casefold()
    return (
        "log" in lowered
        and any(term in lowered for term in ("review", "recommend"))
        and any(term in lowered for term in ("bundled", "example", "security", "production"))
    )


def _regular_file(path: Path, max_bytes: int = _MAX_CONTEXT_BYTES) -> Path:
    descriptor = open_directory_no_symlinks(path.parent)
    try:
        metadata = os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
            raise RunIntegrityError("packaged input must be a bounded regular file")
    finally:
        os.close(descriptor)
    return path


def _strict_json(path: Path) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    value = json.loads(
        _regular_file(path).read_text(encoding="utf-8"),
        object_pairs_hook=pairs,
        parse_constant=lambda item: (_ for _ in ()).throw(ValueError(f"invalid constant {item}")),
    )
    if not isinstance(value, dict) or set(value) != _CONTEXT_FIELDS:
        raise ValueError("context fields are invalid")
    return value


def _validate_context(stage: str, context: dict[str, Any]) -> dict[str, Any]:
    expected_partial = stage == "partial-context"
    if (
        context["repository_path"] != f"synthetic://{stage}"
        or context["coverage"] != ("partial" if expected_partial else "complete")
        or context["incomplete_coverage"] is not expected_partial
        or type(context["scanned_files_count"]) is not int
        or type(context["scanned_directories_count"]) is not int
        or context["scanned_files_count"] < 0
        or context["scanned_directories_count"] < 0
        or not isinstance(context["languages"], dict)
        or not isinstance(context["frameworks_and_libraries"], list)
        or not isinstance(context["iac_and_cloud"], list)
        or not isinstance(context["secrets_findings"], list)
        or not isinstance(context["skipped_files"], list)
        or (expected_partial and not isinstance(context["partial_scan_notice"], str))
        or (not expected_partial and context["partial_scan_notice"] is not None)
        or len(context["skipped_files"]) != (1 if expected_partial else 0)
    ):
        raise ValueError("context values are invalid")
    report = draft(context, "production")
    if (
        report.get("status") != "draft_requires_analyst_review"
        or tuple(item.get("id") for item in report.get("prioritized_logging_recommendations", []))
        != _EXPECTED_RECOMMENDATIONS
        or any(
            item.get("example_config", {}).get("debug_enabled_by_default") is not False
            for item in report["prioritized_logging_recommendations"]
        )
    ):
        raise ValueError("context does not produce the fixed recommendation set")
    return context


def _context(stage: str) -> dict[str, Any]:
    try:
        return _validate_context(stage, _strict_json(_CONTEXTS[stage]))
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("packaged logging context could not be verified") from error


def _context_digest(stage: str) -> str:
    return digest(_context(stage))


def snapshot_sha256() -> str:
    """Bind durable runs to the adapter, registration, skill, engine, and contexts."""
    source = Path(__file__).resolve().parent
    try:
        paths = {
            **{f"runtime/{name}": source / name for name in _RUNTIME_FILES},
            "registration/agents": ROOT / "agents/registry.json",
            "registration/plugins": ROOT / "catalog/plugins.json",
            "registration/capabilities": ROOT / "catalog/capabilities.json",
            "registration/handoff-schema": ROOT / "catalog/schemas/specialist-handoff.schema.json",
            "registration/package": _PACKAGE / "package.json",
            "skill/logging-recommendations": _PACKAGE / "skills/logging-recommendations/SKILL.md",
            **{f"context/{stage}": path for stage, path in _CONTEXTS.items()},
        }
        return digest(
            {
                name: hashlib.sha256(_regular_file(path, _MAX_RUNTIME_FILE_BYTES).read_bytes()).hexdigest()
                for name, path in paths.items()
            }
        )
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("operation runtime snapshot is unavailable") from error


def admit_package(request_text: str) -> None:
    """Resolve the registered skill and validate both immutable packaged contexts."""
    if not supports_request(request_text):
        raise RunIntegrityError("request does not select the security logging operation")
    try:
        resolved = _resolve_workflow_target(
            {"skill_id": "logging-recommendations", "capability_id": SELECTION["specialist"]},
            SELECTION["specialist"],
            registry_path=ROOT / "agents/registry.json",
        )
        expected = f"plugins/logging-telemetry/{SELECTION['workbench']}/skills/logging-recommendations/SKILL.md"
        if resolved["implementation"] != expected:
            raise RunIntegrityError("registered logging skill changed")
        for stage in STAGES:
            _context(stage)
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("registered workbench could not be verified") from error


def input_fingerprint(_checkout_root: Path) -> str:
    """Fingerprint the semantic contents of the two immutable packaged inputs."""
    return digest({stage: _context(stage) for stage in STAGES})


def assignment_for(
    run_id: str,
    policy_sha256: str,
    claim_version: int,
    stage: str,
    input_sha256: str,
    snapshot: str,
    checkout_root: Path,
) -> dict[str, Any]:
    """Derive one stage assignment from a packaged logging context."""
    del checkout_root
    try:
        if stage not in STAGES or type(claim_version) is not int or claim_version < 2:
            raise ValueError("invalid assignment stage or version")
        if input_sha256 != input_fingerprint(Path(".")):
            raise RunIntegrityError("packaged logging evidence changed")
        context = _context(stage)
        resolved = _resolve_workflow_target(
            {"skill_id": "logging-recommendations", "capability_id": SELECTION["specialist"]},
            SELECTION["specialist"],
            registry_path=ROOT / "agents/registry.json",
        )
        target = {
            "specialist_id": SELECTION["specialist"],
            "plugin_id": SELECTION["workbench"],
            "skill_id": "logging-recommendations",
            "category": "logging-telemetry",
            "implementation": resolved["implementation"],
            "implementation_digest": resolved["implementation_digest"],
        }
        body = {
            "schema_version": "cops.security-logging-assignment/v1",
            "operation": OPERATION,
            "run_id": run_id,
            "stage": stage,
            "claim_version": claim_version,
            "policy_sha256": policy_sha256,
            "input_sha256": input_sha256,
            "context_sha256": _context_digest(stage),
            "snapshot_sha256": snapshot,
            "target": target,
            "repository_context": context,
            "completion": "Return the deterministic production draft for analyst review; do not execute changes.",
        }
        return {**body, "assignment_id": digest(["cops.security-logging-assignment/v1", body])}
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("specialist assignment could not be verified") from error


def _stage_report(assignment: dict[str, Any]) -> dict[str, Any]:
    context = assignment["repository_context"]
    recommendation_report = draft(context, "production")
    gap = []
    if context["incomplete_coverage"]:
        gap.append(
            {
                "finding_id": "LOG-COVERAGE-PARTIAL",
                "status": "incomplete",
                "detail": context["partial_scan_notice"],
            }
        )
    return {
        "schema_version": "cops.security-logging-report/v1",
        "stage": assignment["stage"],
        "context_sha256": assignment["context_sha256"],
        "coverage": context["coverage"],
        "coverage_findings": gap,
        "production_debugging_enabled": False,
        "analyst_review_required": True,
        "network_access": "denied",
        "recommendation_report": recommendation_report,
    }


def execute_assignment(assignment: dict[str, Any], checkout_root: Path) -> dict[str, Any]:
    """Revalidate and return deterministic packaged recommendation evidence."""
    try:
        expected = assignment_for(
            assignment["run_id"],
            assignment["policy_sha256"],
            assignment["claim_version"],
            assignment["stage"],
            assignment["input_sha256"],
            assignment["snapshot_sha256"],
            checkout_root,
        )
        if canonical(assignment) != canonical(expected) or snapshot_sha256() != assignment["snapshot_sha256"]:
            raise RunIntegrityError("assignment binding changed")
        report = _stage_report(assignment)
        return {
            "schema_version": "cops.security-logging-return/v1",
            "assignment_id": assignment["assignment_id"],
            "run_id": assignment["run_id"],
            "stage": assignment["stage"],
            "claim_version": assignment["claim_version"],
            "policy_sha256": assignment["policy_sha256"],
            "binding": dict(assignment["target"]),
            "report": report,
            "report_sha256": digest(report),
        }
    except EvaluationFailed:
        raise
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("assignment execution failed verification") from error


def verified_receipt(assignment: dict[str, Any], producer_return: dict[str, Any]) -> dict[str, Any]:
    """Verify a return against its persisted assignment and deterministic report."""
    try:
        report = _stage_report(assignment)
        expected = {
            "schema_version": "cops.security-logging-return/v1",
            "assignment_id": assignment["assignment_id"],
            "run_id": assignment["run_id"],
            "stage": assignment["stage"],
            "claim_version": assignment["claim_version"],
            "policy_sha256": assignment["policy_sha256"],
            "binding": assignment["target"],
            "report": report,
            "report_sha256": digest(report),
        }
        if canonical(producer_return, max_bytes=65536, max_depth=16) != canonical(
            expected, max_bytes=65536, max_depth=16
        ):
            raise RunIntegrityError("specialist return binding changed")
        receipt_digest = digest(
            ["cops.security-logging-receipt/v1", assignment["stage"], expected["report_sha256"], report],
            max_bytes=65536,
        )
        context = assignment["repository_context"]
        return {
            "rule_id": assignment["stage"],
            "assignment_id": assignment["assignment_id"],
            "report_sha256": expected["report_sha256"],
            "receipt_digest": receipt_digest,
            "report": report,
            "metrics": {
                "scanned_files_count": context["scanned_files_count"],
                "scanned_directories_count": context["scanned_directories_count"],
                "skipped_files_count": len(context["skipped_files"]),
            },
            "coverage": context["coverage"],
            "recommendation_status": report["recommendation_report"]["status"],
        }
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("saved logging report could not be verified") from error


def totals(receipts: list[dict[str, Any]]) -> dict[str, int]:
    return {
        key: sum(receipt["metrics"][key] for receipt in receipts)
        for key in ("scanned_files_count", "scanned_directories_count", "skipped_files_count")
    }


def state_summary(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    stable = [
        {"stage": item["rule_id"], "report_sha256": item["report_sha256"], "receipt_digest": item["receipt_digest"]}
        for item in receipts
    ]
    return {
        "receipt_count": len(receipts),
        "receipt_set_sha256": digest(["cops.security-logging-receipts/v1", stable]),
    }
