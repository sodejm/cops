"""Closed adapter for the offline Security Logging Advisor workbench."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from cops.catalog import ROOT
from cops.evidence.canonical import canonical, digest
from cops.evidence.filesystem import open_directory_no_symlinks
from cops.orchestration_store import RunIntegrityError
from cops.routing.handoff import MissingCapabilityError, _resolve_workflow_target

OPERATION = "security-logging-review"
SELECTION = {"specialist": "cops-logging-architect", "workbench": "security-logging-advisor"}
STAGES = ("repository-context", "logging-recommendations")
ACTOR = "security-logging"
EVIDENCE_SCOPE = "supplied local repository; bounded static scan; analyst review required; network denied"

_PACKAGE = ROOT / "plugins" / "logging-telemetry" / SELECTION["workbench"]
_COLLECTOR = _PACKAGE / "skills/repository-context/scripts/collect-repository-context.py"
_MANIFEST = _PACKAGE / "scripts/playback/manifest.json"
_MAX_DIRS = 512
_MAX_FILES = 2048
_MAX_OUTPUT = 2 * 1024 * 1024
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
    "routing/catalog.py",
    "routing/classifier.py",
    "routing/handoff.py",
    "routing/models.py",
)
_COLLECTOR_REQUIRED = {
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
_OFFLINE_RUNNER = """\
import runpy
import sys
def deny(event, args):
    if event.startswith(("socket.", "http.client.", "urllib.")):
        raise RuntimeError("network access denied")
sys.addaudithook(deny)
script = sys.argv[1]
sys.argv = [script, *sys.argv[2:]]
runpy.run_path(script, run_name="__main__")
"""


class EvaluationFailed(Exception):
    """The bounded local collector failed before returning valid evidence."""

    code = "evaluation_failed"


def supports_request(request_text: str) -> bool:
    """Match only an explicit security-logging request."""
    lowered = request_text.casefold()
    return any(term in lowered for term in ("security log", "security logging", "audit log", "telemetry"))


def _regular_file(path: Path) -> Path:
    descriptor = open_directory_no_symlinks(path.parent)
    try:
        if not stat.S_ISREG(os.stat(path.name, dir_fd=descriptor, follow_symlinks=False).st_mode):
            raise RunIntegrityError("packaged input must be a regular file")
    finally:
        os.close(descriptor)
    return path


def snapshot_sha256() -> str:
    """Bind durable runs to the adapter, registration, skills, and collector."""
    source = Path(__file__).resolve().parent
    try:
        paths = {
            **{f"runtime/{name}": source / name for name in _RUNTIME_FILES},
            "registration/agents": ROOT / "agents/registry.json",
            "registration/plugins": ROOT / "catalog/plugins.json",
            "registration/capabilities": ROOT / "catalog/capabilities.json",
            "registration/handoff-schema": ROOT / "catalog/schemas/specialist-handoff.schema.json",
            "registration/package": _PACKAGE / "package.json",
            "skill/repository-context": _PACKAGE / "skills/repository-context/SKILL.md",
            "skill/logging-recommendations": _PACKAGE / "skills/logging-recommendations/SKILL.md",
            "collector": _COLLECTOR,
            "playback": _PACKAGE / "scripts/run_playback.py",
            "manifest": _MANIFEST,
        }
        return digest(
            {name: hashlib.sha256(_regular_file(path).read_bytes()).hexdigest() for name, path in paths.items()}
        )
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("operation runtime snapshot is unavailable") from error


def admit_package(request_text: str) -> None:
    """Resolve both declared workbench stages to their shipped implementations."""
    if not supports_request(request_text):
        raise RunIntegrityError("request does not select the security logging operation")
    try:
        for stage in STAGES:
            resolved = _resolve_workflow_target(
                {"skill_id": stage, "capability_id": SELECTION["specialist"]},
                SELECTION["specialist"],
                registry_path=ROOT / "agents/registry.json",
            )
            expected = f"plugins/logging-telemetry/{SELECTION['workbench']}/skills/{stage}/SKILL.md"
            if resolved["implementation"] != expected:
                raise RunIntegrityError("registered logging skill changed")
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("registered workbench could not be verified") from error


def _strict_json(raw: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    if not raw or len(raw) > _MAX_OUTPUT:
        raise ValueError("collector output size is invalid")
    value = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid constant {value}")),
    )
    if not isinstance(value, dict) or set(value) != _COLLECTOR_REQUIRED:
        raise ValueError("collector output fields are invalid")
    return value


def _run_offline_script(script: Path, arguments: list[str], cwd: Path, timeout: int = 30) -> bytes:
    """Run a local script with an audit-hook network fence and bounded output."""
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-c", _OFFLINE_RUNNER, str(script), *arguments],
            cwd=cwd,
            env={"PATH": os.defpath, "LC_ALL": "C", "LANG": "C"},
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise EvaluationFailed("local collector failed") from error
    if result.returncode or len(result.stdout) > _MAX_OUTPUT or len(result.stderr) > _MAX_OUTPUT:
        raise EvaluationFailed("local collector failed")
    return result.stdout


def _collect(checkout_root: Path) -> dict[str, Any]:
    try:
        root = checkout_root.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("checkout is not a directory")
        report = _strict_json(
            _run_offline_script(
                _COLLECTOR,
                ["--max-dirs", str(_MAX_DIRS), "--max-files", str(_MAX_FILES), str(root)],
                root,
            )
        )
        if (
            Path(report["repository_path"]).resolve() != root
            or report["coverage"] not in {"complete", "partial"}
            or type(report["incomplete_coverage"]) is not bool
            or type(report["scanned_files_count"]) is not int
            or type(report["scanned_directories_count"]) is not int
            or report["scanned_files_count"] < 0
            or report["scanned_directories_count"] < 0
            or not isinstance(report["secrets_findings"], list)
            or not isinstance(report["skipped_files"], list)
        ):
            raise ValueError("collector output values are invalid")
        return report
    except EvaluationFailed:
        raise
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("repository evidence could not be collected") from error


def _semantic(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _semantic(item) for key, item in sorted(value.items())}
    if isinstance(value, list):
        items = [_semantic(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")))
    return value


def _context(report: dict[str, Any]) -> dict[str, Any]:
    context_sha256 = hashlib.sha256(
        json.dumps(_semantic(report), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return {
        "context_sha256": context_sha256,
        "coverage": report["coverage"],
        "incomplete_coverage": report["incomplete_coverage"],
        "partial_scan_notice": report["partial_scan_notice"],
        "scanned_files_count": report["scanned_files_count"],
        "scanned_directories_count": report["scanned_directories_count"],
        "skipped_files_count": len(report["skipped_files"]),
        "secrets_findings_count": len(report["secrets_findings"]),
        "languages": _semantic(report["languages"]),
        "frameworks_and_libraries": _semantic(report["frameworks_and_libraries"]),
        "databases": _semantic(report["databases"]),
        "identity_and_auth": _semantic(report["identity_and_auth"]),
        "iac_and_cloud": _semantic(report["iac_and_cloud"]),
        "cicd": _semantic(report["cicd"]),
        "network_access": "denied",
    }


def input_fingerprint(checkout_root: Path) -> str:
    """Fingerprint the semantic bounded scan of the supplied local checkout."""
    return _context(_collect(checkout_root))["context_sha256"]


def assignment_for(
    run_id: str,
    policy_sha256: str,
    claim_version: int,
    stage: str,
    input_sha256: str,
    snapshot: str,
    checkout_root: Path,
) -> dict[str, Any]:
    """Derive one stage assignment from current bounded local evidence."""
    try:
        if stage not in STAGES or type(claim_version) is not int or claim_version < 2:
            raise ValueError("invalid assignment stage or version")
        context = _context(_collect(checkout_root))
        if context["context_sha256"] != input_sha256:
            raise RunIntegrityError("repository evidence changed")
        resolved = _resolve_workflow_target(
            {"skill_id": stage, "capability_id": SELECTION["specialist"]},
            SELECTION["specialist"],
            registry_path=ROOT / "agents/registry.json",
        )
        target = {
            "specialist_id": SELECTION["specialist"],
            "plugin_id": SELECTION["workbench"],
            "skill_id": stage,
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
            "snapshot_sha256": snapshot,
            "target": target,
            "repository_context": context,
            "completion": "Return this exact offline evidence stage; recommendations remain analyst-authored.",
        }
        return {**body, "assignment_id": digest(["cops.security-logging-assignment/v1", body])}
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("specialist assignment could not be verified") from error


def _stage_report(assignment: dict[str, Any]) -> dict[str, Any]:
    context = assignment["repository_context"]
    if assignment["stage"] == STAGES[0]:
        return {"kind": "repository-context", "repository_context": context}
    manifest = json.loads(_regular_file(_MANIFEST).read_bytes())
    return {
        "kind": "logging-recommendation-inputs",
        "repository_context_sha256": context["context_sha256"],
        "required_headings": manifest["required_headings"],
        "required_fields": manifest["required_fields"],
        "recommendation_status": "not_generated",
        "review_required": True,
        "clarifications_required": [
            "deployment environments and data classifications",
            "retention, cost, and SIEM constraints",
            "acceptable sensitive-data handling and redaction",
        ],
        "network_access": "denied",
    }


def execute_assignment(assignment: dict[str, Any], checkout_root: Path) -> dict[str, Any]:
    """Revalidate and return only deterministic offline stage evidence."""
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
            ["cops.security-logging-receipt/v1", assignment["assignment_id"], expected["report_sha256"], report],
            max_bytes=65536,
        )
        context = assignment["repository_context"]
        return {
            "rule_id": assignment["stage"],
            "assignment_id": assignment["assignment_id"],
            "report_sha256": expected["report_sha256"],
            "receipt_digest": receipt_digest,
            "metrics": {
                "scanned_files_count": context["scanned_files_count"],
                "scanned_directories_count": context["scanned_directories_count"],
                "skipped_files_count": context["skipped_files_count"],
            },
            "coverage": context["coverage"],
            "recommendation_status": report.get("recommendation_status", "not_applicable"),
        }
    except _CONTRACT_ERRORS as error:
        raise RunIntegrityError("saved logging report could not be verified") from error


def totals(receipts: list[dict[str, Any]]) -> dict[str, int]:
    if not receipts:
        return {"scanned_files_count": 0, "scanned_directories_count": 0, "skipped_files_count": 0}
    return dict(receipts[-1]["metrics"])


def state_summary(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    stable = [{"stage": item["rule_id"], "report_sha256": item["report_sha256"]} for item in receipts]
    return {
        "receipt_count": len(receipts),
        "receipt_set_sha256": digest(["cops.security-logging-receipts/v1", stable]),
    }
