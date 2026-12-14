"""Operator-only, digest-bound retirement of durable offline run state."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from cops.operations_lifecycle import (
    _ADAPTER_BY_OPERATION,
    INSTALLATION_ROOT,
    OperationsLifecycleError,
    _delegation_replay,
    _offline_config,
    _offline_snapshot,
    _replay_offline_run,
    _verified_state,
)
from cops.orchestration_store import RunStore, RunStoreError
from cops.triad_workflow import TriadWorkflow

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _before(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value:
        raise ValueError("--before must be an RFC3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("--before must be an RFC3339 timestamp") from error
    if parsed.tzinfo is None:
        raise ValueError("--before must include a timezone")
    utc = parsed.astimezone(UTC)
    return utc.isoformat().replace("+00:00", "Z"), int(utc.timestamp() * 1_000_000_000)


def _classify(store: RunStore, reservation: dict[str, Any]) -> tuple[str, bool, bool, int]:
    request = reservation["request_id"]
    run_id = reservation["run_id"]
    scoped = RunStore(store.state_root, store.checkout_dir, reservation["snapshot_sha256"])
    if request.startswith("offline:"):
        state, _request, run, _claim = _replay_offline_run(scoped, scoped.read_run(run_id))
        name = state["state"]
        return name, name in {"succeeded", "failed", "cancelled"}, name == "queued", run["version"]
    if request.startswith("delegation:"):
        state, _request, _response = _delegation_replay(scoped, run_id)
        name = state["state"]
        return name, name == "accepted", name == "prepared", state["version"]
    run = scoped.read_run(run_id)
    try:
        first = json.loads(run["evidence"][0]["json"])
    except (IndexError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise OperationsLifecycleError("unsupported_retention_surface") from error
    if isinstance(first, dict) and first.get("event") == "admitted":
        policy = first.get("policy")
        operation = policy.get("operation") if isinstance(policy, dict) else None
        adapter = _ADAPTER_BY_OPERATION.get(operation) if isinstance(operation, str) else None
        if adapter is None:
            raise OperationsLifecycleError("unsupported_retention_surface")
        state = _verified_state(adapter, scoped, run, scoped.checkout_dir)
        name = state["status"]
        return name, name in {"completed", "cancelled", "budget_exhausted"}, False, run["version"]
    if isinstance(first, dict) and first.get("schema_version") == "cops.triad-policy/v1":
        state = TriadWorkflow(scoped).resume(run_id)
        name = state["status"]
        return name, name in {"complete", "escalated"}, False, run["version"]
    raise OperationsLifecycleError("unsupported_retention_surface")


def build_plan(
    store: RunStore,
    before: str,
    abandon_runs: list[str] | tuple[str, ...],
    *,
    classifier: Callable[[RunStore, dict[str, Any]], tuple[str, bool, bool, int]] = _classify,
) -> dict[str, Any]:
    """Verify saved state and return an immutable operator review plan."""

    canonical_before, before_ns = _before(before)
    abandon = sorted(set(abandon_runs))
    eligible: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    for reservation in store.reservation_records():
        if reservation["retention_state"] == "deleting":
            blocked.append(
                {
                    "request_id": reservation["request_id"],
                    "run_id": reservation["run_id"],
                    "reason": "recovery_requires_original_digest",
                }
            )
            continue
        try:
            state, terminal, abandonable, version = classifier(store, reservation)
        except OperationsLifecycleError, RunStoreError:
            blocked.append(
                {
                    "request_id": reservation["request_id"],
                    "run_id": reservation["run_id"],
                    "reason": "verification_failed",
                }
            )
            continue
        old_enough = reservation["created_at_ns"] < before_ns
        named = reservation["run_id"] in abandon
        item = {
            "request_id": reservation["request_id"],
            "run_id": reservation["run_id"],
            "created_at_ns": reservation["created_at_ns"],
            "state": state,
            "version": version,
        }
        if old_enough and (terminal or (named and abandonable)):
            eligible.append({**item, "reason": "terminal" if terminal else "guarded_abandonment"})
        else:
            reason = "newer_than_cutoff" if not old_enough else "active_run"
            blocked.append({**item, "reason": reason})
    body = {
        "schema_version": "cops.retention-plan/v1",
        "before": canonical_before,
        "abandon_runs": abandon,
        "eligible": eligible,
        "blocked": blocked,
    }
    return {**body, "plan_digest": hashlib.sha256(_canonical(body)).hexdigest()}


def retire(before: str, apply_digest: str | None, abandon_runs: list[str]) -> dict[str, Any]:
    snapshot = _offline_snapshot()
    store = RunStore(_offline_config(), INSTALLATION_ROOT, snapshot)
    if apply_digest is not None and _DIGEST.fullmatch(apply_digest) is not None:
        progress = store.retirement_progress(apply_digest)
        if progress["pending"]:
            store.retire_reservations(apply_digest, progress["pending"])
            progress = store.retirement_progress(apply_digest)
        if progress["retired"]:
            return {
                "schema_version": "cops.retention-recovery/v1",
                "plan_digest": apply_digest,
                "applied": True,
                "recovered": True,
                "retired": progress["retired"],
                "retirement_digest": apply_digest,
            }
    plan = build_plan(store, before, abandon_runs)
    if apply_digest is None:
        return {**plan, "applied": False}
    if _DIGEST.fullmatch(apply_digest) is None or apply_digest != plan["plan_digest"]:
        raise ValueError("--apply must equal the current dry-run plan digest")
    result = store.retire_reservations(apply_digest, plan["eligible"])
    return {**plan, "applied": True, **result}


def command_retire(before: str, apply_digest: str | None, abandon_runs: list[str]) -> int:
    try:
        result = retire(before, apply_digest, abandon_runs)
    except (OperationsLifecycleError, RunStoreError, ValueError) as error:
        print(
            json.dumps(
                {"ok": False, "error": {"code": getattr(error, "code", "invalid_retention_request")}}, sort_keys=True
            )
        )
        return 1
    print(json.dumps({"ok": True, "result": result}, sort_keys=True))
    return 0
