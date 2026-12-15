"""Operator-only, digest-bound retirement of durable offline run state."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cops import operations as public_operations
from cops import triad_operations as public_triad
from cops.operations_lifecycle import (
    _ADAPTER_BY_OPERATION,
    INSTALLATION_ROOT,
    OperationsLifecycleError,
    _capacity_scope_root,
    _default_state_dir,
    _delegation_replay,
    _offline_config,
    _offline_snapshot,
    _replay,
    _replay_offline_run,
)
from cops.orchestration_store import RunIntegrityError, RunStore, RunStoreError
from cops.triad_workflow import TriadWorkflow

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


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
    offset = utc - _EPOCH
    before_ns = ((offset.days * 86_400 + offset.seconds) * 1_000_000_000) + offset.microseconds * 1_000
    return utc.isoformat().replace("+00:00", "Z"), before_ns


def _verified_saved_operation_state(
    adapter: Any,
    run: dict[str, Any],
    checkout_root: Path,
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Replay authenticated saved inputs without requiring the live runtime snapshot."""

    input_sha256 = policy.get("input_sha256")
    if not isinstance(input_sha256, str) or _DIGEST.fullmatch(input_sha256) is None:
        raise RunIntegrityError("invalid input digest in operation admission")
    return _replay(adapter, run, input_sha256, checkout_root)


def _classify(store: RunStore, reservation: dict[str, Any]) -> tuple[str, bool, bool, int]:
    request = reservation["request_id"]
    run_id = reservation["run_id"]
    scoped = RunStore(
        store.state_root,
        store.checkout_dir,
        reservation["snapshot_sha256"],
        recover_reads=False,
        capacity_root=store._capacity_root,
        capacity_scope=store._capacity_scope,
    )
    run = scoped.read_run(run_id)
    try:
        first_sha256 = run["history"][0]["evidence_sha256"]
        first_raw = next(item["json"] for item in run["evidence"] if item["sha256"] == first_sha256)
        first = json.loads(first_raw)
    except (IndexError, KeyError, StopIteration, TypeError, json.JSONDecodeError) as error:
        raise OperationsLifecycleError("unsupported_retention_surface") from error
    if not isinstance(first, dict):
        raise OperationsLifecycleError("unsupported_retention_surface")
    policy = first.get("policy") if isinstance(first, dict) else None
    policy_schema = policy.get("schema_version") if isinstance(policy, dict) else None
    if first.get("event") == "admitted" and policy_schema == "cops.operation-run-policy/v1":
        state, _request, run, _claim = _replay_offline_run(scoped, scoped.read_run(run_id))
        if not request.startswith("offline:"):
            raise OperationsLifecycleError("run_integrity_error")
        name = state["state"]
        return name, name in {"succeeded", "failed", "cancelled"}, name == "queued", run["version"]
    if first.get("event") == "prepared" and policy_schema == "cops.delegation-policy/v1":
        state, _request, _response = _delegation_replay(scoped, run_id, immutable=True)
        if not request.startswith("delegation:"):
            raise OperationsLifecycleError("delegation_integrity_error")
        name = state["state"]
        return name, name == "accepted", name == "prepared", run["version"]
    if isinstance(first, dict) and first.get("event") == "admitted":
        operation = policy.get("operation") if isinstance(policy, dict) else None
        adapter = _ADAPTER_BY_OPERATION.get(operation) if isinstance(operation, str) else None
        if adapter is None:
            raise OperationsLifecycleError("unsupported_retention_surface")
        state = _verified_saved_operation_state(adapter, run, scoped.checkout_dir, policy)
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

    return _build_plan(store, before, abandon_runs, tuple(store.reservation_records()), classifier=classifier)


def _build_plan(
    store: RunStore,
    before: str,
    abandon_runs: list[str] | tuple[str, ...],
    reservations: tuple[dict[str, Any], ...],
    *,
    classifier: Callable[[RunStore, dict[str, Any]], tuple[str, bool, bool, int]],
) -> dict[str, Any]:
    canonical_before, before_ns = _before(before)
    abandon = sorted(set(abandon_runs))
    eligible: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    for reservation in reservations:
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


def _existing_store(
    state_root: Path,
    checkout: Path,
    snapshot: str,
    *,
    capacity_root: Path,
    capacity_scope: Path,
    imported: bool = False,
) -> RunStore | None:
    """Open an existing checkout namespace without creating state during preview."""

    try:
        os.lstat(state_root)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise RunStoreError("private run storage is unavailable") from error
    store = RunStore(
        state_root,
        checkout,
        snapshot,
        recover_reads=False,
        capacity_root=capacity_root,
        capacity_scope=capacity_scope,
    )
    if imported:
        return store if store.imported_capacity_snapshot() is not None else None
    namespace = store.state_root / store.checkout_key
    try:
        os.lstat(namespace)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise RunStoreError("private run storage is unavailable") from error
    try:
        os.lstat(namespace / "reservations.sqlite3")
    except FileNotFoundError as error:
        raise RunStoreError("private run storage is unavailable") from error
    except OSError as error:
        raise RunStoreError("private run storage is unavailable") from error
    return store


def _operations_snapshot() -> str:
    snapshots = {operation: adapter.snapshot_sha256() for operation, adapter in sorted(_ADAPTER_BY_OPERATION.items())}
    return hashlib.sha256(_canonical(snapshots)).hexdigest()


def _optional_public_state_root(resolver: Callable[[], Path], error_type: type[Exception]) -> Path | None:
    """Skip an absent public-state parent without weakening invalid-path failures."""

    try:
        return resolver()
    except error_type as error:
        configured = os.environ.get("XDG_STATE_HOME")
        if str(error) != "storage_unavailable":
            raise
        if configured is None:
            if sys.platform == "darwin":
                parent = Path.home() / "Library" / "Application Support"
            else:
                parent = Path.home() / ".local" / "state"
        else:
            parent = Path(configured)
            if not configured or not parent.is_absolute() or ".." in parent.parts:
                raise
        try:
            os.lstat(parent)
        except FileNotFoundError:
            return None
        except OSError:
            pass
        raise


def _offline_state_root() -> Path:
    if os.environ.get("COPS_RUNTIME_CONFIG") is None:
        return _default_state_dir() / "offline"
    return _offline_config()


def _retention_stores() -> list[tuple[str, RunStore]]:
    invocation_root = Path.cwd()
    capacity_scope = _capacity_scope_root(invocation_root)
    capacity_root = _default_state_dir()
    offline_root = _offline_state_root()
    offline_snapshot = _offline_snapshot()
    sources = [("offline", offline_root, capacity_scope, offline_snapshot)]
    if capacity_scope != INSTALLATION_ROOT:
        sources.append(("offline-legacy", offline_root, INSTALLATION_ROOT, offline_snapshot))
    operations_root = _optional_public_state_root(public_operations._state_dir, public_operations.OperationError)
    if operations_root is not None:
        operations_snapshot = _operations_snapshot()
        sources.append(("operations", operations_root, capacity_scope, operations_snapshot))
        if capacity_scope in invocation_root.parents:
            sources.append(("operations-legacy", operations_root, invocation_root, operations_snapshot))
    triad_root = _optional_public_state_root(public_triad._state_dir, public_triad.OperationError)
    if triad_root is not None:
        triad_snapshot = public_triad._snapshot_sha256()
        sources.append(("triad", triad_root, capacity_scope, triad_snapshot))
        if capacity_scope in invocation_root.parents:
            sources.append(("triad-legacy", triad_root, invocation_root, triad_snapshot))
    stores: list[tuple[str, RunStore]] = []
    bindings: set[tuple[str, str]] = set()
    for scope, state_root, bound_checkout, snapshot in sources:
        store = _existing_store(
            state_root,
            bound_checkout,
            snapshot,
            capacity_root=capacity_root,
            capacity_scope=capacity_scope,
            imported=scope in {"offline-legacy", "operations-legacy", "triad-legacy"},
        )
        if store is None:
            continue
        binding = (os.path.abspath(store.state_root), store.checkout_key)
        if binding in bindings:
            raise ValueError("retention state scopes overlap")
        bindings.add(binding)
        stores.append((scope, store))
    return stores


def _scoped_plans(
    scope: str, store: RunStore, before: str, abandon_runs: list[str]
) -> list[tuple[RunStore, dict[str, Any]]]:
    records = tuple(store.reservation_records())
    plan = _build_plan(store, before, abandon_runs, records, classifier=_classify)
    snapshots = sorted({record["snapshot_sha256"] for record in records}) or [store.snapshot_sha256]
    snapshot_by_request = {record["request_id"]: record["snapshot_sha256"] for record in records}
    result: list[tuple[RunStore, dict[str, Any]]] = []
    for snapshot in snapshots:
        snapshot_store = RunStore(
            store.state_root,
            store.checkout_dir,
            snapshot,
            recover_reads=False,
            capacity_root=store._capacity_root,
            capacity_scope=store._capacity_scope,
        )
        scoped = scope if len(snapshots) == 1 else f"{scope}:{snapshot[:12]}"
        body = {
            **{key: value for key, value in plan.items() if key not in {"plan_digest", "eligible", "blocked"}},
            "eligible": [item for item in plan["eligible"] if snapshot_by_request[item["request_id"]] == snapshot],
            "blocked": [item for item in plan["blocked"] if snapshot_by_request[item["request_id"]] == snapshot],
            "scope": scoped,
            "checkout_sha256": store.checkout_key,
            "state_root_sha256": hashlib.sha256(os.fsencode(store.state_root)).hexdigest(),
            "snapshot_sha256": snapshot,
        }
        result.append((snapshot_store, {**body, "plan_digest": hashlib.sha256(_canonical(body)).hexdigest()}))
    return result


def retire(before: str, apply_digest: str | None, abandon_runs: list[str]) -> dict[str, Any]:
    stores = _retention_stores()
    if apply_digest is not None:
        stores = [
            (scope, store)
            for scope, store in stores
            if store.preflight_bound_capacity_store(immutable=True, skip_empty_unregistered=True)
        ]
    if apply_digest is not None and _DIGEST.fullmatch(apply_digest) is not None:
        recovery = [(store, store.retirement_progress(apply_digest)) for _scope, store in stores]
        recovery = [(store, progress) for store, progress in recovery if progress["pending"] or progress["retired"]]
        if len(recovery) > 1:
            raise ValueError("--apply digest is ambiguous across state scopes")
        if recovery:
            store, _progress = recovery[0]
            retired = store.recover_retirement(apply_digest)
            return {
                "schema_version": "cops.retention-recovery/v1",
                "plan_digest": apply_digest,
                "applied": True,
                "recovered": True,
                "retired": retired,
                "retirement_digest": apply_digest,
            }
    scoped_plans = [item for scope, store in stores for item in _scoped_plans(scope, store, before, abandon_runs)]
    plans = [plan for _store, plan in scoped_plans]
    if apply_digest is None:
        return {"schema_version": "cops.retention-preview/v1", "plans": plans, "applied": False}
    matches = [(store, plan) for store, plan in scoped_plans if plan["plan_digest"] == apply_digest]
    if _DIGEST.fullmatch(apply_digest) is None or len(matches) != 1:
        raise ValueError("--apply must equal the current dry-run plan digest")
    store, plan = matches[0]
    result = store.retire_reservations(apply_digest, plan["eligible"])
    return {**plan, "applied": True, **result}


def command_retire(before: str, apply_digest: str | None, abandon_runs: list[str]) -> int:
    try:
        result = retire(before, apply_digest, abandon_runs)
    except (
        OperationsLifecycleError,
        public_operations.OperationError,
        public_triad.OperationError,
        RunStoreError,
        ValueError,
    ) as error:
        print(
            json.dumps(
                {"ok": False, "error": {"code": getattr(error, "code", "invalid_retention_request")}}, sort_keys=True
            )
        )
        return 1
    print(json.dumps({"ok": True, "result": result}, sort_keys=True))
    return 0
