"""Checkout-bound durable lifecycle for the fixed offline Detection Quality review."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cops import operations_detection_quality as quality
from cops import operations_security_logging as logging_review
from cops.catalog import ROOT as INSTALLATION_ROOT
from cops.evidence.canonical import canonical, digest
from cops.evidence.filesystem import open_directory_no_symlinks
from cops.orchestration_store import (
    _MAX_TRANSITIONS,
    RunCapacityExceeded,
    RunConflict,
    RunIdempotencyExpired,
    RunIntegrityError,
    RunNotFound,
    RunStore,
    RunStoreBusy,
    RunStoreError,
    _file_metadata,
    _identity,
)
from cops.routing.detection_quality import matches_bundled_review

_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_LOCK_NAME = "evaluation.lock"
_TERMINAL = {"completed", "cancelled", "budget_exhausted"}


class OperationsLifecycleError(Exception):
    """A bounded operation error suitable for both headless transports."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _default_state_dir() -> Path:
    configured = os.environ.get("XDG_STATE_HOME")
    if configured is not None:
        parent = Path(configured)
        if not parent.is_absolute() or ".." in parent.parts:
            raise RunStoreError("unsafe state directory")
    elif sys.platform == "darwin":
        parent = Path.home() / "Library" / "Application Support"
    else:
        parent = Path.home() / ".local" / "state"
    return parent / "cops-operations"


def _trusted_git_binary() -> str:
    """Resolve Git only from the platform's fixed, absolute system path."""

    # RunStore's private-state checks currently require POSIX owner and mode
    # semantics.  Do not imply partial native-Windows support by authenticating
    # Git without an equivalent DACL-backed trust decision.
    if os.name != "posix":
        raise RunStoreError("shared capacity scope is unavailable")
    trusted_search = os.pathsep.join(
        entry for entry in os.defpath.split(os.pathsep) if entry and Path(entry).is_absolute()
    )
    if not trusted_search:
        raise RunStoreError("shared capacity scope is unavailable")
    candidate = shutil.which("git", path=trusted_search)
    if candidate is None or not Path(candidate).is_absolute():
        raise RunStoreError("shared capacity scope is unavailable")
    try:
        resolved = Path(candidate).resolve(strict=True)
        metadata = resolved.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
            raise RunStoreError("shared capacity scope is unavailable")
        getuid = getattr(os, "getuid", None)
        if getuid is not None and metadata.st_uid != 0:
            raise RunStoreError("shared capacity scope is unavailable")
        for parent in resolved.parents:
            parent_metadata = parent.stat()
            if parent_metadata.st_mode & 0o022:
                raise RunStoreError("shared capacity scope is unavailable")
            if getuid is not None and parent_metadata.st_uid != 0:
                raise RunStoreError("shared capacity scope is unavailable")
    except (OSError, RuntimeError) as error:
        raise RunStoreError("shared capacity scope is unavailable") from error
    return os.fspath(resolved)


def _capacity_scope_root(start: Path | None = None) -> Path:
    """Return one physical checkout scope for every public lifecycle surface."""

    if os.name != "posix":
        raise RunStoreError("shared capacity scope is unavailable")
    try:
        current = (start if start is not None else Path.cwd()).resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise RunStoreError("shared capacity scope is unavailable") from error
    if not current.is_dir():
        raise RunStoreError("shared capacity scope is unavailable")
    marker_root: Path | None = None
    for candidate in (current, *current.parents):
        marker = candidate / ".git"
        try:
            metadata = os.lstat(marker)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise RunStoreError("shared capacity scope is unavailable") from error
        if stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode):
            marker_root = candidate
            break
        raise RunStoreError("shared capacity scope is unavailable")
    if marker_root is not None:
        # A marker alone is not a checkout identity: an untrusted nested
        # directory could plant an empty .git file/directory and split the
        # quota.  Ask Git to authenticate its own metadata, then require the
        # reported physical root to be the marker-bearing ancestor we found.
        try:
            git_binary = _trusted_git_binary()
            completed = subprocess.run(
                [git_binary, "-C", os.fspath(current), "rev-parse", "--show-toplevel"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
                env={
                    "PATH": os.path.dirname(git_binary),
                    "LANG": "C",
                    "LC_ALL": "C",
                    "HOME": os.fspath(current),
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": os.devnull,
                },
            )
            if completed.returncode != 0 or len(completed.stdout) > 4096:
                raise RunStoreError("shared capacity scope is unavailable")
            reported = Path(completed.stdout.strip()).resolve(strict=True)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            raise RunStoreError("shared capacity scope is unavailable") from error
        if reported != marker_root or not reported.is_dir():
            raise RunStoreError("shared capacity scope is unavailable")
        metadata = reported.stat()
        getuid = getattr(os, "getuid", None)
        if (getuid is not None and metadata.st_uid != getuid()) or metadata.st_mode & 0o022:
            raise RunStoreError("shared capacity scope is unavailable")
        return reported
    # Installed-wheel use outside Git has no stronger checkout marker.  The
    # authenticated physical invocation directory is therefore the explicit
    # scope, while Git callers converge on their worktree root above.
    return current


def _ensure_default_state_dir(*, expected_path: Path | None = None) -> Path:
    """Create only installation-owned default state components without links."""
    configured = os.environ.get("XDG_STATE_HOME")
    if configured is not None:
        if not configured:
            raise OperationsLifecycleError("unsafe_state")
        base = Path(configured)
        if not base.is_absolute() or ".." in base.parts:
            raise OperationsLifecycleError("unsafe_state")
        components = ("cops-operations",)
    elif sys.platform == "darwin":
        base = Path.home()
        components = ("Library", "Application Support", "cops-operations")
    else:
        base = Path.home()
        components = (".local", "state", "cops-operations")

    target = base.joinpath(*components)
    if expected_path is not None and target != expected_path:
        raise OperationsLifecycleError("unsafe_state")

    descriptor = -1
    try:
        descriptor = open_directory_no_symlinks(base)
        base_metadata = os.fstat(descriptor)
        if base_metadata.st_uid != os.getuid() or base_metadata.st_mode & 0o022:
            raise OperationsLifecycleError("unsafe_state")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        for component in components:
            try:
                os.mkdir(component, mode=0o700, dir_fd=descriptor)
            except FileExistsError:
                pass
            child = os.open(component, flags, dir_fd=descriptor)
            metadata = os.fstat(child)
            if metadata.st_uid != os.getuid() or metadata.st_mode & 0o022:
                os.close(child)
                raise OperationsLifecycleError("unsafe_state")
            os.close(descriptor)
            descriptor = child
    except OperationsLifecycleError:
        raise
    except OSError as error:
        raise OperationsLifecycleError("unsafe_state") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    if target != _default_state_dir():
        raise OperationsLifecycleError("unsafe_state")
    _safe_state_root(target)
    return target


_ADAPTERS = (quality, logging_review)
_ADAPTER_BY_OPERATION = {adapter.OPERATION: adapter for adapter in _ADAPTERS}


def _actor(adapter: Any) -> str:
    return getattr(adapter, "ACTOR", "detection-quality")


def _evidence_scope(adapter: Any) -> str:
    return getattr(adapter, "EVIDENCE_SCOPE", "bundled synthetic fixtures, offline reference evaluator")


def _input_fingerprint(adapter: Any, checkout_root: Path) -> str:
    return adapter.input_fingerprint(checkout_root) if adapter is logging_review else adapter.input_fingerprint()


def _assignment_for(
    adapter: Any,
    run_id: str,
    policy_sha256: str,
    claim_version: int,
    stage: str,
    input_sha256: str,
    snapshot_sha256: str,
    checkout_root: Path,
) -> dict[str, Any]:
    arguments = (run_id, policy_sha256, claim_version, stage, input_sha256, snapshot_sha256)
    return (
        adapter.assignment_for(*arguments, checkout_root)
        if adapter is logging_review
        else adapter.assignment_for(*arguments)
    )


def _execute_assignment(adapter: Any, assignment: dict[str, Any], checkout_root: Path) -> dict[str, Any]:
    return (
        adapter.execute_assignment(assignment, checkout_root)
        if adapter is logging_review
        else adapter.execute_assignment(assignment)
    )


def _totals(adapter: Any, receipts: list[dict[str, Any]]) -> dict[str, Any]:
    if adapter is logging_review:
        return adapter.totals(receipts)
    return {key: sum(receipt["metrics"][key] for receipt in receipts) for key in quality.COUNTS}


def _handoff(adapter: Any, version: int) -> dict[str, str]:
    return {"handoff_id": f"operation-{version}", "from_actor": "lifecycle", "to_actor": _actor(adapter)}


def _encode(evidence: dict[str, Any]) -> bytes:
    try:
        return canonical(evidence, max_bytes=65536, max_depth=16)
    except ValueError as error:
        raise RunIntegrityError("operation evidence exceeds its contract") from error


@contextmanager
def _evaluation_lock(store: RunStore, run_id: str) -> Iterator[Callable[[], None]]:
    """Fence evaluations without holding a SQLite transaction or blocking cancellation."""
    try:
        import fcntl
    except ImportError as error:  # pragma: no cover - RunStore rejects non-POSIX platforms
        raise RunStoreError("process locking is unavailable") from error

    with store._directory(run_id) as run_fd:
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(_LOCK_NAME, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=run_fd)
        except FileExistsError:
            fd = os.open(_LOCK_NAME, flags, dir_fd=run_fd)
        try:
            original = os.fstat(fd)
            _file_metadata(original)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RunConflict("evaluation claim is still active") from error

            def check_lock() -> None:
                try:
                    current = os.stat(_LOCK_NAME, dir_fd=run_fd, follow_symlinks=False)
                except OSError as error:
                    raise RunIntegrityError("evaluation lock changed") from error
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("evaluation lock changed")
                store._check_checkout()
                store._check_run_path(run_id, run_fd)

            check_lock()
            yield check_lock
        finally:
            os.close(fd)


def _policy(adapter: Any, request_sha256: str, input_sha256: str, snapshot_sha256: str) -> dict[str, Any]:
    return {
        "operation": adapter.OPERATION,
        "selection": dict(adapter.SELECTION),
        "request_sha256": request_sha256,
        "input_sha256": input_sha256,
        "snapshot_sha256": snapshot_sha256,
    }


def _replay(adapter: Any, run: dict[str, Any], input_sha256: str, checkout_root: Path) -> dict[str, Any]:
    """Validate immutable admission and replay only legal events and verified receipts."""
    if not run["history"]:
        raise RunIntegrityError("operation admission is missing")
    events = {item["sha256"]: json.loads(item["json"]) for item in run["evidence"]}
    admission = events[run["history"][0]["evidence_sha256"]]
    bound = admission.get("policy")
    request_sha256 = bound.get("request_sha256") if isinstance(bound, dict) else None
    if not isinstance(request_sha256, str) or _DIGEST.fullmatch(request_sha256) is None:
        raise RunIntegrityError("invalid request digest in admission")
    policy = _policy(adapter, request_sha256, input_sha256, run["snapshot_sha256"])
    run_id = run["run_id"]
    if admission != {"event": "admitted", "run_id": run_id, "policy": policy} or digest(policy) != run["plan_sha256"]:
        raise RunIntegrityError("operation admission binding changed")

    receipts = []
    claim_version = None
    active_assignment = None
    cancelled = False
    claims_used = 0
    stage_claim_counts = {stage: 0 for stage in adapter.STAGES}
    budget_exhausted = False
    for transition, handoff in zip(run["history"], run["handoffs"], strict=True):
        version = transition["version"]
        if handoff != _handoff(adapter, version):
            raise RunIntegrityError("operation handoff changed")
        if version == 1:
            continue
        if cancelled or budget_exhausted or len(receipts) == len(adapter.STAGES):
            raise RunIntegrityError("operation has a transition after its terminal state")
        stage = adapter.STAGES[len(receipts)]
        event = events[transition["evidence_sha256"]]
        match event.get("event"):
            case "claimed" if claim_version is None:
                if adapter is logging_review and claims_used >= logging_review.CLAIM_LIMIT:
                    raise RunIntegrityError("logging claim budget exceeded")
                assignment = _assignment_for(
                    adapter,
                    run_id,
                    run["plan_sha256"],
                    version,
                    stage,
                    input_sha256,
                    run["snapshot_sha256"],
                    checkout_root,
                )
                if canonical(event) != canonical({"event": "claimed", "rule_id": stage, "assignment": assignment}):
                    raise RunIntegrityError("saved assignment changed")
                claim_version = version
                active_assignment = assignment
                claims_used += 1
                stage_claim_counts[stage] += 1
            case "recovered" if (
                claim_version is not None
                and type(event.get("claim_version")) is int
                and event == {"event": "recovered", "claim_version": claim_version}
            ):
                claim_version = None
                active_assignment = None
            case "cancelled" if event == {"event": "cancelled"}:
                cancelled = True
            case "budget_exhausted" if (
                adapter is logging_review
                and claim_version is None
                and claims_used == logging_review.CLAIM_LIMIT
                and event
                == {
                    "event": "budget_exhausted",
                    "claim_limit": logging_review.CLAIM_LIMIT,
                    "claims_used": claims_used,
                    "next_suite": stage,
                }
            ):
                budget_exhausted = True
            case "accepted" if claim_version is not None:
                if (
                    set(event) != {"event", "assignment_id", "producer_return", "receipt_digest"}
                    or event["assignment_id"] != active_assignment["assignment_id"]
                ):
                    raise RunIntegrityError("receipt does not match its active claim")
                receipt = adapter.verified_receipt(active_assignment, event["producer_return"])
                if event["receipt_digest"] != receipt["receipt_digest"]:
                    raise RunIntegrityError("saved receipt digest changed")
                receipts.append(receipt)
                claim_version = None
                active_assignment = None
            case _:
                raise RunIntegrityError("invalid operation transition")

    status = "ready"
    if cancelled:
        status = "cancelled"
    elif budget_exhausted:
        status = "budget_exhausted"
    elif len(receipts) == len(adapter.STAGES):
        status = "completed"
    elif claim_version is not None:
        status = "evaluating"
    state = {
        "schema_version": "cops.operation-state/v1",
        "run_id": run_id,
        "version": run["version"],
        "status": status,
        **policy,
        "execution_authorized": False,
        "evidence_scope": _evidence_scope(adapter),
        "next_suite": None if status in _TERMINAL else adapter.STAGES[len(receipts)],
        "assignment": active_assignment if status == "evaluating" else None,
        "receipts": receipts,
        "totals": _totals(adapter, receipts),
    }
    if adapter is logging_review:
        remaining_stages = adapter.STAGES[len(receipts) :]
        if status == "cancelled":
            stage_reasons = ["not_started_due_to_cancellation"] * len(remaining_stages)
            if claim_version is not None and stage_reasons:
                stage_reasons[0] = "cancelled_during_evaluation"
        elif status == "budget_exhausted":
            stage_reasons = ["claim_budget_exhausted"] * len(remaining_stages)
        elif status == "evaluating":
            stage_reasons = ["specialist_return_pending"] + ["waiting_for_prior_stage"] * (len(remaining_stages) - 1)
        else:
            stage_reasons = (
                ["stage_pending"] + ["waiting_for_prior_stage"] * (len(remaining_stages) - 1)
                if remaining_stages
                else []
            )
        outstanding_stages = [
            {"stage": stage, "reason": reason} for stage, reason in zip(remaining_stages, stage_reasons, strict=True)
        ]
        if status in {"completed", "cancelled"}:
            outstanding_reason = None
        elif status == "budget_exhausted":
            outstanding_reason = "claim_budget_exhausted"
        elif status == "evaluating":
            outstanding_reason = "specialist_return_pending"
        else:
            outstanding_reason = "stage_pending"
        state.update(
            {
                **adapter.state_summary(receipts),
                "claim_limit": logging_review.CLAIM_LIMIT,
                "claims_used": claims_used,
                "stage_claim_counts": stage_claim_counts,
                "outstanding_reason": outstanding_reason,
                "outstanding_stages": outstanding_stages,
            }
        )
    return state


def _verified_state(adapter: Any, store: RunStore, run: dict[str, Any], checkout_root: Path) -> dict[str, Any]:
    state = _replay(adapter, run, _input_fingerprint(adapter, checkout_root), checkout_root)
    if adapter.snapshot_sha256() != store.snapshot_sha256:
        raise RunIntegrityError("runtime snapshot changed during replay")
    return state


class OperationsLifecycle:
    """Manage fixed offline specialist reviews over the shared checkout-bound run store."""

    def __init__(
        self,
        checkout_root: Path,
        state_dir: Path | None = None,
        *,
        capacity_root: Path | None = None,
        capacity_scope: Path | None = None,
    ) -> None:
        self._checkout_root = checkout_root
        self._state_dir = state_dir
        self._capacity_root = capacity_root
        self._capacity_scope = capacity_scope

    def _store(self, adapter: Any, snapshot_sha256: str | None = None) -> RunStore:
        return RunStore(
            self._state_dir if self._state_dir is not None else _default_state_dir(),
            self._checkout_root,
            snapshot_sha256 if snapshot_sha256 is not None else adapter.snapshot_sha256(),
            capacity_root=self._capacity_root,
            capacity_scope=self._capacity_scope,
        )

    def _for_imported_checkout(
        self, invocation_root: Path, *, request_id: str | None = None, run_id: str | None = None
    ) -> OperationsLifecycle:
        """Keep existing reservations in the exact original invocation namespace."""

        if self._checkout_root not in invocation_root.parents:
            return self
        historical = OperationsLifecycle(
            invocation_root,
            self._state_dir,
            capacity_root=self._capacity_root,
            capacity_scope=self._capacity_scope,
        )
        store = historical._store(_ADAPTERS[0])
        if store.imported_capacity_snapshot(request_id=request_id, run_id=run_id, immutable=False) is not None:
            return historical
        return self

    def start(self, operation: str, request_id: str, request_text: str) -> dict[str, Any]:
        if (
            operation not in _ADAPTER_BY_OPERATION
            or not isinstance(request_id, str)
            or _REQUEST_ID.fullmatch(request_id) is None
            or not isinstance(request_text, str)
            or not 1 <= len(request_text) <= 600
        ):
            raise OperationsLifecycleError("invalid_request")
        try:
            original = request_text.encode("utf-8", "strict")
        except UnicodeError as error:
            raise OperationsLifecycleError("invalid_request") from error
        adapter = _ADAPTER_BY_OPERATION[operation]
        supported = (
            matches_bundled_review(request_text) if adapter is quality else adapter.supports_request(request_text)
        )
        if not supported:
            raise OperationsLifecycleError("unsupported_request")

        snapshot = adapter.snapshot_sha256()
        adapter.admit_package(request_text)
        input_sha256 = _input_fingerprint(adapter, self._checkout_root)
        if adapter.snapshot_sha256() != snapshot:
            raise RunIntegrityError("runtime snapshot changed during admission")

        policy = _policy(adapter, hashlib.sha256(original).hexdigest(), input_sha256, snapshot)
        store = self._store(adapter, snapshot)
        run = store.create_run_idempotent(
            request_id,
            digest(policy),
            _encode(policy),
            _handoff(adapter, 1),
            lambda run_id: _encode({"event": "admitted", "run_id": run_id, "policy": policy}),
        )
        return _verified_state(adapter, store, run, self._checkout_root)

    @staticmethod
    def _validate_run(run_id: str) -> None:
        if not isinstance(run_id, str) or _RUN_ID.fullmatch(run_id) is None:
            raise OperationsLifecycleError("invalid_request")

    @staticmethod
    def _validate_mutation(run_id: str, expected_version: int) -> None:
        OperationsLifecycle._validate_run(run_id)
        if type(expected_version) is not int or expected_version < 0:
            raise OperationsLifecycleError("invalid_request")

    def _read(
        self,
        adapter: Any,
        store: RunStore,
        run_id: str,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        try:
            store.preflight_bound_capacity_store(immutable=False)
            run = store.read_run(run_id)
        except RunStoreError as error:
            source = error.__cause__
            if (
                type(error) is RunStoreError
                and isinstance(source, FileNotFoundError)
                and (source.filename == store.checkout_key)
            ):
                raise RunNotFound("run not found") from error
            raise
        state = _verified_state(adapter, store, run, self._checkout_root)
        if expected_version is not None and state["version"] != expected_version:
            raise RunConflict("stale operation version")
        return state

    def _resolve(self, run_id: str, expected_version: int | None = None) -> tuple[Any, RunStore, dict[str, Any]]:
        failures: list[RunIntegrityError] = []
        for adapter in _ADAPTERS:
            store = self._store(adapter)
            try:
                return adapter, store, self._read(adapter, store, run_id, expected_version)
            except RunNotFound:
                continue
            except RunIntegrityError as error:
                failures.append(error)
        if failures:
            raise RunIntegrityError("run does not match a supported operation snapshot") from failures[0]
        raise RunNotFound("run not found")

    def status(self, run_id: str) -> dict[str, Any]:
        self._validate_run(run_id)
        return self._resolve(run_id)[2]

    def assignment(self, run_id: str) -> dict[str, Any] | None:
        """Read the verified active assignment without changing durable state."""
        return self.status(run_id)["assignment"]

    def claim(self, run_id: str, expected_version: int) -> dict[str, Any]:
        """Persist the exact specialist assignment before evaluation begins."""
        self._validate_mutation(run_id, expected_version)
        adapter, store, state = self._resolve(run_id, expected_version)
        if state["status"] != "ready":
            raise RunConflict("operation is not ready for a claim")
        with _evaluation_lock(store, run_id) as check_lock:
            state = self._read(adapter, store, run_id, expected_version)
            claimed = self._claim_locked(adapter, store, state, check_lock)
        assignment = claimed["assignment"]
        if assignment is None:
            raise OperationsLifecycleError("budget_exhausted")
        return assignment

    @staticmethod
    def _accepted_event(run: dict[str, Any], assignment_id: str) -> dict[str, Any] | None:
        evidence = {item["sha256"]: json.loads(item["json"]) for item in run["evidence"]}
        for transition in run["history"]:
            event = evidence[transition["evidence_sha256"]]
            if event.get("event") == "accepted" and event.get("assignment_id") == assignment_id:
                return event
        return None

    def accept_return(self, run_id: str, producer_return: dict[str, Any]) -> dict[str, Any]:
        """Commit one verified return; reconcile identical retries from durable evidence."""
        self._validate_run(run_id)
        try:
            return_bytes = canonical(producer_return, max_bytes=65536, max_depth=16)
            verified_return = json.loads(return_bytes)
            assignment_id = verified_return["assignment_id"]
            if not isinstance(assignment_id, str) or _DIGEST.fullmatch(assignment_id) is None:
                raise ValueError("invalid assignment ID")
        except (ValueError, KeyError, TypeError) as error:
            raise RunIntegrityError("invalid specialist return") from error
        adapter, store, _ = self._resolve(run_id)
        for _ in range(5):
            run = store.read_run(run_id)
            state = _verified_state(adapter, store, run, self._checkout_root)
            accepted = self._accepted_event(run, assignment_id)
            if accepted is not None:
                if canonical(accepted["producer_return"], max_bytes=65536, max_depth=16) != return_bytes:
                    raise RunConflict("conflicting return for accepted assignment")
                return next(receipt for receipt in state["receipts"] if receipt["assignment_id"] == assignment_id)
            assignment = state["assignment"]
            if assignment is None or assignment["assignment_id"] != assignment_id:
                raise RunConflict("specialist assignment is not active")
            receipt = adapter.verified_receipt(assignment, verified_return)
            try:
                self._record(
                    adapter,
                    store,
                    state,
                    {
                        "event": "accepted",
                        "assignment_id": assignment_id,
                        "producer_return": verified_return,
                        "receipt_digest": receipt["receipt_digest"],
                    },
                )
            except RunConflict:
                continue
            return receipt
        raise RunConflict("specialist return was superseded")

    def _record(self, adapter: Any, store: RunStore, state: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
        version = state["version"]
        if version >= _MAX_TRANSITIONS:
            raise RunConflict("operation history limit reached")
        if (
            adapter.snapshot_sha256() != store.snapshot_sha256
            or _input_fingerprint(adapter, self._checkout_root) != state["input_sha256"]
        ):
            raise RunIntegrityError("operation inputs changed before transition")
        try:
            run = store.append_transition(state["run_id"], version, _handoff(adapter, version + 1), _encode(event))
        except ValueError as error:
            raise RunIntegrityError("operation evidence exceeds its contract") from error
        return _verified_state(adapter, store, run, self._checkout_root)

    def cancel(self, run_id: str, expected_version: int) -> dict[str, Any]:
        self._validate_mutation(run_id, expected_version)
        adapter, store, state = self._resolve(run_id, expected_version)
        if state["status"] in {"completed", "budget_exhausted"}:
            raise RunConflict(f"{state['status']} operation is terminal")
        if state["status"] == "cancelled":
            return state
        return self._record(adapter, store, state, {"event": "cancelled"})

    def recover(self, run_id: str, expected_version: int) -> dict[str, Any]:
        self._validate_mutation(run_id, expected_version)
        adapter, store, state = self._resolve(run_id, expected_version)
        if state["status"] != "evaluating":
            return state
        with _evaluation_lock(store, run_id) as check_lock:
            state = self._read(adapter, store, run_id, expected_version)
            check_lock()
            return self._record(adapter, store, state, {"event": "recovered", "claim_version": expected_version})

    def _claim_locked(
        self,
        adapter: Any,
        store: RunStore,
        state: dict[str, Any],
        check_lock: Callable[[], None],
    ) -> dict[str, Any]:
        # Reserve room for the claim, its receipt or recovery, and cancellation.
        if state["version"] > _MAX_TRANSITIONS - 3:
            raise RunConflict("operation history limit reached")
        if adapter is logging_review and state["claims_used"] >= logging_review.CLAIM_LIMIT:
            check_lock()
            return self._record(
                adapter,
                store,
                state,
                {
                    "event": "budget_exhausted",
                    "claim_limit": logging_review.CLAIM_LIMIT,
                    "claims_used": state["claims_used"],
                    "next_suite": state["next_suite"],
                },
            )
        check_lock()
        assignment = _assignment_for(
            adapter,
            state["run_id"],
            digest(_policy(adapter, state["request_sha256"], state["input_sha256"], state["snapshot_sha256"])),
            state["version"] + 1,
            state["next_suite"],
            state["input_sha256"],
            state["snapshot_sha256"],
            self._checkout_root,
        )
        claimed = self._record(
            adapter,
            store,
            state,
            {"event": "claimed", "rule_id": state["next_suite"], "assignment": assignment},
        )
        claim_version = state["version"] + 1
        if claimed["status"] != "evaluating" or claimed["version"] != claim_version:
            raise RunConflict("evaluation claim was superseded")
        return claimed

    def _advance_locked(
        self,
        adapter: Any,
        store: RunStore,
        state: dict[str, Any],
        check_lock: Callable[[], None],
    ) -> dict[str, Any]:
        claimed = self._claim_locked(adapter, store, state, check_lock)
        if claimed["status"] == "budget_exhausted":
            return claimed
        try:
            producer_return = _execute_assignment(adapter, claimed["assignment"], self._checkout_root)
        except adapter.EvaluationFailed as error:
            raise OperationsLifecycleError(error.code) from error
        check_lock()
        self.accept_return(state["run_id"], producer_return)
        return self._read(adapter, store, state["run_id"])

    def _run_pending(self, run_id: str, expected_version: int, *, resume: bool) -> dict[str, Any]:
        self._validate_mutation(run_id, expected_version)
        adapter, store, state = self._resolve(run_id, expected_version)
        if state["status"] in _TERMINAL and resume:
            return state
        if state["status"] != "ready" and (not resume or state["status"] != "evaluating"):
            raise RunConflict("operation is not ready for evaluation")

        with _evaluation_lock(store, run_id) as check_lock:
            state = self._read(adapter, store, run_id, expected_version)
            if state["status"] == "evaluating":
                check_lock()
                state = self._record(adapter, store, state, {"event": "recovered", "claim_version": expected_version})
            while state["status"] == "ready":
                state = self._advance_locked(adapter, store, state, check_lock)
                if not resume:
                    break
        return state

    def advance(self, run_id: str, expected_version: int) -> dict[str, Any]:
        return self._run_pending(run_id, expected_version, resume=False)

    def resume(self, run_id: str, expected_version: int) -> dict[str, Any]:
        return self._run_pending(run_id, expected_version, resume=True)


# The public headless lifecycle below deliberately sits beside the established
# Detection Quality lifecycle.  Both use RunStore, but their schemas and replay
# rules are independent so the older controlled workflow is not weakened.
_OFFLINE_RUNTIME_SCHEMA = "cops.operation-runtime/v1"
_OFFLINE_RUN_SCHEMA = "cops.operation-run/v1"
_DELEGATION_SCHEMA = "cops.delegation-state/v1"
_CONFIG_LIMIT = 64 * 1024
_PAYLOAD_LIMIT = 8 * 1024 * 1024
_SNAPSHOT_FILE_LIMIT = 4096
_SNAPSHOT_TOTAL_LIMIT = 32 * 1024 * 1024
_SNAPSHOT_MANIFEST_LIMIT = 4 * 1024 * 1024
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z")
_DELEGATION_ID = re.compile(r"del-([0-9a-f]{32})\Z")
_RESULT_KEYS = {
    "schema_version",
    "operation_id",
    "request_id",
    "status",
    "result",
    "error",
    "next_action",
    "limitations",
}


def _offline_json(value: Any, *, limit: int = _PAYLOAD_LIMIT) -> bytes:
    try:
        return canonical(value, max_bytes=limit, max_depth=48)
    except (TypeError, ValueError) as error:
        raise OperationsLifecycleError("invalid_request") from error


def _offline_decode(raw: bytes, code: str = "run_integrity_error") -> dict[str, Any]:
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= _PAYLOAD_LIMIT:
        raise OperationsLifecycleError(code)
    try:
        value = json.loads(raw)
        if not isinstance(value, dict) or canonical(value, max_bytes=_PAYLOAD_LIMIT, max_depth=48) != raw:
            raise ValueError("payload is not a canonical object")
    except (json.JSONDecodeError, TypeError, ValueError, RecursionError) as error:
        raise OperationsLifecycleError(code) from error
    return value


def _offline_handoff(version: int) -> dict[str, str]:
    return {
        "handoff_id": f"offline-operation-{version}",
        "from_actor": "headless-operations",
        "to_actor": "offline-run-store",
    }


def _offline_config() -> Path:
    configured = os.environ.get("COPS_RUNTIME_CONFIG")
    if configured is None:
        default_root = _ensure_default_state_dir()
        return default_root / "offline"
    config_path = Path(configured)
    if not config_path.is_absolute() or ".." in config_path.parts:
        raise OperationsLifecycleError("invalid_runtime_configuration")
    fd = -1
    try:
        metadata = os.lstat(config_path)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_ISLNK(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o077
        ):
            raise OperationsLifecycleError("unsafe_runtime_configuration")
        if metadata.st_size > _CONFIG_LIMIT:
            raise OperationsLifecycleError("invalid_runtime_configuration")
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(config_path, flags)
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise OperationsLifecycleError("invalid_runtime_configuration")
        raw = os.read(fd, _CONFIG_LIMIT + 1)
        if len(raw) > _CONFIG_LIMIT:
            raise OperationsLifecycleError("invalid_runtime_configuration")
        document = json.loads(raw)
    except OperationsLifecycleError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        raise OperationsLifecycleError("invalid_runtime_configuration") from error
    finally:
        if fd >= 0:
            os.close(fd)
    if (
        not isinstance(document, dict)
        or set(document) != {"schema_version", "state_directory"}
        or document.get("schema_version") != _OFFLINE_RUNTIME_SCHEMA
        or not isinstance(document.get("state_directory"), str)
    ):
        raise OperationsLifecycleError("invalid_runtime_configuration")
    state = Path(document["state_directory"])
    if not state.is_absolute() or ".." in state.parts:
        raise OperationsLifecycleError("invalid_runtime_configuration")
    return state


def _safe_state_root(state_dir: Path) -> None:
    """Reject aliases and writable-by-others state roots before RunStore use."""
    try:
        metadata = os.lstat(state_dir)
    except FileNotFoundError:
        return
    except OSError as error:
        raise OperationsLifecycleError("unsafe_state") from error
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_mode & 0o077
    ):
        raise OperationsLifecycleError("unsafe_state")


def _snapshot_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    """Return the filesystem identity that must remain stable while hashing."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        stat.S_IFMT(metadata.st_mode),
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _snapshot_file(path: Path, before: os.stat_result) -> tuple[int, str]:
    """Hash one stable, unlinked regular file without following aliases."""
    descriptor = -1
    try:
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > _PAYLOAD_LIMIT:
            raise OSError("snapshot input is outside its bound")
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        opened = os.fstat(descriptor)
        identity = _snapshot_identity(opened)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or opened.st_size > _PAYLOAD_LIMIT
            or _snapshot_identity(before) != identity
        ):
            raise OSError("snapshot input changed")
        hasher = hashlib.sha256()
        remaining = opened.st_size
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                raise OSError("snapshot input was truncated")
            hasher.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise OSError("snapshot input grew")
        after = os.fstat(descriptor)
        current = os.lstat(path)
        if _snapshot_identity(after) != identity or _snapshot_identity(current) != identity:
            raise OSError("snapshot input changed")
        return opened.st_size, hasher.hexdigest()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _snapshot_tree(
    root: Path,
    *,
    python_only: bool = False,
    excluded_top: frozenset[str] = frozenset(),
) -> list[tuple[str, Path, os.stat_result]]:
    """Return a closed, deterministic tree while rejecting filesystem aliases."""
    metadata = os.lstat(root)
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise OSError("snapshot root is unavailable")
    selected: list[tuple[str, Path, os.stat_result]] = []
    pending: list[tuple[Path, tuple[str, ...]]] = [(root, ())]
    while pending:
        directory, parts = pending.pop()
        with os.scandir(directory) as stream:
            entries = list(stream)
        for entry in entries:
            child_parts = (*parts, entry.name)
            child = Path(entry.path)
            metadata = entry.stat(follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode):
                raise OSError("snapshot aliases are forbidden")
            if stat.S_ISDIR(metadata.st_mode):
                if entry.name == "__pycache__" or (not parts and entry.name in excluded_top):
                    continue
                pending.append((child, child_parts))
                continue
            if not stat.S_ISREG(metadata.st_mode):
                raise OSError("snapshot input must be regular")
            if entry.name.endswith((".pyc", ".pyo")):
                continue
            if not python_only or entry.name.endswith(".py"):
                selected.append(("/".join(child_parts), child, metadata))
                if len(selected) > _SNAPSHOT_FILE_LIMIT:
                    raise OSError("snapshot file count is outside its bound")
    return selected


def _offline_snapshot() -> str:
    """Bind runs to the complete bounded offline executable and data graph."""
    package_root = Path(__file__).parent
    bundle_root = package_root / "_bundle"
    sources: list[tuple[str, Path, os.stat_result]] = []
    try:
        for relative, path, metadata in _snapshot_tree(
            package_root, python_only=True, excluded_top=frozenset({"_bundle"})
        ):
            sources.append((f"package/{relative}", path, metadata))

        if INSTALLATION_ROOT == bundle_root:
            runtime_roots = (("runtime", bundle_root),)
        else:
            runtime_roots = (
                ("runtime/agents", INSTALLATION_ROOT / "agents"),
                ("runtime/catalog", INSTALLATION_ROOT / "catalog"),
                ("runtime/plugins", INSTALLATION_ROOT / "plugins"),
                ("runtime/cops/contracts/fixtures", INSTALLATION_ROOT / "cops" / "contracts" / "fixtures"),
            )
        for prefix, root in runtime_roots:
            sources.extend(
                (f"{prefix}/{relative}", path, metadata) for relative, path, metadata in _snapshot_tree(root)
            )

        if not sources or len(sources) > _SNAPSHOT_FILE_LIMIT:
            raise OSError("snapshot file count is outside its bound")
        manifest: list[dict[str, Any]] = []
        total = 0
        for label, path, metadata in sorted(sources):
            size, sha256 = _snapshot_file(path, metadata)
            total += size
            if total > _SNAPSHOT_TOTAL_LIMIT:
                raise OSError("snapshot byte count is outside its bound")
            manifest.append({"path": label, "sha256": sha256, "size": size})
        return digest(
            {"schema_version": "cops.offline-runtime-snapshot/v1", "files": manifest},
            max_bytes=_SNAPSHOT_MANIFEST_LIMIT,
        )
    except (OSError, ValueError) as error:
        raise OperationsLifecycleError("runtime_assets_unavailable") from error


def _offline_binding(operation_id: str, snapshot_sha256: str) -> str:
    return digest(
        {
            "schema_version": "cops.operation-binding/v1",
            "operation_id": operation_id,
            "snapshot_sha256": snapshot_sha256,
        }
    )


def _run_id(value: Any) -> str:
    if not isinstance(value, str) or _RUN_ID.fullmatch(value) is None:
        raise OperationsLifecycleError("invalid_run_id")
    return value


def _store_error(error: RunStoreError) -> OperationsLifecycleError:
    if isinstance(error, RunIdempotencyExpired):
        return OperationsLifecycleError("idempotency_expired")
    if isinstance(error, RunCapacityExceeded):
        return OperationsLifecycleError("state_capacity_exhausted")
    if isinstance(error, RunNotFound):
        return OperationsLifecycleError("run_not_found")
    if isinstance(error, RunStoreBusy):
        return OperationsLifecycleError("run_busy")
    if isinstance(error, RunIntegrityError):
        return OperationsLifecycleError("run_integrity_error")
    if isinstance(error, RunConflict):
        return OperationsLifecycleError("run_conflict")
    return OperationsLifecycleError("run_storage_error")


def _validated_offline_request(request: Any) -> tuple[dict[str, Any], bytes, str]:
    from cops import headless_operations as headless
    from cops._schema_validation import SchemaValidationError, validate

    allowed = {"schema_version", "operation_id", "request_id", "arguments"}
    if (
        not isinstance(request, dict)
        or set(request) - allowed
        or request.get("schema_version") != headless.REQUEST_SCHEMA
        or not isinstance(request.get("operation_id"), str)
        or request["operation_id"] not in headless.STATELESS_OPERATION_IDS
        or not isinstance(request.get("arguments"), dict)
        or (
            "request_id" in request
            and (
                not isinstance(request["request_id"], str)
                or headless._REQUEST_ID.fullmatch(request["request_id"]) is None
            )
        )
    ):
        raise OperationsLifecycleError("invalid_nested_request")
    try:
        headless._walk_json(request)
        validate(request["arguments"], headless.describe(request["operation_id"])["input_schema"])
    except (SchemaValidationError, headless.OperationError) as error:
        raise OperationsLifecycleError("invalid_nested_request") from error
    normalized = {
        "schema_version": headless.REQUEST_SCHEMA,
        "operation_id": request["operation_id"],
        **({"request_id": request["request_id"]} if "request_id" in request else {}),
        "arguments": request["arguments"],
    }
    raw = _offline_json(normalized)
    return normalized, raw, hashlib.sha256(raw).hexdigest()


def _validated_operation_result(
    value: Any,
    operation_id: str,
    *,
    code: str,
    public_transport: bool = False,
) -> dict[str, Any]:
    from cops import headless_operations as headless

    if (
        not isinstance(value, dict)
        or set(value) != _RESULT_KEYS
        or value.get("schema_version") != headless.RESULT_SCHEMA
        or value.get("operation_id") != operation_id
        or (
            value.get("request_id") is not None
            and (
                not isinstance(value["request_id"], str) or headless._REQUEST_ID.fullmatch(value["request_id"]) is None
            )
        )
        or value.get("status") not in {"succeeded", "needs_input", "blocked", "failed"}
        or (
            value.get("error") is not None
            and (
                not isinstance(value["error"], dict)
                or set(value["error"]) != {"code"}
                or not isinstance(value["error"]["code"], str)
                or headless._ERROR_CODE.fullmatch(value["error"]["code"]) is None
            )
        )
        or (value.get("next_action") is not None and not isinstance(value["next_action"], str))
        or not isinstance(value.get("limitations"), list)
        or not 1 <= len(value["limitations"]) <= 64
        or any(not isinstance(item, str) or not item or len(item) > 4096 for item in value["limitations"])
    ):
        raise OperationsLifecycleError(code)
    try:
        headless._walk_json(value)
        if public_transport:
            headless.encode_json(value)
        _offline_json(value)
    except headless.OperationError as error:
        if public_transport and error.code in {"input_depth_limit", "input_node_limit", "output_size_limit"}:
            raise OperationsLifecycleError("output_size_limit") from error
        raise OperationsLifecycleError(code) from error
    except OperationsLifecycleError as error:
        raise OperationsLifecycleError(code) from error
    return value


def _preflight_lifecycle_result(operation_id: str, result: dict[str, Any]) -> None:
    """Prove the largest valid transport envelope can encode before mutation."""
    from cops import headless_operations as headless

    try:
        headless.response(
            operation_id=operation_id,
            request_id="x" * 128,
            status="succeeded",
            result=result,
            next_action="Review the offline result and decide any follow-up outside this operation.",
            limitations=["Private local state only; no network, peer launch, or execution authority."],
        )
    except headless.OperationError as error:
        raise OperationsLifecycleError(error.code if error.code == "output_size_limit" else "invalid_result") from error


def _run_policy(operation_id: str, request_digest: str, snapshot_sha256: str) -> dict[str, Any]:
    return {
        "schema_version": "cops.operation-run-policy/v1",
        "operation_id": operation_id,
        "request_digest": request_digest,
        "binding_digest": _offline_binding(operation_id, snapshot_sha256),
        "snapshot_sha256": snapshot_sha256,
    }


def _event_map(run: dict[str, Any], code: str) -> dict[str, dict[str, Any]]:
    events: dict[str, dict[str, Any]] = {}
    try:
        for item in run["evidence"]:
            value = json.loads(item["json"])
            if not isinstance(value, dict):
                raise ValueError("event is not an object")
            events[item["sha256"]] = value
    except (KeyError, TypeError, ValueError, json.JSONDecodeError, RecursionError) as error:
        raise OperationsLifecycleError(code) from error
    return events


def _replay_offline_run(
    store: RunStore, run: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any] | None]:
    """Replay the sole authoritative journal and verify every persisted binding."""
    try:
        if not run["history"]:
            raise OperationsLifecycleError("offline_run_required")
        events = _event_map(run, "run_integrity_error")
        admission = events[run["history"][0]["evidence_sha256"]]
        policy = admission.get("policy") if isinstance(admission, dict) else None
        # Existing controlled worker runs are intentionally foreign to this
        # adapter. Detect them before reading payloads or mutating any bytes.
        if not isinstance(policy, dict) or policy.get("schema_version") != "cops.operation-run-policy/v1":
            raise OperationsLifecycleError("offline_run_required")
        if (
            set(policy) != {"schema_version", "operation_id", "request_digest", "binding_digest", "snapshot_sha256"}
            or admission != {"event": "admitted", "run_id": run["run_id"], "policy": policy}
            or digest(policy) != run["plan_sha256"]
            or policy["snapshot_sha256"] != store.snapshot_sha256
            or policy["binding_digest"] != _offline_binding(policy["operation_id"], store.snapshot_sha256)
        ):
            raise OperationsLifecycleError("run_integrity_error")
        for transition, handoff in zip(run["history"], run["handoffs"], strict=True):
            if handoff != _offline_handoff(transition["version"]):
                raise OperationsLifecycleError("run_integrity_error")
        request_raw = store.read_payload(run["run_id"], "request")
        request = _offline_decode(request_raw)
        normalized, expected_raw, request_digest = _validated_offline_request(request)
        if (
            expected_raw != request_raw
            or request_digest != policy["request_digest"]
            or normalized["operation_id"] != policy["operation_id"]
        ):
            raise OperationsLifecycleError("run_integrity_error")

        state = "queued"
        attempt = 0
        cancellation_requested = False
        operation_result: dict[str, Any] | None = None
        active_claim: dict[str, Any] | None = None
        for transition in run["history"][1:]:
            if state in {"succeeded", "failed", "cancelled"}:
                raise OperationsLifecycleError("run_integrity_error")
            event = events[transition["evidence_sha256"]]
            name = event.get("event")
            if name == "claimed":
                if (
                    state != "queued"
                    or set(event) != {"event", "attempt", "claim_id", "request_digest", "binding_digest"}
                    or type(event["attempt"]) is not int
                    or event["attempt"] != attempt + 1
                    or not isinstance(event["claim_id"], str)
                    or _RUN_ID.fullmatch(event["claim_id"]) is None
                    or event["request_digest"] != policy["request_digest"]
                    or event["binding_digest"] != policy["binding_digest"]
                ):
                    raise OperationsLifecycleError("run_integrity_error")
                state = "running"
                attempt = event["attempt"]
                cancellation_requested = False
                active_claim = {"claim_id": event["claim_id"], "attempt": attempt}
            elif name == "cancellation_requested":
                if (
                    state != "running"
                    or active_claim is None
                    or cancellation_requested
                    or event
                    != {
                        "event": "cancellation_requested",
                        "attempt": attempt,
                        "claim_id": active_claim["claim_id"],
                    }
                ):
                    raise OperationsLifecycleError("run_integrity_error")
                cancellation_requested = True
            elif name == "recovered":
                if (
                    state != "running"
                    or active_claim is None
                    or event != {"event": "recovered", "attempt": attempt, "claim_id": active_claim["claim_id"]}
                ):
                    raise OperationsLifecycleError("run_integrity_error")
                state = "queued"
                cancellation_requested = False
                active_claim = None
            elif name == "cancelled":
                expected = {
                    "event": "cancelled",
                    "attempt": attempt,
                    "claim_id": None if active_claim is None else active_claim["claim_id"],
                }
                if state not in {"queued", "running"} or event != expected:
                    raise OperationsLifecycleError("run_integrity_error")
                state = "cancelled"
                cancellation_requested = True
                active_claim = None
            elif name == "completed":
                if (
                    state != "running"
                    or active_claim is None
                    or cancellation_requested
                    or set(event) != {"event", "attempt", "claim_id", "result_sha256", "state"}
                    or event["attempt"] != attempt
                    or event["claim_id"] != active_claim["claim_id"]
                    or event["state"] not in {"succeeded", "failed"}
                ):
                    raise OperationsLifecycleError("run_integrity_error")
                result_raw = store.read_payload(run["run_id"], "result")
                result = _offline_decode(result_raw)
                _validated_operation_result(result, normalized["operation_id"], code="run_integrity_error")
                expected_state = "succeeded" if result["status"] == "succeeded" else "failed"
                if hashlib.sha256(result_raw).hexdigest() != event["result_sha256"] or event["state"] != expected_state:
                    raise OperationsLifecycleError("run_integrity_error")
                state = event["state"]
                operation_result = result
                active_claim = None
            elif name == "result_rejected":
                if (
                    state != "running"
                    or active_claim is None
                    or cancellation_requested
                    or event
                    != {
                        "event": "result_rejected",
                        "attempt": attempt,
                        "claim_id": active_claim["claim_id"],
                        "reason": "output_size_limit",
                    }
                ):
                    raise OperationsLifecycleError("run_integrity_error")
                state = "failed"
                active_claim = None
            else:
                raise OperationsLifecycleError("run_integrity_error")

        public = {
            "schema_version": _OFFLINE_RUN_SCHEMA,
            "run_id": run["run_id"],
            "operation_id": normalized["operation_id"],
            "request_digest": policy["request_digest"],
            "binding_digest": policy["binding_digest"],
            "state": state,
            "attempt": attempt,
            "cancellation_requested": cancellation_requested,
            "operation_result": operation_result,
            "execution_authorized": False,
        }
        return public, normalized, run, active_claim
    except OperationsLifecycleError:
        raise
    except (KeyError, TypeError, ValueError, json.JSONDecodeError, RunStoreError) as error:
        if isinstance(error, RunStoreError):
            raise _store_error(error) from error
        raise OperationsLifecycleError("run_integrity_error") from error


def _offline_store(state_dir: Path, snapshot_sha256: str) -> RunStore:
    _safe_state_root(state_dir)
    try:
        scope = _capacity_scope_root()
        return RunStore(
            state_dir,
            scope,
            snapshot_sha256,
            capacity_root=_ensure_default_state_dir(),
            capacity_scope=scope,
        )
    except RunStoreError as error:
        raise _store_error(error) from error


def _offline_continuation_store(
    store: RunStore,
    *,
    request_id: str | None = None,
    run_id: str | None = None,
) -> RunStore:
    if store._capacity_root is None:
        return store
    legacy = store
    if store.checkout_dir != INSTALLATION_ROOT:
        legacy = RunStore(
            store.state_root,
            INSTALLATION_ROOT,
            store.snapshot_sha256,
            capacity_root=store._capacity_root,
            capacity_scope=store._capacity_scope,
        )
    snapshot = legacy.imported_capacity_snapshot(request_id=request_id, run_id=run_id, immutable=False)
    if snapshot is None:
        return store
    if snapshot == legacy.snapshot_sha256:
        return legacy
    return RunStore(
        legacy.state_root,
        legacy.checkout_dir,
        snapshot,
        capacity_root=legacy._capacity_root,
        capacity_scope=legacy._capacity_scope,
    )


def _offline_store_for_run(store: RunStore, run_id: str) -> RunStore:
    try:
        return _offline_continuation_store(store, run_id=run_id)
    except RunStoreError as error:
        raise _store_error(error) from error


class OfflineOperationsLifecycle:
    """Durable adapter for the fixed reviewed headless operation catalog."""

    _store = staticmethod(_offline_store)

    @staticmethod
    def _verified(
        store: RunStore, run_id: str
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any] | None]:
        try:
            store.preflight_bound_capacity_store(immutable=False)
            return _replay_offline_run(store, store.read_run(run_id))
        except RunStoreError as error:
            raise _store_error(error) from error

    @staticmethod
    def _append(store: RunStore, run: dict[str, Any], event: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        try:
            return store.append_transition(
                run["run_id"], run["version"], _offline_handoff(run["version"] + 1), _encode(event), **kwargs
            )
        except RunStoreError as error:
            raise _store_error(error) from error

    def create(self, request: Any, idempotency_key: Any = None) -> dict[str, Any]:
        normalized, request_raw, request_digest = _validated_offline_request(request)
        if idempotency_key is None:
            key = request_digest
        elif not isinstance(idempotency_key, str) or _IDEMPOTENCY_KEY.fullmatch(idempotency_key) is None:
            raise OperationsLifecycleError("invalid_idempotency_key")
        else:
            key = idempotency_key
        state_dir = _offline_config()
        snapshot = _offline_snapshot()
        store = self._store(state_dir, snapshot)
        request_id = "offline:" + key
        try:
            store = _offline_continuation_store(store, request_id=request_id)
            policy = _run_policy(normalized["operation_id"], request_digest, store.snapshot_sha256)
            run = store.create_run_idempotent(
                request_id,
                digest(policy),
                _encode(policy),
                _offline_handoff(1),
                lambda run_id: _encode({"event": "admitted", "run_id": run_id, "policy": policy}),
                initial_payloads={"request": request_raw},
            )
        except RunIdempotencyExpired as error:
            raise OperationsLifecycleError("idempotency_expired") from error
        except RunCapacityExceeded as error:
            raise OperationsLifecycleError("state_capacity_exhausted") from error
        except RunStoreBusy as error:
            raise OperationsLifecycleError("run_busy") from error
        except RunConflict as error:
            raise OperationsLifecycleError("idempotency_conflict") from error
        except RunStoreError as error:
            raise _store_error(error) from error
        state, _request, _run, _claim = _replay_offline_run(store, run)
        return state

    def status(self, run_id: Any) -> dict[str, Any]:
        clean_id = _run_id(run_id)
        store = _offline_store_for_run(self._store(_offline_config(), _offline_snapshot()), clean_id)
        state, _request, _run, _claim = self._verified(store, clean_id)
        return state

    def resume(self, run_id: Any) -> dict[str, Any]:
        from cops import headless_operations as headless

        clean_id = _run_id(run_id)
        snapshot = _offline_snapshot()
        store = _offline_store_for_run(self._store(_offline_config(), snapshot), clean_id)
        state, _request, _run, _claim = self._verified(store, clean_id)
        if state["state"] in {"succeeded", "failed", "cancelled"}:
            return state
        if state["state"] == "running":
            raise OperationsLifecycleError("run_busy")
        if store.snapshot_sha256 != snapshot:
            # Historical binding authenticates replay, never a new evaluation.
            raise OperationsLifecycleError("run_integrity_error")
        try:
            with _evaluation_lock(store, clean_id) as check_lock:
                state, request, run, _claim = self._verified(store, clean_id)
                if state["state"] in {"succeeded", "failed", "cancelled"}:
                    return state
                if state["state"] != "queued":
                    raise OperationsLifecycleError("run_busy")
                # Claiming must leave a slot to recover an interrupted claim
                # and a final slot to cancel that recovered queued run.
                # A recovered run at the ceiling is intentionally not resumable.
                if run["version"] > _MAX_TRANSITIONS - 3:
                    raise OperationsLifecycleError("state_capacity_exhausted")
                claim_id = secrets.token_hex(16)
                attempt = state["attempt"] + 1
                run = self._append(
                    store,
                    run,
                    {
                        "event": "claimed",
                        "attempt": attempt,
                        "claim_id": claim_id,
                        "request_digest": state["request_digest"],
                        "binding_digest": state["binding_digest"],
                    },
                )
                check_lock()
                result = headless.invoke_request(request)
                result_error: OperationsLifecycleError | None = None
                result_raw: bytes | None = None
                try:
                    _validated_operation_result(
                        result,
                        request["operation_id"],
                        code="invalid_result",
                        public_transport=True,
                    )
                    result_raw = _offline_json(result)
                except OperationsLifecycleError as error:
                    if error.code != "output_size_limit":
                        raise
                    result_error = error
                check_lock()
                for _ in range(4):
                    current, _request, current_run, active = self._verified(store, clean_id)
                    if current["state"] == "cancelled":
                        return current
                    if (
                        current["state"] != "running"
                        or active is None
                        or active["claim_id"] != claim_id
                        or active["attempt"] != attempt
                    ):
                        raise OperationsLifecycleError("run_conflict")
                    if current["cancellation_requested"]:
                        try:
                            cancelled = self._append(
                                store,
                                current_run,
                                {"event": "cancelled", "attempt": attempt, "claim_id": claim_id},
                            )
                        except OperationsLifecycleError as error:
                            if error.code == "run_conflict":
                                continue
                            raise
                        return _replay_offline_run(store, cancelled)[0]
                    if result_error is not None:
                        try:
                            rejected = self._append(
                                store,
                                current_run,
                                {
                                    "event": "result_rejected",
                                    "attempt": attempt,
                                    "claim_id": claim_id,
                                    "reason": "output_size_limit",
                                },
                            )
                        except OperationsLifecycleError as error:
                            if error.code == "run_conflict":
                                continue
                            raise
                        _replay_offline_run(store, rejected)
                        raise result_error
                    terminal = "succeeded" if result["status"] == "succeeded" else "failed"
                    candidate = {
                        **current,
                        "state": terminal,
                        "cancellation_requested": False,
                        "operation_result": result,
                    }
                    try:
                        _preflight_lifecycle_result("cops.run.resume", candidate)
                    except OperationsLifecycleError as error:
                        if error.code != "output_size_limit":
                            raise
                        try:
                            rejected = self._append(
                                store,
                                current_run,
                                {
                                    "event": "result_rejected",
                                    "attempt": attempt,
                                    "claim_id": claim_id,
                                    "reason": "output_size_limit",
                                },
                            )
                        except OperationsLifecycleError as conflict:
                            if conflict.code == "run_conflict":
                                continue
                            raise
                        _replay_offline_run(store, rejected)
                        raise
                    try:
                        if result_raw is None:
                            raise OperationsLifecycleError("invalid_result")
                        completed = self._append(
                            store,
                            current_run,
                            {
                                "event": "completed",
                                "attempt": attempt,
                                "claim_id": claim_id,
                                "result_sha256": hashlib.sha256(result_raw).hexdigest(),
                                "state": terminal,
                            },
                            payloads={"result": result_raw},
                        )
                    except OperationsLifecycleError as error:
                        if error.code == "run_conflict":
                            continue
                        raise
                    return _replay_offline_run(store, completed)[0]
                return self.status(clean_id)
        except RunConflict as error:
            raise OperationsLifecycleError("run_busy") from error
        except RunStoreError as error:
            raise _store_error(error) from error

    def cancel(self, run_id: Any) -> dict[str, Any]:
        clean_id = _run_id(run_id)
        store = _offline_store_for_run(self._store(_offline_config(), _offline_snapshot()), clean_id)
        for _ in range(8):
            state, _request, run, active = self._verified(store, clean_id)
            if state["state"] in {"succeeded", "failed", "cancelled"}:
                return state
            if state["state"] == "queued":
                event = {"event": "cancelled", "attempt": state["attempt"], "claim_id": None}
            elif state["cancellation_requested"]:
                return state
            elif active is not None:
                event = (
                    {"event": "cancelled", "attempt": state["attempt"], "claim_id": active["claim_id"]}
                    if run["version"] == _MAX_TRANSITIONS - 1
                    else {
                        "event": "cancellation_requested",
                        "attempt": state["attempt"],
                        "claim_id": active["claim_id"],
                    }
                )
            else:
                raise OperationsLifecycleError("run_integrity_error")
            try:
                saved = self._append(store, run, event)
                return _replay_offline_run(store, saved)[0]
            except OperationsLifecycleError as error:
                if error.code != "run_conflict":
                    raise
        raise OperationsLifecycleError("run_busy")

    def recover(self, run_id: Any) -> dict[str, Any]:
        clean_id = _run_id(run_id)
        store = _offline_store_for_run(self._store(_offline_config(), _offline_snapshot()), clean_id)
        state, _request, _run, _claim = self._verified(store, clean_id)
        if state["state"] != "running":
            return state
        try:
            with _evaluation_lock(store, clean_id):
                state, _request, run, active = self._verified(store, clean_id)
                if state["state"] != "running":
                    return state
                if active is None:
                    raise OperationsLifecycleError("run_integrity_error")
                # A recovery needs its own slot plus one final cancellation
                # slot.  It need not reserve another claim: the recovered run
                # is allowed to become queued-but-not-resumable at the ceiling.
                if not state["cancellation_requested"] and run["version"] > _MAX_TRANSITIONS - 2:
                    raise OperationsLifecycleError("state_capacity_exhausted")
                event = {
                    "event": "cancelled" if state["cancellation_requested"] else "recovered",
                    "attempt": state["attempt"],
                    "claim_id": active["claim_id"],
                }
                saved = self._append(store, run, event)
                return _replay_offline_run(store, saved)[0]
        except RunConflict as error:
            raise OperationsLifecycleError("run_busy") from error
        except RunStoreError as error:
            raise _store_error(error) from error

    def invoke(self, action: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise OperationsLifecycleError("invalid_arguments")
        if action == "create":
            return self.create(arguments.get("request"), arguments.get("idempotency_key"))
        if action == "status":
            return self.status(arguments.get("run_id"))
        if action == "resume":
            return self.resume(arguments.get("run_id"))
        if action == "cancel":
            return self.cancel(arguments.get("run_id"))
        if action == "recover":
            return self.recover(arguments.get("run_id"))
        raise OperationsLifecycleError("unknown_operation")


def _delegation_binding(arguments: dict[str, Any]) -> dict[str, Any]:
    from cops import headless_operations as headless
    from cops.routing.catalog import SpecialistCatalogError, get_specialist
    from cops.routing.handoff import MissingCapabilityError, _resolve_workflow_target

    specialist_id = arguments.get("specialist_id")
    skill_id = arguments.get("skill_id")
    operation_id = arguments.get("operation_id")
    if (specialist_id is None) != (skill_id is None):
        raise OperationsLifecycleError("incomplete_recipient")
    if operation_id is not None and specialist_id is None:
        raise OperationsLifecycleError("operation_requires_recipient")
    binding: dict[str, Any] = {
        "schema_version": "cops.delegation-binding/v1",
        "task_sha256": hashlib.sha256(arguments["task"].encode("utf-8")).hexdigest(),
        "scope_ref": arguments.get("scope_ref"),
        "specialist_id": specialist_id,
        "skill_id": skill_id,
        "operation_id": operation_id,
        "plugin_id": None,
        "implementation": None,
        "implementation_digest": None,
    }
    if specialist_id is None:
        return binding
    try:
        registry_path = INSTALLATION_ROOT / "agents" / "registry.json"
        specialist = get_specialist(specialist_id, registry_path=registry_path)
        resolved = _resolve_workflow_target(
            {"skill_id": skill_id, "capability_id": specialist_id},
            specialist_id,
            registry_path=registry_path,
        )
    except SpecialistCatalogError as error:
        raise OperationsLifecycleError("unknown_specialist") from error
    except MissingCapabilityError as error:
        raise OperationsLifecycleError("invalid_specialist_binding") from error
    if operation_id is not None:
        if operation_id not in headless.STATELESS_OPERATION_IDS:
            raise OperationsLifecycleError("unknown_operation")
        if headless.describe(operation_id)["owner"] != specialist.primary_plugin:
            raise OperationsLifecycleError("operation_recipient_mismatch")
    return {
        **binding,
        "plugin_id": specialist.primary_plugin,
        "implementation": resolved["implementation"],
        "implementation_digest": resolved["implementation_digest"],
    }


def _delegation_public(run_id: str, request: dict[str, Any], response: dict[str, Any] | None) -> dict[str, Any]:
    binding = request["binding"]
    return {
        "schema_version": _DELEGATION_SCHEMA,
        "delegation_id": "del-" + run_id,
        "state": "accepted" if response is not None else "prepared",
        "task": request["task"],
        "scope_ref": binding["scope_ref"],
        "specialist_id": binding["specialist_id"],
        "skill_id": binding["skill_id"],
        "operation_id": binding["operation_id"],
        "binding_digest": request["binding_digest"],
        "peer_response": response,
        "verification": "untrusted_peer_claims_only" if response is not None else "pending_untrusted_peer_response",
        "execution_authorized": False,
    }


def _validated_peer_response(
    value: Any,
    binding: dict[str, Any],
    *,
    code: str,
    mismatch_code: str,
) -> bytes:
    from cops import headless_operations as headless

    if (
        not isinstance(value, dict)
        or set(value) - {"binding_digest", "scope_ref", "operation_result", "notes"}
        or not isinstance(value.get("binding_digest"), str)
        or ("scope_ref" in value and value["scope_ref"] is not None and not isinstance(value["scope_ref"], str))
        or ("notes" in value and (not isinstance(value["notes"], list) or len(value["notes"]) > 64))
        or any(not isinstance(note, str) or len(note) > 4096 for note in value.get("notes", []))
        or ("operation_result" in value and not isinstance(value["operation_result"], dict))
    ):
        raise OperationsLifecycleError(code)
    result = value.get("operation_result")
    if result is not None:
        operation_id = result.get("operation_id")
        if not isinstance(operation_id, str) or operation_id not in headless.STATELESS_OPERATION_IDS:
            raise OperationsLifecycleError(mismatch_code)
        if binding["operation_id"] is not None and operation_id != binding["operation_id"]:
            raise OperationsLifecycleError(mismatch_code)
        _validated_operation_result(result, operation_id, code=code)
    try:
        return _offline_json(value)
    except OperationsLifecycleError as error:
        raise OperationsLifecycleError(code) from error


def _delegation_replay(
    store: RunStore, run_id: str, *, immutable: bool = False
) -> tuple[dict[str, Any], dict[str, Any], bytes | None]:
    try:
        store.preflight_bound_capacity_store(immutable=immutable)
        run = store.read_run(run_id)
        if len(run["history"]) not in {1, 2}:
            raise OperationsLifecycleError("delegation_integrity_error")
        for transition, handoff in zip(run["history"], run["handoffs"], strict=True):
            if handoff != _offline_handoff(transition["version"]):
                raise OperationsLifecycleError("delegation_integrity_error")
        events = {item["sha256"]: json.loads(item["json"]) for item in run["evidence"]}
        request_raw = store.read_payload(run_id, "request")
        request = _offline_decode(request_raw, "delegation_integrity_error")
        binding = request.get("binding")
        if (
            not isinstance(binding, dict)
            or request.get("binding_digest") != digest(binding)
            or request.get("schema_version") != "cops.delegation-request/v1"
        ):
            raise OperationsLifecycleError("delegation_integrity_error")
        admission = events[run["history"][0]["evidence_sha256"]]
        policy = {
            "schema_version": "cops.delegation-policy/v1",
            "binding_digest": request["binding_digest"],
            "snapshot_sha256": store.snapshot_sha256,
        }
        if (
            admission != {"event": "prepared", "delegation_id": "del-" + run_id, "policy": policy}
            or digest(policy) != run["plan_sha256"]
        ):
            raise OperationsLifecycleError("delegation_integrity_error")
        response_raw = None
        response = None
        if len(run["history"]) == 2:
            event = events[run["history"][1]["evidence_sha256"]]
            response_raw = store.read_payload(run_id, "delegation-response")
            response = _offline_decode(response_raw, "delegation_integrity_error")
            expected_raw = _validated_peer_response(
                response,
                binding,
                code="delegation_integrity_error",
                mismatch_code="delegation_integrity_error",
            )
            if expected_raw != response_raw or event != {
                "event": "accepted",
                "response_sha256": hashlib.sha256(response_raw).hexdigest(),
            }:
                raise OperationsLifecycleError("delegation_integrity_error")
        return _delegation_public(run_id, request, response), request, response_raw
    except OperationsLifecycleError:
        raise
    except (KeyError, TypeError, ValueError, json.JSONDecodeError, RunStoreError) as error:
        if isinstance(error, RunStoreError):
            raise _store_error(error) from error
        raise OperationsLifecycleError("delegation_integrity_error") from error


class OfflineDelegations:
    """Prepare and verify bounded, untrusted peer handoffs without authority."""

    _store = staticmethod(_offline_store)

    def prepare(self, arguments: dict[str, Any]) -> dict[str, Any]:
        binding = _delegation_binding(arguments)
        binding_digest = digest(binding)
        request = {
            "schema_version": "cops.delegation-request/v1",
            "task": arguments["task"],
            "binding": binding,
            "binding_digest": binding_digest,
        }
        request_raw = _offline_json(request)
        _preflight_lifecycle_result(
            "cops.delegate.prepare",
            _delegation_public("0" * 32, request, None),
        )
        state_dir = _offline_config()
        snapshot = _offline_snapshot()
        store = self._store(state_dir, snapshot)
        policy = {
            "schema_version": "cops.delegation-policy/v1",
            "binding_digest": binding_digest,
            "snapshot_sha256": snapshot,
        }
        reservation = "delegation:" + secrets.token_hex(16)
        try:
            run = store.create_run_idempotent(
                reservation,
                digest(policy),
                _encode(policy),
                _offline_handoff(1),
                lambda run_id: _encode({"event": "prepared", "delegation_id": "del-" + run_id, "policy": policy}),
                initial_payloads={"request": request_raw},
            )
        except RunStoreError as error:
            raise _store_error(error) from error
        public, _request, _response = _delegation_replay(store, run["run_id"])
        return public

    def accept(self, delegation_id: Any, peer_response: Any) -> dict[str, Any]:
        if not isinstance(delegation_id, str) or (match := _DELEGATION_ID.fullmatch(delegation_id)) is None:
            raise OperationsLifecycleError("invalid_delegation_id")
        run_id = match.group(1)
        store = _offline_store_for_run(self._store(_offline_config(), _offline_snapshot()), run_id)
        _, request, saved_response = _delegation_replay(store, run_id)
        if saved_response is not None:
            raise OperationsLifecycleError("delegation_replayed")
        binding = request["binding"]
        response_raw = _validated_peer_response(
            peer_response,
            binding,
            code="invalid_peer_response",
            mismatch_code="peer_operation_mismatch",
        )
        expected_binding = _delegation_binding(
            {
                "task": request["task"],
                "scope_ref": binding["scope_ref"],
                "specialist_id": binding["specialist_id"],
                "skill_id": binding["skill_id"],
                "operation_id": binding["operation_id"],
            }
        )
        if expected_binding != binding or digest(expected_binding) != request["binding_digest"]:
            raise OperationsLifecycleError("delegation_binding_changed")
        if (
            peer_response["binding_digest"] != request["binding_digest"]
            or peer_response.get("scope_ref") != binding["scope_ref"]
        ):
            raise OperationsLifecycleError("peer_binding_mismatch")
        _preflight_lifecycle_result(
            "cops.delegate.accept",
            _delegation_public(run_id, request, peer_response),
        )
        try:
            run = store.append_transition(
                run_id,
                1,
                _offline_handoff(2),
                _encode({"event": "accepted", "response_sha256": hashlib.sha256(response_raw).hexdigest()}),
                payloads={"delegation-response": response_raw},
            )
        except RunStoreBusy as error:
            raise OperationsLifecycleError("run_busy") from error
        except RunConflict:
            _delegation_replay(store, run_id)
            raise OperationsLifecycleError("delegation_replayed") from None
        except RunStoreError as error:
            raise _store_error(error) from error
        public, _request, _saved = _delegation_replay(store, run["run_id"])
        return public

    def invoke(self, action: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise OperationsLifecycleError("invalid_arguments")
        if action == "prepare":
            return self.prepare(arguments)
        if action == "accept":
            return self.accept(arguments.get("delegation_id"), arguments.get("peer_response"))
        raise OperationsLifecycleError("unknown_operation")
