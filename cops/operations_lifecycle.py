"""Checkout-bound durable lifecycle for the fixed offline Detection Quality review."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cops import operations_detection_quality as quality
from cops.evidence.canonical import canonical, digest
from cops.orchestration_store import (
    _MAX_TRANSITIONS,
    RunConflict,
    RunIntegrityError,
    RunNotFound,
    RunStore,
    RunStoreError,
    _file_metadata,
    _identity,
)
from cops.routing.detection_quality import matches_bundled_review

_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_LOCK_NAME = "evaluation.lock"
_TERMINAL = {"completed", "cancelled"}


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


def _handoff(version: int) -> dict[str, str]:
    return {"handoff_id": f"operation-{version}", "from_actor": "lifecycle", "to_actor": "detection-quality"}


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
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(_LOCK_NAME, flags, 0o600, dir_fd=run_fd)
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


def _policy(request_sha256: str, input_sha256: str, snapshot_sha256: str) -> dict[str, Any]:
    return {
        "operation": quality.OPERATION,
        "selection": dict(quality.SELECTION),
        "request_sha256": request_sha256,
        "input_sha256": input_sha256,
        "snapshot_sha256": snapshot_sha256,
    }


def _replay(run: dict[str, Any], input_sha256: str) -> dict[str, Any]:
    """Validate immutable admission and replay only legal events and verified receipts."""
    if not run["history"]:
        raise RunIntegrityError("operation admission is missing")
    events = {item["sha256"]: json.loads(item["json"]) for item in run["evidence"]}
    admission = events[run["history"][0]["evidence_sha256"]]
    bound = admission.get("policy")
    request_sha256 = bound.get("request_sha256") if isinstance(bound, dict) else None
    if not isinstance(request_sha256, str) or _DIGEST.fullmatch(request_sha256) is None:
        raise RunIntegrityError("invalid request digest in admission")
    policy = _policy(request_sha256, input_sha256, run["snapshot_sha256"])
    run_id = run["run_id"]
    if admission != {"event": "admitted", "run_id": run_id, "policy": policy} or digest(policy) != run["plan_sha256"]:
        raise RunIntegrityError("operation admission binding changed")

    receipts = []
    claim_version = None
    cancelled = False
    for transition, handoff in zip(run["history"], run["handoffs"], strict=True):
        version = transition["version"]
        if handoff != _handoff(version):
            raise RunIntegrityError("operation handoff changed")
        if version == 1:
            continue
        if cancelled or len(receipts) == len(quality.STAGES):
            raise RunIntegrityError("operation has a transition after its terminal state")
        stage = quality.STAGES[len(receipts)]
        event = events[transition["evidence_sha256"]]
        match event.get("event"):
            case "claimed" if claim_version is None and event == {"event": "claimed", "rule_id": stage}:
                claim_version = version
            case "recovered" if (
                claim_version is not None
                and type(event.get("claim_version")) is int
                and event == {"event": "recovered", "claim_version": claim_version}
            ):
                claim_version = None
            case "cancelled" if event == {"event": "cancelled"}:
                cancelled = True
            case "accepted" if claim_version is not None:
                if (
                    set(event) != {"event", "rule_id", "claim_version", "report", "receipt_digest"}
                    or event["rule_id"] != stage
                    or type(event["claim_version"]) is not int
                    or event["claim_version"] != claim_version
                ):
                    raise RunIntegrityError("receipt does not match its active claim")
                receipt = quality.verified_receipt(run_id, run["plan_sha256"], claim_version, stage, event["report"])
                if event["receipt_digest"] != receipt["receipt_digest"]:
                    raise RunIntegrityError("saved receipt digest changed")
                receipts.append(receipt)
                claim_version = None
            case _:
                raise RunIntegrityError("invalid operation transition")

    status = "ready"
    if cancelled:
        status = "cancelled"
    elif len(receipts) == len(quality.STAGES):
        status = "completed"
    elif claim_version is not None:
        status = "evaluating"
    return {
        "schema_version": "cops.operation-state/v1",
        "run_id": run_id,
        "version": run["version"],
        "status": status,
        **policy,
        "execution_authorized": False,
        "evidence_scope": "bundled synthetic fixtures, offline reference evaluator",
        "next_suite": None if status in _TERMINAL else quality.STAGES[len(receipts)],
        "receipts": receipts,
        "totals": {key: sum(receipt["metrics"][key] for receipt in receipts) for key in quality.COUNTS},
    }


def _verified_state(store: RunStore, run: dict[str, Any]) -> dict[str, Any]:
    state = _replay(run, quality.input_fingerprint())
    if quality.snapshot_sha256() != store.snapshot_sha256:
        raise RunIntegrityError("runtime snapshot changed during replay")
    return state


class OperationsLifecycle:
    """Manage one offline operation over the shared checkout-bound run store."""

    def __init__(self, checkout_root: Path, state_dir: Path | None = None) -> None:
        self._checkout_root = checkout_root
        self._state_dir = state_dir

    def _store(self, snapshot_sha256: str | None = None) -> RunStore:
        return RunStore(
            self._state_dir if self._state_dir is not None else _default_state_dir(),
            self._checkout_root,
            snapshot_sha256 if snapshot_sha256 is not None else quality.snapshot_sha256(),
        )

    def start(self, operation: str, request_id: str, request_text: str) -> dict[str, Any]:
        if (
            operation != quality.OPERATION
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
        if not matches_bundled_review(request_text):
            raise OperationsLifecycleError("unsupported_request")

        snapshot = quality.snapshot_sha256()
        quality.admit_package(request_text)
        input_sha256 = quality.input_fingerprint()
        if quality.snapshot_sha256() != snapshot:
            raise RunIntegrityError("runtime snapshot changed during admission")

        policy = _policy(hashlib.sha256(original).hexdigest(), input_sha256, snapshot)
        store = self._store(snapshot)
        run = store.create_run_idempotent(
            request_id,
            digest(policy),
            _encode(policy),
            _handoff(1),
            lambda run_id: _encode({"event": "admitted", "run_id": run_id, "policy": policy}),
        )
        return _verified_state(store, run)

    @staticmethod
    def _validate_run(run_id: str) -> None:
        if not isinstance(run_id, str) or _RUN_ID.fullmatch(run_id) is None:
            raise OperationsLifecycleError("invalid_request")

    @staticmethod
    def _validate_mutation(run_id: str, expected_version: int) -> None:
        OperationsLifecycle._validate_run(run_id)
        if type(expected_version) is not int or expected_version < 0:
            raise OperationsLifecycleError("invalid_request")

    @staticmethod
    def _read(store: RunStore, run_id: str, expected_version: int | None = None) -> dict[str, Any]:
        try:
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
        state = _verified_state(store, run)
        if expected_version is not None and state["version"] != expected_version:
            raise RunConflict("stale operation version")
        return state

    def status(self, run_id: str) -> dict[str, Any]:
        self._validate_run(run_id)
        return self._read(self._store(), run_id)

    @staticmethod
    def _record(store: RunStore, state: dict[str, Any], event: dict[str, Any]) -> dict[str, Any]:
        version = state["version"]
        if version >= _MAX_TRANSITIONS:
            raise RunConflict("operation history limit reached")
        if quality.snapshot_sha256() != store.snapshot_sha256 or quality.input_fingerprint() != state["input_sha256"]:
            raise RunIntegrityError("operation inputs changed before transition")
        try:
            run = store.append_transition(state["run_id"], version, _handoff(version + 1), _encode(event))
        except ValueError as error:
            raise RunIntegrityError("operation evidence exceeds its contract") from error
        return _verified_state(store, run)

    def cancel(self, run_id: str, expected_version: int) -> dict[str, Any]:
        self._validate_mutation(run_id, expected_version)
        store = self._store()
        state = self._read(store, run_id, expected_version)
        if state["status"] == "completed":
            raise RunConflict("completed operation is terminal")
        if state["status"] == "cancelled":
            return state
        return self._record(store, state, {"event": "cancelled"})

    def recover(self, run_id: str, expected_version: int) -> dict[str, Any]:
        self._validate_mutation(run_id, expected_version)
        store = self._store()
        state = self._read(store, run_id, expected_version)
        if state["status"] != "evaluating":
            return state
        with _evaluation_lock(store, run_id) as check_lock:
            state = self._read(store, run_id, expected_version)
            check_lock()
            return self._record(store, state, {"event": "recovered", "claim_version": expected_version})

    def _advance_locked(self, store: RunStore, state: dict[str, Any], check_lock: Callable[[], None]) -> dict[str, Any]:
        # Reserve room for the claim, its receipt or recovery, and cancellation.
        if state["version"] > _MAX_TRANSITIONS - 3:
            raise RunConflict("operation history limit reached")
        stage = state["next_suite"]
        check_lock()
        claimed = self._record(store, state, {"event": "claimed", "rule_id": stage})
        claim_version = state["version"] + 1
        if claimed["status"] != "evaluating" or claimed["version"] != claim_version:
            raise RunConflict("evaluation claim was superseded")
        try:
            report = quality.evaluate(stage)
        except quality.EvaluationFailed as error:
            raise OperationsLifecycleError(error.code) from error

        policy_digest = digest(_policy(state["request_sha256"], state["input_sha256"], state["snapshot_sha256"]))
        receipt = quality.verified_receipt(state["run_id"], policy_digest, claim_version, stage, report)
        check_lock()
        # This CAS deliberately uses the exact claim version. Cancel can commit
        # independently, and a late evaluator can never replace that transition.
        return self._record(
            store,
            claimed,
            {
                "event": "accepted",
                "rule_id": stage,
                "claim_version": claim_version,
                "report": report,
                "receipt_digest": receipt["receipt_digest"],
            },
        )

    def _run_pending(self, run_id: str, expected_version: int, *, resume: bool) -> dict[str, Any]:
        self._validate_mutation(run_id, expected_version)
        store = self._store()
        state = self._read(store, run_id, expected_version)
        if state["status"] in _TERMINAL and resume:
            return state
        if state["status"] != "ready" and (not resume or state["status"] != "evaluating"):
            raise RunConflict("operation is not ready for evaluation")

        with _evaluation_lock(store, run_id) as check_lock:
            state = self._read(store, run_id, expected_version)
            if state["status"] == "evaluating":
                check_lock()
                state = self._record(store, state, {"event": "recovered", "claim_version": expected_version})
            while state["status"] == "ready":
                state = self._advance_locked(store, state, check_lock)
                if not resume:
                    break
        return state

    def advance(self, run_id: str, expected_version: int) -> dict[str, Any]:
        return self._run_pending(run_id, expected_version, resume=False)

    def resume(self, run_id: str, expected_version: int) -> dict[str, Any]:
        return self._run_pending(run_id, expected_version, resume=True)
